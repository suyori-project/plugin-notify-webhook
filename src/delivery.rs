//! HTTP delivery with per-attempt destination checks, one deadline and bounded retries.

use std::time::{Duration, SystemTime};

use reqwest::header::{CONTENT_TYPE, HeaderMap, RETRY_AFTER, USER_AGENT};
use reqwest::{Client, Response, StatusCode};
use suyori_contracts::connectrpc::ConnectError;
use suyori_contracts::suyori::plugin::v1::SendNotificationResponse;
use tokio::time::{Instant, sleep, timeout_at};

use crate::config::WebhookNotifyConfig;
use crate::policy;
use crate::webhook::{EVENT_ID_HEADER, EVENT_TYPE_HEADER, Prepared, SIGNATURE_HEADER};

const ATTEMPTS: usize = 3;
const MAX_RECEIPT: usize = 16 * 1024;

pub(crate) async fn deliver(
    client: &Client,
    config: &WebhookNotifyConfig,
    destination: &str,
    event: Prepared,
    budget: Duration,
) -> Result<SendNotificationResponse, ConnectError> {
    let deadline = Instant::now() + budget;
    for attempt in 0..ATTEMPTS {
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        let url = config
            .validate_target_url(destination, "target_url")
            .map_err(|_| denied())?;
        let post = client
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .header(
                USER_AGENT,
                concat!("suyori-plugin-notify-webhook/", env!("CARGO_PKG_VERSION")),
            )
            .header(SIGNATURE_HEADER, &event.signature)
            .header(EVENT_ID_HEADER, &event.event_id)
            .header(EVENT_TYPE_HEADER, &event.event_type)
            .header("Idempotency-Key", &event.event_id)
            .body(event.body.clone())
            .send();
        let (error, retry_after) = match timeout_at(deadline, post).await {
            Err(_) => return Err(timeout()),
            Ok(Err(err)) if policy::denied(&err) => return Err(denied()),
            // Never include a reqwest error: its Display may contain a secret URL.
            Ok(Err(_)) => (ConnectError::unavailable("webhook transport failed"), None),
            Ok(Ok(response)) if response.status().is_success() => {
                let id = receipt(response, deadline).await.unwrap_or(event.event_id);
                return Ok(SendNotificationResponse {
                    delivered: true,
                    provider_message_id: id,
                    ..Default::default()
                });
            }
            Ok(Ok(response)) => {
                let status = response.status();
                let message = format!("webhook returned HTTP {}", status.as_u16());
                let error = match status {
                    StatusCode::TOO_MANY_REQUESTS => ConnectError::resource_exhausted(message),
                    s if s.is_server_error() => ConnectError::unavailable(message),
                    _ => return Err(ConnectError::failed_precondition(message)),
                };
                (error, retry_delay(response.headers()))
            }
        };

        let backoff = Duration::from_millis(100 << attempt);
        let delay = backoff.max(retry_after.unwrap_or_default());
        if attempt + 1 == ATTEMPTS || delay >= deadline.saturating_duration_since(Instant::now()) {
            return Err(with_retry_after(error, retry_after));
        }
        sleep(delay).await;
    }
    Err(timeout())
}

fn timeout() -> ConnectError {
    ConnectError::unavailable("webhook delivery timed out")
}

fn denied() -> ConnectError {
    ConnectError::permission_denied("webhook destination denied by policy")
}

fn retry_delay(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(SystemTime::now()).unwrap_or_default())
}

fn with_retry_after(mut error: ConnectError, delay: Option<Duration>) -> ConnectError {
    if let Some(duration) = delay {
        let seconds = duration
            .as_secs()
            .saturating_add(u64::from(duration.subsec_nanos() > 0));
        error
            .response_headers_mut()
            .insert(RETRY_AFTER, seconds.into());
    }
    error
}

fn valid_id(text: &str) -> Option<String> {
    let value = text.trim();
    if (1..=256).contains(&value.len()) && !value.chars().any(char::is_control) {
        Some(value.to_owned())
    } else {
        None
    }
}

// A 2xx acknowledges delivery. Optional provider metadata must never turn
// a successful POST into a duplicate just because a response body stalled.
async fn receipt(mut response: Response, deadline: Instant) -> Option<String> {
    for name in [
        "x-message-id",
        "x-webhook-message-id",
        "x-request-id",
        "x-delivery-id",
    ] {
        if let Some(id) = response
            .headers()
            .get(name)
            .and_then(|s| s.to_str().ok())
            .and_then(valid_id)
        {
            return Some(id);
        }
    }
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RECEIPT as u64)
    {
        return None;
    }
    let cutoff = deadline.min(Instant::now() + Duration::from_millis(500));
    let mut bytes = Vec::new();
    while let Some(chunk) = timeout_at(cutoff, response.chunk()).await.ok()?.ok()? {
        if chunk.len() > MAX_RECEIPT - bytes.len() {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    let json: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    ["provider_message_id", "message_id", "id"]
        .into_iter()
        .find_map(|key| valid_id(json.get(key)?.as_str()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_after_supports_http_dates_and_limits_untrusted_integers() {
        let mut headers = HeaderMap::new();
        let at = SystemTime::now() + Duration::from_secs(60);
        headers.insert(RETRY_AFTER, httpdate::fmt_http_date(at).parse().unwrap());
        assert!((58..=60).contains(&retry_delay(&headers).unwrap().as_secs()));
        headers.insert(RETRY_AFTER, "99999999999999999999999".parse().unwrap());
        assert_eq!(retry_delay(&headers), Some(Duration::from_secs(u64::MAX)));
        headers.insert(RETRY_AFTER, "invalid".parse().unwrap());
        assert_eq!(retry_delay(&headers), None);
    }
}
