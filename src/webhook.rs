//! Signed HTTP webhook delivery and HMAC-SHA256 signing/verification.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use hmac::{Hmac, Mac};
use reqwest::Client;
use reqwest::header::{CONTENT_TYPE, HeaderMap, USER_AGENT};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use suyori_contracts::suyori::plugin::v1::{SendNotificationRequest, SendNotificationResponse};
use suyori_plugin_sdk::SecretString;
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

/// HTTP header carrying the HMAC-SHA256 webhook signature (`sha256=<hex>`).
pub const SIGNATURE_HEADER: &str = "X-Suyori-Signature-256";
/// HTTP header carrying the Suyori notification event identifier.
pub const EVENT_ID_HEADER: &str = "X-Suyori-Event-Id";
/// HTTP header carrying the Suyori notification event type.
pub const EVENT_TYPE_HEADER: &str = "X-Suyori-Event-Type";
/// Schema identifier included in every JSON webhook payload.
pub const WEBHOOK_SCHEMA_VERSION: &str = "suyori.webhook.v1";

type HmacSha256 = Hmac<Sha256>;

static FALLBACK_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// Errors produced during webhook signing or HTTP delivery.
#[derive(Debug, Error)]
pub enum WebhookDeliveryError {
    /// Failed to serialize or sign the webhook payload.
    #[error("payload preparation error: {0}")]
    Serialization(String),

    /// Target endpoint rejected requests due to rate limiting.
    #[error("webhook receiver rate limited delivery: {0}")]
    RateLimited(String),

    /// Target endpoint returned an unexpected status or failed over the network.
    #[error("webhook delivery failed: {0}")]
    Delivery(String),
}

/// Structured JSON payload delivered to configured HTTP webhook receivers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookEventPayload {
    /// Wire payload schema version (`suyori.webhook.v1`).
    pub schema_version: String,
    /// Unique event identifier.
    pub event_id: String,
    /// Notification event type (e.g. `episode.available`).
    pub event_type: String,
    /// Notification title.
    pub title: String,
    /// Notification body (Markdown-capable).
    pub body: String,
    /// Optional artwork/image URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    /// Logical destination channel label.
    pub target_channel: String,
    /// Sorted key/value metadata attached to the event.
    pub metadata: BTreeMap<String, String>,
    /// UTC RFC 3339 delivery timestamp.
    pub sent_at: String,
}

/// Compute the `X-Suyori-Signature-256` header value (`sha256=<64-hex>`) for `payload`.
pub fn compute_signature_header(
    secret: &SecretString,
    payload: &[u8],
) -> Result<String, WebhookDeliveryError> {
    let mut mac = HmacSha256::new_from_slice(secret.expose().as_bytes())
        .map_err(|err| WebhookDeliveryError::Serialization(format!("HMAC key error: {err}")))?;
    mac.update(payload);
    let tag = mac.finalize().into_bytes();
    Ok(format!("sha256={}", encode_lower_hex(&tag)))
}

/// Verify an `X-Suyori-Signature-256` header value in constant time.
pub fn verify_signature_header(secret: &SecretString, payload: &[u8], header_value: &str) -> bool {
    let Some(hex_tag) = header_value.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Some(provided_bytes) = decode_hex(hex_tag) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.expose().as_bytes()) else {
        return false;
    };
    mac.update(payload);
    mac.verify_slice(&provided_bytes).is_ok()
}

/// Build, sign, and POST a structured JSON webhook notification to `target_url`.
pub async fn deliver_webhook(
    http: &Client,
    target_url: &Url,
    secret: &SecretString,
    req: &SendNotificationRequest,
) -> Result<SendNotificationResponse, WebhookDeliveryError> {
    let event_id = resolve_event_id(&req.event_id);
    let now = OffsetDateTime::now_utc();
    let sent_at = now
        .format(&Rfc3339)
        .unwrap_or_else(|_| now.unix_timestamp().to_string());

    let image_url = {
        let trimmed = req.image_url.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };

    let target_channel = {
        let trimmed = req.target_channel.trim();
        if trimmed.is_empty() {
            "default".to_owned()
        } else {
            trimmed.to_owned()
        }
    };

    let metadata: BTreeMap<String, String> = req
        .metadata
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let payload = WebhookEventPayload {
        schema_version: WEBHOOK_SCHEMA_VERSION.to_owned(),
        event_id: event_id.clone(),
        event_type: req.event_type.trim().to_owned(),
        title: req.title.clone(),
        body: req.body.clone(),
        image_url,
        target_channel,
        metadata,
        sent_at,
    };

    let body_bytes = serde_json::to_vec(&payload)
        .map_err(|err| WebhookDeliveryError::Serialization(err.to_string()))?;
    let signature = compute_signature_header(secret, &body_bytes)?;

    let resp = http
        .post(target_url.clone())
        .header(CONTENT_TYPE, "application/json")
        .header(
            USER_AGENT,
            concat!("suyori-plugin-notify-webhook/", env!("CARGO_PKG_VERSION")),
        )
        .header(SIGNATURE_HEADER, signature)
        .header(EVENT_ID_HEADER, &event_id)
        .header(EVENT_TYPE_HEADER, &payload.event_type)
        .body(body_bytes)
        .send()
        .await
        .map_err(|err| WebhookDeliveryError::Delivery(format!("HTTP POST failed: {err}")))?;

    let status = resp.status();
    let header_msg_id = extract_header_message_id(resp.headers());

    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err(WebhookDeliveryError::RateLimited(
            "webhook receiver returned HTTP 429".into(),
        ));
    }

    if !status.is_success() {
        return Err(WebhookDeliveryError::Delivery(format!(
            "webhook receiver returned HTTP {}",
            status.as_u16()
        )));
    }

    let body_msg_id = resp
        .text()
        .await
        .ok()
        .and_then(|text| parse_body_message_id(&text));

    let provider_message_id = header_msg_id.or(body_msg_id).unwrap_or(event_id);

    Ok(SendNotificationResponse {
        delivered: true,
        provider_message_id,
        ..Default::default()
    })
}

fn resolve_event_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty() {
        return trimmed.to_owned();
    }
    let seq = FALLBACK_EVENT_SEQ.fetch_add(1, Ordering::Relaxed);
    let secs = OffsetDateTime::now_utc().unix_timestamp();
    format!("suyori-wh-{secs}-{seq}")
}

fn extract_header_message_id(headers: &HeaderMap) -> Option<String> {
    for name in [
        "x-message-id",
        "x-webhook-message-id",
        "x-request-id",
        "x-delivery-id",
    ] {
        if let Some(val) = headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn parse_body_message_id(body: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    for key in ["provider_message_id", "message_id", "id"] {
        if let Some(val) = parsed
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() {
        return None;
    }
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_byte, lo_byte] in chunks {
        let hi = from_hex_nibble(hi_byte)?;
        let lo = from_hex_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
