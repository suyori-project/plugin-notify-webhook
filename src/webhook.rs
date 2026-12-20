//! Bounded webhook payloads and HMAC-SHA256 signing/verification.

use std::collections::BTreeMap;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use suyori_contracts::suyori::plugin::v1::SendNotificationRequest;
use suyori_plugin_sdk::SecretString;
use thiserror::Error;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// HTTP header carrying the HMAC-SHA256 webhook signature (`sha256=<hex>`).
pub const SIGNATURE_HEADER: &str = "X-Suyori-Signature-256";
/// HTTP header carrying the Suyori notification event identifier.
pub const EVENT_ID_HEADER: &str = "X-Suyori-Event-Id";
/// HTTP header carrying the Suyori notification event type.
pub const EVENT_TYPE_HEADER: &str = "X-Suyori-Event-Type";
/// Schema identifier included in every JSON webhook payload.
pub const WEBHOOK_SCHEMA_VERSION: &str = "suyori.webhook.v1";

type HmacSha256 = Hmac<Sha256>;

const MAX_PAYLOAD: usize = 64 * 1024;

/// Errors produced during webhook signing or HTTP delivery.
#[derive(Debug, Error)]
pub enum WebhookDeliveryError {
    /// Failed to serialize or sign the webhook payload.
    #[error("payload preparation error: {0}")]
    Serialization(String),

    /// The request exceeds webhook limits or contains invalid header values.
    #[error("invalid webhook payload: {0}")]
    Invalid(&'static str),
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
    if hex_tag.len() != 64 {
        return false;
    }
    let Some(provided_bytes) = decode_hex(hex_tag) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.expose().as_bytes()) else {
        return false;
    };
    mac.update(payload);
    mac.verify_slice(&provided_bytes).is_ok()
}

pub(crate) struct Prepared {
    pub event_id: String,
    pub event_type: String,
    pub signature: String,
    pub body: Vec<u8>,
}

fn header_safe(value: &str) -> bool {
    (1..=256).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_graphic())
}

// Prepare once so a retry replays the exact signed bytes and identifiers.
pub(crate) fn prepare(
    secret: &SecretString,
    req: &SendNotificationRequest,
) -> Result<Prepared, WebhookDeliveryError> {
    use WebhookDeliveryError::Invalid;
    let fields = [
        &req.title,
        &req.body,
        &req.event_id,
        &req.event_type,
        &req.target_channel,
        &req.image_url,
    ];
    if req.metadata.len() > 128
        || fields.iter().map(|s| s.len()).sum::<usize>()
            + req
                .metadata
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
            > MAX_PAYLOAD
    {
        return Err(Invalid("event exceeds size or metadata limit"));
    }
    let event_id = resolve_event_id(&req.event_id)?;
    if !header_safe(&event_id) || !header_safe(&req.event_type) {
        return Err(Invalid(
            "event_id and event_type must be visible ASCII up to 256 bytes",
        ));
    }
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
        event_type: req.event_type.clone(),
        title: req.title.clone(),
        body: req.body.clone(),
        image_url,
        target_channel,
        metadata,
        sent_at,
    };

    let body_bytes = serde_json::to_vec(&payload)
        .map_err(|err| WebhookDeliveryError::Serialization(err.to_string()))?;
    if body_bytes.len() > MAX_PAYLOAD {
        return Err(Invalid("serialized event exceeds 64 KiB"));
    }
    Ok(Prepared {
        event_id,
        event_type: payload.event_type,
        signature: compute_signature_header(secret, &body_bytes)?,
        body: body_bytes,
    })
}

fn resolve_event_id(value: &str) -> Result<String, WebhookDeliveryError> {
    if !value.is_empty() {
        return Ok(value.to_owned());
    }
    let mut id = [0; 16];
    getrandom::fill(&mut id)
        .map_err(|_| WebhookDeliveryError::Serialization("cannot generate event id".into()))?;
    Ok(format!("suyori-wh-{}", encode_lower_hex(&id)))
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
