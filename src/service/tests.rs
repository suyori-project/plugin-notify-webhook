//! End-to-end ConnectRPC through the notification service to an HTTP receiver.

mod fixture;

use std::convert::Infallible;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::Response;
use futures_util::stream;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use suyori_contracts::connectrpc::ErrorCode;
use suyori_contracts::suyori::common::v1::HealthState;
use suyori_plugin_sdk::SecretString;

use crate::{
    EVENT_ID_HEADER, EVENT_TYPE_HEADER, SIGNATURE_HEADER, WEBHOOK_SCHEMA_VERSION,
    WebhookEventPayload, verify_signature_header,
};
use fixture::{Fixture, TEST_KEY, event, reply};

fn success() -> Response {
    reply(StatusCode::NO_CONTENT)
}

#[tokio::test]
async fn retries_replay_exact_hmac_payload_then_route_named_channel() {
    let fixture = Fixture::start(vec![
        Response::builder()
            .status(429)
            .header("Retry-After", "1")
            .body(Body::empty())
            .unwrap(),
        reply(StatusCode::BAD_GATEWAY),
        Response::builder()
            .status(202)
            .header("x-message-id", "accepted")
            .body(Body::from(r#"{"id":"ignored"}"#))
            .unwrap(),
        Response::new(Body::from(r#"{"provider_message_id":"alert"}"#)),
    ])
    .await;
    let default = fixture.send(event()).await.unwrap();
    assert!(default.delivered);
    assert_eq!(default.provider_message_id, "accepted");
    let mut alert = event();
    alert.target_channel = "alerts".into();
    alert.event_type = "plugin.health_degraded".into();
    alert.event_id = "evt-002".into();
    assert_eq!(
        fixture.send(alert).await.unwrap().provider_message_id,
        "alert"
    );
    let requests = fixture.captured();
    assert_eq!(requests.len(), 4);
    assert!(requests[1].at.duration_since(requests[0].at) >= Duration::from_secs(1));
    assert!(requests[2].at.duration_since(requests[1].at) >= Duration::from_millis(200));
    for request in &requests {
        let data: WebhookEventPayload = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(data.schema_version, WEBHOOK_SCHEMA_VERSION);
        assert_eq!(data.metadata["episode"], "12");
        assert_eq!(
            data.image_url.as_deref(),
            Some("https://images.example/poster.jpg")
        );
        assert_eq!(request.path, format!("/{}", data.target_channel));
        assert_eq!(request.headers[EVENT_ID_HEADER], data.event_id);
        assert_eq!(request.headers[EVENT_TYPE_HEADER], data.event_type);
        assert_eq!(request.headers["idempotency-key"], data.event_id);
        assert_eq!(request.headers["content-type"], "application/json");
        let mut mac = Hmac::<Sha256>::new_from_slice(TEST_KEY.as_bytes()).unwrap();
        mac.update(&request.body);
        let expected = format!("sha256={:x}", mac.finalize().into_bytes());
        assert_eq!(request.headers[SIGNATURE_HEADER], expected);
        assert!(verify_signature_header(
            &SecretString::new(TEST_KEY),
            &request.body,
            &expected
        ));
        assert!(!verify_signature_header(
            &SecretString::new(TEST_KEY),
            b"changed",
            &expected
        ));
        assert!(!verify_signature_header(
            &SecretString::new("wrong"),
            &request.body,
            &expected
        ));
    }
    for request in &requests[..3] {
        assert_eq!(request.body, requests[0].body);
        assert_eq!(request.headers[EVENT_ID_HEADER], "evt-001");
        assert_eq!(request.headers[EVENT_TYPE_HEADER], "episode.available");
        assert_eq!(request.path, "/default");
    }
    assert_eq!(requests[3].path, "/alerts");
}

#[tokio::test]
async fn permanent_failures_and_redirects_are_never_followed_or_retried() {
    let fixture = Fixture::start(vec![
        Response::builder()
            .status(307)
            .header("location", "/follow")
            .body(Body::empty())
            .unwrap(),
        reply(StatusCode::BAD_REQUEST),
        success(),
    ])
    .await;
    for _ in 0..2 {
        let error = fixture.send(event()).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::FailedPrecondition);
    }
    assert_eq!(fixture.captured().len(), 2);
    assert!(fixture.captured().iter().all(|r| r.path == "/default"));
}

#[tokio::test]
async fn retry_budget_degrades_health_until_failed_channel_recovers() {
    let fixture = Fixture::start(vec![
        reply(StatusCode::INTERNAL_SERVER_ERROR),
        reply(StatusCode::BAD_GATEWAY),
        reply(StatusCode::SERVICE_UNAVAILABLE),
        success(),
        success(),
    ])
    .await;
    let error = fixture.send(event()).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable);
    let received = fixture.captured();
    assert_eq!(received.len(), 3);
    assert!(received[1].at.duration_since(received[0].at) >= Duration::from_millis(100));
    let mut named = event();
    named.target_channel = "alerts".into();
    assert!(fixture.send(named).await.unwrap().delivered);
    assert_eq!(fixture.health().await, HealthState::HEALTH_STATE_DEGRADED);
    assert!(fixture.send(event()).await.unwrap().delivered);
    assert_eq!(fixture.health().await, HealthState::HEALTH_STATE_HEALTHY);
}

#[tokio::test]
async fn retry_after_exceeding_deadline_is_returned_to_the_outbox() {
    for (status, code) in [
        (429, ErrorCode::ResourceExhausted),
        (503, ErrorCode::Unavailable),
    ] {
        let fixture = Fixture::start(vec![
            Response::builder()
                .status(status)
                .header("Retry-After", "120")
                .body(Body::empty())
                .unwrap(),
        ])
        .await;
        let error = fixture.send(event()).await.unwrap_err();
        assert_eq!(error.code, code);
        assert_eq!(error.response_headers()["retry-after"], "120");
        assert_eq!(fixture.captured().len(), 1);
    }
}

#[tokio::test]
async fn oversized_and_stalled_receipts_do_not_duplicate_successful_delivery() {
    let oversized = format!(r#"{{"id":"ignored","data":"{}"}}"#, "x".repeat(17 * 1024));
    let chunks = vec![
        Ok::<_, Infallible>(Bytes::copy_from_slice(&oversized.as_bytes()[..8000])),
        Ok(Bytes::copy_from_slice(&oversized.as_bytes()[8000..])),
    ];
    let fixture = Fixture::start(vec![
        Response::new(Body::from(oversized)),
        Response::new(Body::from_stream(stream::iter(chunks))),
        Response::new(Body::from_stream(stream::pending::<
            Result<Bytes, Infallible>,
        >())),
        Response::new(Body::from(r#"{"id":"received"}"#)),
    ])
    .await;
    for _ in 0..3 {
        let start = Instant::now();
        let result = fixture.send(event()).await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(result.provider_message_id, "evt-001");
    }
    assert_eq!(
        fixture.send(event()).await.unwrap().provider_message_id,
        "received"
    );
    assert_eq!(fixture.captured().len(), 4);
}

#[tokio::test]
async fn invalid_headers_and_too_large_payloads_are_rejected_before_delivery() {
    let fixture = Fixture::start(vec![success()]).await;
    let mut items = [event(), event(), event(), event(), event()];
    items[0].event_id = "bad\r\nheader".into();
    items[1].event_type = "bad type".into();
    items[2].body = "x".repeat(65537);
    items[3].body = "\0".repeat(16384);
    items[4].metadata = (0..129).map(|i| (i.to_string(), String::new())).collect();
    for request in items {
        assert_eq!(
            fixture.send(request).await.unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }
    assert!(fixture.captured().is_empty());
}

#[tokio::test]
async fn generated_id_survives_retries() {
    let fixture = Fixture::start(vec![reply(StatusCode::TOO_MANY_REQUESTS), success()]).await;
    let mut req = event();
    req.event_id.clear();
    let result = fixture.send(req).await.unwrap();
    assert!(result.provider_message_id.starts_with("suyori-wh-"));
    let captured = fixture.captured();
    assert_eq!(captured.len(), 2);
    assert_eq!(captured[0].body, captured[1].body);
    assert_eq!(
        captured[0].headers["idempotency-key"],
        result.provider_message_id
    );
}

#[tokio::test]
async fn caller_deadline_limits_backoff_independently_of_plugin_timeout() {
    use suyori_contracts::connectrpc::client::CallOptions;
    let reply = Response::builder()
        .status(429)
        .header("Retry-After", "3")
        .body(Body::empty())
        .unwrap();
    let fixture = Fixture::with_timeout(vec![reply, success()], Duration::from_secs(5)).await;
    let options = CallOptions::default().with_timeout(Duration::from_secs(1));
    let err = fixture
        .client
        .send_notification_with_options(event(), options)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
    assert_eq!(err.response_headers()["retry-after"], "3");
    assert_eq!(fixture.captured().len(), 1);
}

#[tokio::test]
async fn maximum_receipt_is_accepted_without_trusting_long_or_unsafe_ids() {
    let mut bytes = br#"{"id":"ok"}"#.to_vec();
    bytes.resize(16 * 1024, b' ');
    let fixture = Fixture::start(vec![
        Response::new(Body::from(bytes.clone())),
        Response::new(Body::from([bytes.as_slice(), b" "].concat())),
        Response::new(Body::from(r#"{"id":"unsafe\nvalue"}"#)),
        Response::builder()
            .header("X-Message-Id", "x".repeat(257))
            .body(Body::from(r#"{"id":"body"}"#))
            .unwrap(),
    ])
    .await;
    for expected in ["ok", "evt-001", "evt-001", "body"] {
        assert_eq!(
            fixture.send(event()).await.unwrap().provider_message_id,
            expected
        );
    }
    assert_eq!(fixture.captured().len(), 4);
}
