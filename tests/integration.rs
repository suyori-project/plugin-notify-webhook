//! Integration tests for `suyori-plugin-notify-webhook` against a loopback mock webhook receiver.

use std::collections::HashMap;
use std::fs;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::routing::post;
use axum::{Json, Router as AxumRouter};
use hmac::{Hmac, Mac};
use http::Uri;
use serde_json::{Value, json};
use sha2::Sha256;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::{Struct, Value as ProtoValue, value};
use suyori_contracts::connectrpc::client::{ClientConfig, ServiceTransport};
use suyori_contracts::connectrpc::{ConnectRpcService, ErrorCode, Protocol};
use suyori_contracts::suyori::common::v1::{HealthState, MediaDomain};
use suyori_contracts::suyori::plugin::v1::{
    GetManifestRequest, GetNotificationCapabilitiesRequest, HealthCheckRequest,
    NotificationsPluginServiceClient, PluginCategory, PluginServiceClient, SendNotificationRequest,
    ValidateConfigRequest,
};
use suyori_plugin_notify_webhook::{
    EVENT_ID_HEADER, EVENT_TYPE_HEADER, PLUGIN_ID, SIGNATURE_HEADER, WEBHOOK_SCHEMA_VERSION,
    WebhookEventPayload, WebhookNotifyConfig, build_router, verify_signature_header,
};
use suyori_plugin_sdk::SecretString;
use suyori_plugin_sdk::conformance::assert_plugin_conformance;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

const TEST_SIGNING_KEY: &str = "webhook-test-signing-fixture";

#[derive(Clone, Debug)]
struct CapturedWebhook {
    path: String,
    signature_header: Option<String>,
    event_id_header: Option<String>,
    event_type_header: Option<String>,
    raw_body: Vec<u8>,
}

#[derive(Clone)]
struct MockReceiverState {
    default_url: String,
    alerts_url: String,
    received: Arc<Mutex<Vec<CapturedWebhook>>>,
}

async fn spawn_mock_receiver() -> (MockReceiverState, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback mock receiver");
    let addr = listener.local_addr().expect("read local addr");

    let state = MockReceiverState {
        default_url: format!("http://{addr}/hooks/default"),
        alerts_url: format!("http://{addr}/hooks/alerts"),
        received: Arc::new(Mutex::new(Vec::new())),
    };

    let app = AxumRouter::new()
        .route("/hooks/default", post(handle_default_hook))
        .route("/hooks/alerts", post(handle_alerts_hook))
        .with_state(state.clone());

    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    (state, handle)
}

async fn handle_default_hook(
    State(state): State<MockReceiverState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, HeaderMap, Json<Value>) {
    record_hook(&state, "/hooks/default", &headers, &body).await;
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert("x-message-id", HeaderValue::from_static("msg-default-001"));
    (
        StatusCode::ACCEPTED,
        resp_headers,
        Json(json!({ "ok": true })),
    )
}

async fn handle_alerts_hook(
    State(state): State<MockReceiverState>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, Json<Value>) {
    record_hook(&state, "/hooks/alerts", &headers, &body).await;
    (
        StatusCode::OK,
        Json(json!({ "provider_message_id": "msg-alerts-002" })),
    )
}

async fn record_hook(state: &MockReceiverState, path: &str, headers: &HeaderMap, body: &Bytes) {
    let get_hdr = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
    };
    state.received.lock().await.push(CapturedWebhook {
        path: path.to_owned(),
        signature_header: get_hdr(SIGNATURE_HEADER),
        event_id_header: get_hdr(EVENT_ID_HEADER),
        event_type_header: get_hdr(EVENT_TYPE_HEADER),
        raw_body: body.to_vec(),
    });
}

fn write_temp_secret(name: &str, value: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "suyori-webhook-test-{}-{name}.secret",
        std::process::id()
    ));
    fs::write(&path, format!("{value}\n")).expect("write temp secret file");
    path
}

fn make_client_config() -> ClientConfig {
    let uri: Uri = "http://localhost".parse().expect("valid localhost URI");
    ClientConfig::new(uri).with_protocol(Protocol::Connect)
}

fn independent_hmac_sha256_hex(secret: &str, body: &[u8]) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac init");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn conformance_manifest_health_and_config_validation() {
    let (mock, handle) = spawn_mock_receiver().await;
    let secret_path = write_temp_secret("conformance", TEST_SIGNING_KEY);
    let secret_uri = format!("file://{}", secret_path.display());

    let cfg = WebhookNotifyConfig::default()
        .with_allowed_schemes(["http", "https"])
        .with_allowed_hosts(["127.0.0.1"])
        .with_default_url(mock.default_url.clone())
        .with_signing_secret_file(&secret_uri)
        .expect("load signing secret");

    assert_plugin_conformance(build_router(cfg.clone()))
        .await
        .expect("webhook plugin must satisfy base conformance");

    let transport = ServiceTransport::new(ConnectRpcService::new(build_router(cfg)));
    let plugin_client = PluginServiceClient::new(transport.clone(), make_client_config());
    let notify_client = NotificationsPluginServiceClient::new(transport, make_client_config());

    let manifest = plugin_client
        .get_manifest(GetManifestRequest::default())
        .await
        .expect("get_manifest")
        .into_view()
        .to_owned_message()
        .manifest
        .into_option()
        .expect("manifest present");
    assert_eq!(manifest.id, PLUGIN_ID);
    assert_eq!(manifest.license_spdx, "AGPL-3.0-or-later");
    assert_eq!(
        manifest.categories,
        vec![EnumValue::from(
            PluginCategory::PLUGIN_CATEGORY_NOTIFICATIONS
        )]
    );
    assert_eq!(
        manifest.supported_domains,
        vec![
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_ANIME),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_SHOW),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_MOVIE),
        ]
    );

    let health = plugin_client
        .health_check(HealthCheckRequest::default())
        .await
        .expect("health_check")
        .into_view()
        .to_owned_message();
    assert_eq!(
        health.state,
        EnumValue::from(HealthState::HEALTH_STATE_HEALTHY)
    );

    let caps = notify_client
        .get_notification_capabilities(GetNotificationCapabilitiesRequest::default())
        .await
        .expect("get_notification_capabilities")
        .into_view()
        .to_owned_message()
        .capabilities
        .into_option()
        .expect("capabilities present");
    assert!(caps.supports_markdown);
    assert!(caps.supports_images);
    assert!(
        caps.supported_event_types
            .iter()
            .any(|t| t == "episode.available")
    );

    // Inline signing_secret must be rejected in ValidateConfig.
    let mut fields = HashMap::new();
    fields.insert(
        "signing_secret".to_owned(),
        ProtoValue {
            kind: Some(value::Kind::StringValue("inline-not-allowed".into())),
            ..Default::default()
        },
    );
    let validation = plugin_client
        .validate_config(ValidateConfigRequest {
            config: MessageField::some(Struct {
                fields: fields.into_iter().collect(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .expect("validate_config")
        .into_view()
        .to_owned_message();
    assert!(!validation.valid);
    assert!(validation.errors.iter().any(|e| e.contains("file://")));

    let _ = fs::remove_file(&secret_path);
    handle.abort();
}

#[tokio::test]
async fn delivers_signed_webhooks_with_exact_hmac_and_channel_routing() {
    let (mock, handle) = spawn_mock_receiver().await;
    let secret_path = write_temp_secret("delivery", TEST_SIGNING_KEY);
    let secret_uri = format!("file://{}", secret_path.display());

    let cfg = WebhookNotifyConfig::default()
        .with_allowed_schemes(["http", "https"])
        .with_allowed_hosts(["127.0.0.1"])
        .with_default_url(mock.default_url.clone())
        .with_channel_url("alerts", mock.alerts_url.clone())
        .with_signing_secret_file(&secret_uri)
        .expect("load signing secret");

    let transport = ServiceTransport::new(ConnectRpcService::new(build_router(cfg)));
    let notify_client = NotificationsPluginServiceClient::new(transport, make_client_config());

    // 1. Deliver to default channel.
    let mut metadata = HashMap::new();
    metadata.insert("domain".to_owned(), "anime".to_owned());
    metadata.insert("episode".to_owned(), "12".to_owned());

    let resp_default = notify_client
        .send_notification(SendNotificationRequest {
            event_id: "evt-001".into(),
            event_type: "episode.available".into(),
            title: "New Episode Available".into(),
            body: "Episode 12 is ready to watch.".into(),
            image_url: "https://images.example/poster.jpg".into(),
            target_channel: String::new(),
            metadata: metadata.into_iter().collect(),
            ..Default::default()
        })
        .await
        .expect("send default notification")
        .into_view()
        .to_owned_message();
    assert!(resp_default.delivered);
    assert_eq!(resp_default.provider_message_id, "msg-default-001");

    // 2. Deliver to named `alerts` channel.
    let resp_alerts = notify_client
        .send_notification(SendNotificationRequest {
            event_id: "evt-002".into(),
            event_type: "plugin.health_degraded".into(),
            title: "Plugin Degraded".into(),
            body: "Upstream rate limit reached.".into(),
            target_channel: "alerts".into(),
            ..Default::default()
        })
        .await
        .expect("send alerts notification")
        .into_view()
        .to_owned_message();
    assert!(resp_alerts.delivered);
    assert_eq!(resp_alerts.provider_message_id, "msg-alerts-002");

    let captured = mock.received.lock().await.clone();
    assert_eq!(captured.len(), 2);

    let first = &captured[0];
    assert_eq!(first.path, "/hooks/default");
    assert_eq!(first.event_id_header.as_deref(), Some("evt-001"));
    assert_eq!(
        first.event_type_header.as_deref(),
        Some("episode.available")
    );

    let expected_sig = format!(
        "sha256={}",
        independent_hmac_sha256_hex(TEST_SIGNING_KEY, &first.raw_body)
    );
    assert_eq!(
        first.signature_header.as_deref(),
        Some(expected_sig.as_str())
    );
    assert!(verify_signature_header(
        &SecretString::new(TEST_SIGNING_KEY),
        &first.raw_body,
        first.signature_header.as_deref().expect("signature header"),
    ));
    assert!(!verify_signature_header(
        &SecretString::new("wrong-secret"),
        &first.raw_body,
        first.signature_header.as_deref().expect("signature header"),
    ));

    let decoded: WebhookEventPayload =
        serde_json::from_slice(&first.raw_body).expect("valid webhook JSON payload");
    assert_eq!(decoded.schema_version, WEBHOOK_SCHEMA_VERSION);
    assert_eq!(decoded.event_id, "evt-001");
    assert_eq!(decoded.event_type, "episode.available");
    assert_eq!(decoded.title, "New Episode Available");
    assert_eq!(decoded.target_channel, "default");
    assert_eq!(
        decoded.image_url.as_deref(),
        Some("https://images.example/poster.jpg")
    );
    assert_eq!(
        decoded.metadata.get("episode").map(String::as_str),
        Some("12")
    );

    let second = &captured[1];
    assert_eq!(second.path, "/hooks/alerts");
    let expected_sig_2 = format!(
        "sha256={}",
        independent_hmac_sha256_hex(TEST_SIGNING_KEY, &second.raw_body)
    );
    assert_eq!(
        second.signature_header.as_deref(),
        Some(expected_sig_2.as_str())
    );

    let _ = fs::remove_file(&secret_path);
    handle.abort();
}

#[tokio::test]
async fn enforces_scheme_and_host_allowlists_and_secret_requirement() {
    let (mock, handle) = spawn_mock_receiver().await;
    let secret_path = write_temp_secret("allowlist", TEST_SIGNING_KEY);
    let secret_uri = format!("file://{}", secret_path.display());

    // Default allowed_schemes is ["https"], so http:// loopback must be denied at send time.
    let https_only_cfg = WebhookNotifyConfig::default()
        .with_default_url(mock.default_url.clone())
        .with_signing_secret_file(&secret_uri)
        .expect("load secret");
    let transport = ServiceTransport::new(ConnectRpcService::new(build_router(https_only_cfg)));
    let client = NotificationsPluginServiceClient::new(transport, make_client_config());
    let err = client
        .send_notification(SendNotificationRequest {
            event_type: "system.alert".into(),
            title: "Blocked".into(),
            ..Default::default()
        })
        .await
        .expect_err("http scheme must be denied under default https-only allowlist");
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // Host allowlist must reject hosts outside the allowlist.
    let host_restricted_cfg = WebhookNotifyConfig::default()
        .with_allowed_schemes(["http", "https"])
        .with_allowed_hosts(["*.hooks.example"])
        .with_default_url(mock.default_url.clone())
        .with_signing_secret_file(&secret_uri)
        .expect("load secret");
    assert!(
        host_restricted_cfg
            .validate_target_url("https://alerts.hooks.example/in", "test")
            .is_ok()
    );
    assert!(
        host_restricted_cfg
            .validate_target_url("https://hooks.example/in", "test")
            .is_err()
    );
    let transport2 =
        ServiceTransport::new(ConnectRpcService::new(build_router(host_restricted_cfg)));
    let client2 = NotificationsPluginServiceClient::new(transport2, make_client_config());
    let err2 = client2
        .send_notification(SendNotificationRequest {
            event_type: "system.alert".into(),
            title: "Blocked host".into(),
            ..Default::default()
        })
        .await
        .expect_err("127.0.0.1 must be denied when allowlist requires *.hooks.example");
    assert_eq!(err2.code, ErrorCode::PermissionDenied);

    // Missing signing secret must return FailedPrecondition.
    let no_secret_cfg = WebhookNotifyConfig::default()
        .with_allowed_schemes(["http", "https"])
        .with_default_url(mock.default_url.clone());
    let transport3 = ServiceTransport::new(ConnectRpcService::new(build_router(no_secret_cfg)));
    let client3 = NotificationsPluginServiceClient::new(transport3, make_client_config());
    let err3 = client3
        .send_notification(SendNotificationRequest {
            event_type: "system.alert".into(),
            title: "Unsigned".into(),
            ..Default::default()
        })
        .await
        .expect_err("missing signing secret must fail precondition");
    assert_eq!(err3.code, ErrorCode::FailedPrecondition);

    let _ = fs::remove_file(&secret_path);
    handle.abort();
}
