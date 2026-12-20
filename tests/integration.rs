//! Public server surface over actual TCP, including fail-closed delivery calls.

use http::Uri;
use std::io::Write;
use std::time::Duration;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::{Struct, Value, value};
use suyori_contracts::connectrpc::client::{ClientConfig, HttpClient};
use suyori_contracts::connectrpc::{ConnectError, ErrorCode, Protocol};
use suyori_contracts::suyori::common::v1::{HealthState, MediaDomain};
use suyori_contracts::suyori::plugin::v1::{
    GetManifestRequest, GetNotificationCapabilitiesRequest, HealthCheckRequest,
    NotificationsPluginServiceClient, PluginCategory, PluginServiceClient, SendNotificationRequest,
    ValidateConfigRequest,
};
use suyori_plugin_notify_webhook::{PLUGIN_ID, WebhookNotifyConfig, build_server};
use suyori_plugin_sdk::{bind_axum, build_http_client, conformance::assert_plugin_conformance_tcp};
use tokio::sync::oneshot;

fn signed() -> WebhookNotifyConfig {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    writeln!(file, "webhook-test-signing-fixture").unwrap();
    WebhookNotifyConfig::default()
        .with_signing_secret_file(&format!("file://{}", file.path().display()))
        .unwrap()
}

struct Server {
    plugin: PluginServiceClient<HttpClient>,
    notify: NotificationsPluginServiceClient<HttpClient>,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start(config: WebhookNotifyConfig) -> Self {
        let server = bind_axum(
            "127.0.0.1:0".parse().unwrap(),
            build_server(config).into_axum_router(),
        )
        .await
        .unwrap();
        let addr = server.local_addr();
        let (stop, done) = oneshot::channel();
        let task = tokio::spawn(async move {
            server
                .serve_until(async {
                    let _ = done.await;
                })
                .await
                .unwrap();
        });
        assert_plugin_conformance_tcp(addr).await.unwrap();
        let uri: Uri = format!("http://{addr}").parse().unwrap();
        let transport = build_http_client(&uri).unwrap();
        let client = ClientConfig::new(uri).with_protocol(Protocol::Connect);
        Self {
            plugin: PluginServiceClient::new(transport.clone(), client.clone()),
            notify: NotificationsPluginServiceClient::new(transport, client),
            task,
            stop,
        }
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), self.task)
            .await
            .unwrap()
            .unwrap();
    }

    async fn refusal(&self, channel: &str) -> ConnectError {
        self.notify
            .send_notification(SendNotificationRequest {
                event_type: "system.alert".into(),
                title: "Rejected".into(),
                target_channel: channel.into(),
                ..Default::default()
            })
            .await
            .expect_err("must fail without posting")
    }
}

#[tokio::test]
async fn tcp_manifest_health_capabilities_and_validation() {
    let server =
        Server::start(signed().with_default_url("https://receiver.example/redact-me")).await;
    let manifest = server
        .plugin
        .get_manifest(GetManifestRequest::default())
        .await
        .unwrap()
        .into_view()
        .to_owned_message()
        .manifest
        .into_option()
        .unwrap();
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
    assert_eq!(manifest.egress_hosts_hint, ["receiver.example"]);
    let health = server
        .plugin
        .health_check(HealthCheckRequest::default())
        .await
        .unwrap()
        .into_view()
        .to_owned_message();
    assert_eq!(
        health.state,
        EnumValue::from(HealthState::HEALTH_STATE_HEALTHY)
    );
    assert!(!format!("{health:?}").contains("redact-me"));

    let caps = server
        .notify
        .get_notification_capabilities(GetNotificationCapabilitiesRequest::default())
        .await
        .unwrap()
        .into_view()
        .to_owned_message()
        .capabilities
        .into_option()
        .unwrap();
    assert!(caps.supports_markdown && caps.supports_images);
    for event in [
        "episode.available",
        "sync.conflict",
        "playback.failed",
        "plugin.health_degraded",
    ] {
        assert!(caps.supported_event_types.iter().any(|t| t == event));
    }

    for (key, data) in [
        ("signing_secret", "redact-me"),
        ("WEBHOOK_SIGNING_SECRET", "redact-me"),
        ("WEBHOOK_SIGNING_SECRET_FILE", "redact-me"),
        ("signingSecret", "redact-me"),
        ("signing_secret_file", "redact-me"),
        ("signingSecretFile", "file://relative/redact-me"),
        ("webhook_url", "https://127.0.0.1/redact-me"),
        ("webhookUrl", "https://redact-me@receiver.example/"),
    ] {
        let cfg = Struct {
            fields: [(
                key.to_owned(),
                Value {
                    kind: Some(value::Kind::StringValue(data.into())),
                    ..Default::default()
                },
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let validation = server
            .plugin
            .validate_config(ValidateConfigRequest {
                config: MessageField::some(cfg),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_view()
            .to_owned_message();
        assert!(!validation.valid);
        assert!(!format!("{validation:?}").contains("redact-me"));
    }
    let err = server.refusal("https://127.0.0.1/redact-me").await;
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(!format!("{err:?}").contains("redact-me"));
    server.stop().await;
}

#[tokio::test]
async fn invalid_destinations_and_unsigned_requests_never_connect() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = format!("http://{}/redact-me", listener.local_addr().unwrap());
    for config in [
        signed().with_default_url(&local),
        signed()
            .with_allowed_schemes(["http"])
            .with_allowed_hosts(["127.0.0.1"])
            .with_default_url(&local),
        signed()
            .with_allowed_hosts(["*.example.org"])
            .with_default_url("https://hooks.example/redact-me"),
    ] {
        let server = Server::start(config).await;
        let err = server.refusal("").await;
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(!format!("{err:?}").contains("redact-me"));
        server.stop().await;
    }
    let server = Server::start(
        WebhookNotifyConfig::default().with_default_url("https://receiver.example/redact-me"),
    )
    .await;
    let state = server
        .plugin
        .health_check(HealthCheckRequest::default())
        .await
        .unwrap()
        .into_view()
        .to_owned_message()
        .state;
    assert_eq!(state, EnumValue::from(HealthState::HEALTH_STATE_UNHEALTHY));
    assert_eq!(server.refusal("").await.code, ErrorCode::FailedPrecondition);
    server.stop().await;
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}

#[test]
fn config_redacts_targets_and_enforces_secret_uri_and_budget() {
    let cfg = signed()
        .with_default_url("https://receiver.example/redact-me")
        .with_channel_url("alerts", "https://receiver.example/alerts?key=redact-me");
    assert!(!format!("{cfg:?}").contains("redact-me"));
    for value in [
        "inline",
        "file://relative",
        "/etc/secret",
        "file:///missing/redact-me",
    ] {
        let err = cfg.clone().with_signing_secret_file(value).unwrap_err();
        assert!(!format!("{err:?}").contains("redact-me"));
    }
    assert!(
        cfg.clone()
            .with_request_timeout(Duration::ZERO)
            .validate()
            .is_err()
    );
    assert!(
        cfg.with_request_timeout(Duration::from_secs(61))
            .validate()
            .is_err()
    );
}
