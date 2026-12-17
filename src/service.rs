//! ConnectRPC `PluginLifecycle` and `NotificationsPluginService` implementations.

use std::sync::Arc;

use suyori_contracts::CONTRACT_VERSION;
use suyori_contracts::buffa::{EnumValue, MessageField};
use suyori_contracts::buffa_types::google::protobuf::{Struct, value};
use suyori_contracts::connectrpc::{
    ConnectError, Encodable, RequestContext, Response, ServiceRequest, ServiceResult,
};
use suyori_contracts::suyori::common::v1::MediaDomain;
use suyori_contracts::suyori::plugin::v1::{
    GetNotificationCapabilitiesRequest, GetNotificationCapabilitiesResponse,
    NotificationCapabilities, NotificationsPluginService, PluginCategory, PluginManifest,
    SendNotificationRequest, SendNotificationResponse,
};
use suyori_plugin_sdk::{ConfigValidation, HealthReport, ManifestBuilder, PluginLifecycle};

use crate::config::WebhookNotifyConfig;
use crate::webhook::{self, WebhookDeliveryError};

/// Plugin manifest identifier registered with Suyori Core.
pub const PLUGIN_ID: &str = "notify_webhook";
/// Human-readable display name.
pub const PLUGIN_NAME: &str = "Signed HTTP Webhook Notifications";
/// SPDX license identifier matching the repository `LICENSE`.
pub const PLUGIN_LICENSE_SPDX: &str = "AGPL-3.0-or-later";

/// Suyori notification plugin delivering HMAC-SHA256 signed JSON webhooks.
#[derive(Clone)]
pub struct WebhookNotifyPlugin {
    inner: Arc<WebhookNotifyInner>,
}

struct WebhookNotifyInner {
    manifest: PluginManifest,
    config: WebhookNotifyConfig,
    http: Result<reqwest::Client, String>,
}

impl WebhookNotifyPlugin {
    /// Construct a new [`WebhookNotifyPlugin`] from declarative configuration.
    pub fn new(config: WebhookNotifyConfig) -> Self {
        let manifest = build_manifest(&config);
        // Disable redirects so a configured allowlisted endpoint cannot redirect to disallowed hosts.
        let http = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| format!("failed to construct HTTP client: {err}"));

        Self {
            inner: Arc::new(WebhookNotifyInner {
                manifest,
                config,
                http,
            }),
        }
    }

    fn http_client(&self) -> Result<&reqwest::Client, ConnectError> {
        self.inner
            .http
            .as_ref()
            .map_err(|msg| ConnectError::internal(msg.clone()))
    }
}

impl PluginLifecycle for WebhookNotifyPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    async fn health_check(&self) -> HealthReport {
        if self.http_client().is_err() {
            return HealthReport::unhealthy("HTTP client initialization failed");
        }

        if let Err(err) = self.inner.config.validate() {
            return HealthReport::unhealthy(format!("invalid webhook configuration: {err}"));
        }

        let has_target =
            self.inner.config.default_url.is_some() || !self.inner.config.channel_urls.is_empty();
        let has_secret = self.inner.config.signing_secret.is_some();

        if !has_target {
            return HealthReport::degraded("no WEBHOOK_URL or WEBHOOK_CHANNEL_URLS configured")
                .with_detail(
                    "allowed_schemes",
                    self.inner.config.allowed_schemes.join(","),
                );
        }

        if !has_secret {
            return HealthReport::degraded("WEBHOOK_SIGNING_SECRET_FILE is not configured")
                .with_detail(
                    "channel_count",
                    self.inner.config.channel_urls.len().to_string(),
                );
        }

        HealthReport::healthy("signed webhook notifier ready")
            .with_detail(
                "default_url_configured",
                self.inner.config.default_url.is_some().to_string(),
            )
            .with_detail(
                "channel_count",
                self.inner.config.channel_urls.len().to_string(),
            )
            .with_detail(
                "allowed_schemes",
                self.inner.config.allowed_schemes.join(","),
            )
    }

    async fn validate_config(&self, config: Option<&Struct>) -> ConfigValidation {
        let mut validation = ConfigValidation::ok();

        if let Err(err) = self.inner.config.validate() {
            validation = validation.with_error(err.to_string());
        }

        if let Some(cfg) = config {
            if cfg.fields.contains_key("signing_secret") {
                validation = validation.with_error(
                    "inline `signing_secret` is forbidden; configure `signing_secret_file` with a file:// secret path",
                );
            }
            if let Some(raw_url) = string_field(cfg, "webhook_url")
                && let Err(err) = self
                    .inner
                    .config
                    .validate_target_url(raw_url, "webhook_url")
            {
                validation = validation.with_error(err.to_string());
            }
            if let Some(secret_file) = string_field(cfg, "signing_secret_file")
                && !secret_file.starts_with("file://")
            {
                validation = validation.with_warning(
                    "`signing_secret_file` should use an explicit file:// secret URI",
                );
            }
        }

        if self.inner.config.signing_secret.is_none()
            && config
                .and_then(|c| string_field(c, "signing_secret_file"))
                .is_none()
        {
            validation = validation.with_warning(
                "WEBHOOK_SIGNING_SECRET_FILE is not set; sending webhooks requires a signing secret",
            );
        }

        validation
    }
}

impl NotificationsPluginService for WebhookNotifyPlugin {
    async fn get_notification_capabilities<'a>(
        &'a self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, GetNotificationCapabilitiesRequest>,
    ) -> ServiceResult<impl Encodable<GetNotificationCapabilitiesResponse> + Send + use<'a>> {
        Ok(Response::new(GetNotificationCapabilitiesResponse {
            capabilities: MessageField::some(NotificationCapabilities {
                supported_event_types: vec![
                    "episode.available".to_owned(),
                    "movie.available".to_owned(),
                    "library.sync_completed".to_owned(),
                    "library.sync_failed".to_owned(),
                    "watch_together.invite".to_owned(),
                    "plugin.health_degraded".to_owned(),
                    "system.alert".to_owned(),
                    "*".to_owned(),
                ],
                supports_markdown: true,
                supports_images: true,
                ..Default::default()
            }),
            ..Default::default()
        }))
    }

    async fn send_notification<'a>(
        &'a self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, SendNotificationRequest>,
    ) -> ServiceResult<impl Encodable<SendNotificationResponse> + Send + use<'a>> {
        let req = request.to_owned_message();
        if req.event_type.trim().is_empty() {
            return Err(ConnectError::invalid_argument(
                "event_type must not be empty",
            ));
        }
        if req.title.trim().is_empty() && req.body.trim().is_empty() {
            return Err(ConnectError::invalid_argument(
                "at least one of title or body must be non-empty",
            ));
        }

        let secret = self.inner.config.signing_secret.as_ref().ok_or_else(|| {
            ConnectError::failed_precondition("WEBHOOK_SIGNING_SECRET_FILE is not configured")
        })?;

        let raw_url = self
            .inner
            .config
            .resolve_target_url(&req.target_channel)
            .map_err(ConnectError::invalid_argument)?
            .ok_or_else(|| ConnectError::failed_precondition("no webhook target URL configured"))?;

        let target_url = self
            .inner
            .config
            .validate_target_url(raw_url, "target_url")
            .map_err(|err| ConnectError::permission_denied(err.to_string()))?;

        let http = self.http_client()?;
        let response = webhook::deliver_webhook(http, &target_url, secret, &req)
            .await
            .map_err(map_error)?;

        Ok(Response::new(response))
    }
}

fn build_manifest(config: &WebhookNotifyConfig) -> PluginManifest {
    let mut builder = ManifestBuilder::new(
        PLUGIN_ID,
        PLUGIN_NAME,
        env!("CARGO_PKG_VERSION"),
        PLUGIN_LICENSE_SPDX,
    )
    .category(PluginCategory::PLUGIN_CATEGORY_NOTIFICATIONS)
    .domain(MediaDomain::MEDIA_DOMAIN_ANIME)
    .domain(MediaDomain::MEDIA_DOMAIN_SHOW)
    .domain(MediaDomain::MEDIA_DOMAIN_MOVIE)
    .supports_batching(false);

    for host in config.egress_host_hints() {
        builder = builder.egress_host(host);
    }

    builder.build().unwrap_or_else(|_| PluginManifest {
        id: PLUGIN_ID.to_owned(),
        name: PLUGIN_NAME.to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        contract_version: CONTRACT_VERSION.to_owned(),
        license_spdx: PLUGIN_LICENSE_SPDX.to_owned(),
        categories: vec![EnumValue::from(
            PluginCategory::PLUGIN_CATEGORY_NOTIFICATIONS,
        )],
        supported_domains: vec![
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_ANIME),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_SHOW),
            EnumValue::from(MediaDomain::MEDIA_DOMAIN_MOVIE),
        ],
        egress_hosts_hint: config.egress_host_hints(),
        supports_batching: false,
        ..Default::default()
    })
}

fn map_error(err: WebhookDeliveryError) -> ConnectError {
    match err {
        WebhookDeliveryError::Serialization(msg) => ConnectError::internal(msg),
        WebhookDeliveryError::RateLimited(msg) => ConnectError::resource_exhausted(msg),
        WebhookDeliveryError::Delivery(msg) => ConnectError::unavailable(msg),
    }
}

fn string_field<'a>(cfg: &'a Struct, key: &str) -> Option<&'a str> {
    match cfg.fields.get(key).and_then(|v| v.kind.as_ref()) {
        Some(value::Kind::StringValue(s)) => Some(s.as_str()),
        _ => None,
    }
}
