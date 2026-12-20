//! ConnectRPC `PluginLifecycle` and `NotificationsPluginService` implementations.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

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

use crate::config::{WebhookNotifyConfig, file_path};
use crate::webhook::{self, WebhookDeliveryError};
use crate::{delivery, policy};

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
    http: Result<reqwest::Client, reqwest::Error>,
    failed: Mutex<BTreeSet<String>>,
}

impl WebhookNotifyPlugin {
    /// Construct a new [`WebhookNotifyPlugin`] from declarative configuration.
    pub fn new(config: WebhookNotifyConfig) -> Self {
        let http = policy::http(&config).build();
        Self::with_client(config, http)
    }

    fn with_client(
        config: WebhookNotifyConfig,
        http: Result<reqwest::Client, reqwest::Error>,
    ) -> Self {
        Self {
            inner: Arc::new(WebhookNotifyInner {
                manifest: build_manifest(&config),
                config,
                http,
                failed: Mutex::default(),
            }),
        }
    }

    fn record_result(&self, channel: &str, delivered: bool) {
        // Only configured channel names may enter the set, even if callers
        // use arbitrary casing for the default channel.
        let key = self
            .inner
            .config
            .channel_urls
            .get_key_value(channel.trim())
            .map_or("", |(name, _)| name.as_str());
        if let Ok(mut failed) = self.inner.failed.lock() {
            if delivered {
                failed.remove(key);
            } else {
                failed.insert(key.to_owned());
            }
        }
    }
}

impl PluginLifecycle for WebhookNotifyPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.inner.manifest
    }

    async fn health_check(&self) -> HealthReport {
        if self.inner.http.is_err() {
            return HealthReport::unhealthy("HTTP client initialization failed");
        }
        let config = &self.inner.config;
        if config.validate().is_err() {
            return HealthReport::unhealthy("invalid webhook configuration");
        }
        if config.default_url.is_none() && config.channel_urls.is_empty() {
            return HealthReport::unhealthy("no webhook target configured");
        }
        if config.signing_secret.is_none() {
            return HealthReport::unhealthy("WEBHOOK_SIGNING_SECRET_FILE is not configured");
        }
        if !self
            .inner
            .failed
            .lock()
            .is_ok_and(|failed| failed.is_empty())
        {
            return HealthReport::degraded("last delivery failed on one or more channels");
        }

        HealthReport::healthy("local signed webhook notifier ready")
            .with_detail(
                "default_url_configured",
                config.default_url.is_some().to_string(),
            )
            .with_detail("channel_count", config.channel_urls.len().to_string())
    }

    async fn validate_config(&self, config: Option<&Struct>) -> ConfigValidation {
        let mut validation = ConfigValidation::ok();

        if let Err(err) = self.inner.config.validate() {
            validation = validation.with_error(err.to_string());
        }

        if self.inner.http.is_err() {
            validation = validation.with_error("HTTP client initialization failed");
        }
        if let Some(cfg) = config {
            if ["signing_secret", "signingSecret", "WEBHOOK_SIGNING_SECRET"]
                .iter()
                .any(|key| cfg.fields.contains_key(*key))
            {
                validation = validation.with_error(
                    "inline `signing_secret` is forbidden; configure `signing_secret_file` with a file:// secret path",
                );
            }
            for key in ["webhook_url", "webhookUrl", "WEBHOOK_URL"] {
                if cfg.fields.contains_key(key)
                    && !string_field(cfg, key)
                        .is_some_and(|url| self.inner.config.validate_target_url(url, key).is_ok())
                {
                    validation = validation.with_error("invalid webhook destination");
                }
            }
            for key in [
                "signing_secret_file",
                "signingSecretFile",
                "private_ca_file",
                "privateCaFile",
                "WEBHOOK_SIGNING_SECRET_FILE",
                "WEBHOOK_PRIVATE_CA_FILE",
            ] {
                if cfg.fields.contains_key(key)
                    && !string_field(cfg, key).is_some_and(|path| file_path(path, key).is_ok())
                {
                    validation =
                        validation.with_error(format!("{key} requires an absolute file:// URI"));
                }
            }
        }

        if self.inner.config.signing_secret.is_none()
            && config
                .and_then(|c| {
                    string_field(c, "signing_secret_file")
                        .or_else(|| string_field(c, "signingSecretFile"))
                })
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
                    "sync.conflict".to_owned(),
                    "playback.failed".to_owned(),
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
        ctx: RequestContext,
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

        let config = &self.inner.config;
        config
            .validate()
            .map_err(|_| ConnectError::permission_denied("invalid webhook destination policy"))?;
        let http = self
            .inner
            .http
            .as_ref()
            .map_err(|_| ConnectError::failed_precondition("HTTP client unavailable"))?;
        let event = webhook::prepare(secret, &req).map_err(|err| match err {
            WebhookDeliveryError::Invalid(msg) => ConnectError::invalid_argument(msg),
            WebhookDeliveryError::Serialization(_) => {
                ConnectError::internal("cannot prepare webhook")
            }
        })?;
        let budget = ctx
            .time_remaining()
            .map_or(config.request_timeout, |remaining| {
                remaining.min(config.request_timeout)
            });
        let result = delivery::deliver(http, config, raw_url, event, budget).await;
        self.record_result(&req.target_channel, result.is_ok());
        result.map(Response::new)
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

#[cfg(test)]
mod tests;

fn string_field<'a>(cfg: &'a Struct, key: &str) -> Option<&'a str> {
    match cfg.fields.get(key).and_then(|v| v.kind.as_ref()) {
        Some(value::Kind::StringValue(s)) => Some(s.as_str()),
        _ => None,
    }
}
