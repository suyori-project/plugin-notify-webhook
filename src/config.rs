//! Operator-configured destinations and file-backed webhook credentials.

use std::collections::{BTreeSet, HashMap};
use std::{env, fmt, time::Duration};

use reqwest::Certificate;
use suyori_plugin_sdk::{SecretString, read_secret_file};
use thiserror::Error;
use url::Url;

use crate::policy;

/// Default total delivery budget in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// Default webhook destination.
pub const ENV_WEBHOOK_URL: &str = "WEBHOOK_URL";
/// Named channel-to-URL mappings.
pub const ENV_WEBHOOK_CHANNEL_URLS: &str = "WEBHOOK_CHANNEL_URLS";
/// Mounted HMAC-SHA256 signing secret.
pub const ENV_WEBHOOK_SIGNING_SECRET_FILE: &str = "WEBHOOK_SIGNING_SECRET_FILE";
/// Allowed URL schemes (default HTTPS only).
pub const ENV_WEBHOOK_ALLOWED_SCHEMES: &str = "WEBHOOK_ALLOWED_SCHEMES";
/// Optional host allowlist.
pub const ENV_WEBHOOK_ALLOWED_HOSTS: &str = "WEBHOOK_ALLOWED_HOSTS";
/// Private receiver's exclusive trust root.
pub const ENV_WEBHOOK_PRIVATE_CA_FILE: &str = "WEBHOOK_PRIVATE_CA_FILE";
/// Total outbound delivery budget in milliseconds.
pub const ENV_WEBHOOK_TIMEOUT_MS: &str = "WEBHOOK_TIMEOUT_MS";

/// Invalid field with a diagnostic that never includes the field's value.
#[derive(Debug, Error)]
#[error("invalid {field}: {reason}")]
pub struct WebhookNotifyConfigError {
    field: String,
    reason: &'static str,
}

impl WebhookNotifyConfigError {
    pub(crate) fn new(field: &str, reason: &'static str) -> Self {
        Self {
            field: field.to_owned(),
            reason,
        }
    }
}

/// Runtime configuration for `suyori-plugin-notify-webhook`.
#[derive(Clone)]
pub struct WebhookNotifyConfig {
    /// Default URL for requests without a named channel.
    pub default_url: Option<String>,
    /// Named destination URLs.
    pub channel_urls: HashMap<String, String>,
    /// Permitted URL schemes.
    pub allowed_schemes: Vec<String>,
    /// Optional exact hostnames or `*.domain` patterns.
    pub allowed_hosts: Vec<String>,
    /// Total time for delivery, including DNS, retries and response handling.
    pub request_timeout: Duration,
    pub(crate) signing_secret: Option<SecretString>,
    pub(crate) private_ca: Option<Certificate>,
}

impl fmt::Debug for WebhookNotifyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookNotifyConfig")
            .field("has_default", &self.default_url.is_some())
            .field("channels", &self.channel_urls.len())
            .field("private", &self.private_ca.is_some())
            .field("request_timeout", &self.request_timeout)
            .finish_non_exhaustive()
    }
}

impl Default for WebhookNotifyConfig {
    fn default() -> Self {
        Self {
            default_url: None,
            channel_urls: HashMap::new(),
            signing_secret: None,
            private_ca: None,
            allowed_schemes: vec!["https".to_owned()],
            allowed_hosts: Vec::new(),
            request_timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
        }
    }
}

impl WebhookNotifyConfig {
    /// Set the default webhook target URL.
    pub fn with_default_url(mut self, url: impl Into<String>) -> Self {
        self.default_url = Some(url.into());
        self
    }

    /// Add or overwrite a named channel.
    pub fn with_channel_url(mut self, channel: impl Into<String>, url: impl Into<String>) -> Self {
        self.channel_urls
            .insert(channel.into().trim().to_owned(), url.into());
        self
    }

    /// Read the HMAC key from a mounted `file:///` URI.
    pub fn with_signing_secret_file(mut self, uri: &str) -> Result<Self, WebhookNotifyConfigError> {
        let field = ENV_WEBHOOK_SIGNING_SECRET_FILE;
        file_path(uri, field)?;
        self.signing_secret = Some(
            read_secret_file(uri)
                .map_err(|_| WebhookNotifyConfigError::new(field, "cannot read signing secret"))?,
        );
        Ok(self)
    }

    /// Restrict delivery to a single RFC 1918 HTTPS receiver with its own CA.
    pub fn with_private_ca_file(mut self, uri: &str) -> Result<Self, WebhookNotifyConfigError> {
        let field = ENV_WEBHOOK_PRIVATE_CA_FILE;
        let path = file_path(uri, field)?;
        let invalid =
            || WebhookNotifyConfigError::new(field, "expected one mounted PEM certificate");
        let bytes = std::fs::read(path).map_err(|_| invalid())?;
        let mut roots = Certificate::from_pem_bundle(&bytes).map_err(|_| invalid())?;
        if roots.len() != 1 {
            return Err(invalid());
        }
        self.private_ca = roots.pop();
        Ok(self)
    }

    /// Override the scheme allowlist.
    pub fn with_allowed_schemes(
        mut self,
        schemes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_schemes = normalized(schemes);
        self
    }

    /// Override the host allowlist.
    pub fn with_allowed_hosts(
        mut self,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_hosts = normalized(hosts);
        self
    }

    /// Set the total delivery budget.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Load and validate the environment without contacting any destination.
    pub fn from_env() -> Result<Self, WebhookNotifyConfigError> {
        let mut cfg = Self::default();
        if let Some(raw) = setting(ENV_WEBHOOK_ALLOWED_SCHEMES)? {
            cfg = cfg.with_allowed_schemes(raw.split(','));
        }
        if let Some(raw) = setting(ENV_WEBHOOK_ALLOWED_HOSTS)? {
            cfg = cfg.with_allowed_hosts(raw.split(','));
        }
        cfg.default_url = setting(ENV_WEBHOOK_URL)?;
        if let Some(raw) = setting(ENV_WEBHOOK_CHANNEL_URLS)? {
            cfg.channel_urls = parse_channel_map(&raw)?;
        }
        if let Some(path) = setting(ENV_WEBHOOK_SIGNING_SECRET_FILE)? {
            cfg = cfg.with_signing_secret_file(&path)?;
        }
        if let Some(path) = setting(ENV_WEBHOOK_PRIVATE_CA_FILE)? {
            cfg = cfg.with_private_ca_file(&path)?;
        }
        if let Some(raw) = setting(ENV_WEBHOOK_TIMEOUT_MS)? {
            cfg.request_timeout =
                Duration::from_millis(raw.parse().map_err(|_| invalid_timeout())?);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate the local settings, without DNS or any outbound request.
    pub fn validate(&self) -> Result<(), WebhookNotifyConfigError> {
        if !(Duration::from_millis(1)..=Duration::from_secs(60)).contains(&self.request_timeout) {
            return Err(invalid_timeout());
        }
        policy::validate_rules(self)?;
        if let Some(url) = &self.default_url {
            self.validate_target_url(url, ENV_WEBHOOK_URL)?;
        }
        for (channel, url) in &self.channel_urls {
            if channel.trim().is_empty() || channel.trim() != channel {
                return Err(WebhookNotifyConfigError::new(
                    ENV_WEBHOOK_CHANNEL_URLS,
                    "invalid channel name",
                ));
            }
            self.validate_target_url(url, ENV_WEBHOOK_CHANNEL_URLS)?;
        }
        Ok(())
    }

    /// Validate a configured URL. Domain answers are checked by the HTTP resolver.
    pub fn validate_target_url(
        &self,
        raw_url: &str,
        field: &str,
    ) -> Result<Url, WebhookNotifyConfigError> {
        policy::validate_url(self, raw_url, field)
    }

    /// Look up a configured channel. Requests cannot provide a destination URL.
    pub fn resolve_target_url(&self, target_channel: &str) -> Result<Option<&str>, String> {
        let name = target_channel.trim();
        if let Some(url) = self.channel_urls.get(name) {
            return Ok(Some(url.as_str()));
        }
        if name.is_empty() || name.eq_ignore_ascii_case("default") {
            return Ok(self.default_url.as_deref());
        }
        Err("unknown webhook target_channel".to_owned())
    }

    /// Collect distinct egress host hints for the manifest.
    pub fn egress_host_hints(&self) -> Vec<String> {
        let mut hosts = BTreeSet::new();
        for url in self.default_url.iter().chain(self.channel_urls.values()) {
            if let Ok(parsed) = self.validate_target_url(url, ENV_WEBHOOK_URL)
                && let Some(host) = parsed.host_str()
            {
                hosts.insert(host.to_ascii_lowercase());
            }
        }
        hosts.into_iter().collect()
    }
}

fn invalid_timeout() -> WebhookNotifyConfigError {
    WebhookNotifyConfigError::new(ENV_WEBHOOK_TIMEOUT_MS, "expected 1 to 60000 milliseconds")
}

pub(crate) fn file_path<'a>(
    uri: &'a str,
    field: &str,
) -> Result<&'a str, WebhookNotifyConfigError> {
    uri.strip_prefix("file://")
        .filter(|path| path.starts_with('/') && path.len() > 1)
        .ok_or_else(|| WebhookNotifyConfigError::new(field, "expected file:///absolute/path"))
}

fn parse_channel_map(raw: &str) -> Result<HashMap<String, String>, WebhookNotifyConfigError> {
    let invalid = || {
        WebhookNotifyConfigError::new(
            ENV_WEBHOOK_CHANNEL_URLS,
            "expected a JSON object or channel=url pairs",
        )
    };
    if raw.starts_with('{') {
        return serde_json::from_str(raw).map_err(|_| invalid());
    }
    raw.split(',')
        .map(|pair| {
            let (name, url) = pair.split_once('=').ok_or_else(invalid)?;
            Ok((name.trim().to_owned(), url.trim().to_owned()))
        })
        .collect()
}

fn normalized(values: impl IntoIterator<Item = impl Into<String>>) -> Vec<String> {
    values
        .into_iter()
        .map(|s| s.into().trim().to_ascii_lowercase())
        .collect()
}

fn setting(name: &'static str) -> Result<Option<String>, WebhookNotifyConfigError> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value.trim().to_owned())),
        Err(env::VarError::NotPresent) => Ok(None),
        _ => Err(WebhookNotifyConfigError::new(
            name,
            "expected a non-empty UTF-8 value",
        )),
    }
}
