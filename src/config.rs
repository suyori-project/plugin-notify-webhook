//! Configuration loading and scheme/host allowlist enforcement for `suyori-plugin-notify-webhook`.

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::time::Duration;

use suyori_plugin_sdk::{SecretString, read_secret_file};
use thiserror::Error;
use url::Url;

/// Default outbound HTTP request timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;

/// Environment variable specifying the default webhook URL.
pub const ENV_WEBHOOK_URL: &str = "WEBHOOK_URL";
/// Environment variable specifying optional named channel-to-URL mappings.
pub const ENV_WEBHOOK_CHANNEL_URLS: &str = "WEBHOOK_CHANNEL_URLS";
/// Environment variable pointing to a `file://` HMAC-SHA256 signing secret.
pub const ENV_WEBHOOK_SIGNING_SECRET_FILE: &str = "WEBHOOK_SIGNING_SECRET_FILE";
/// Environment variable specifying comma-separated allowed URL schemes (default `https`).
pub const ENV_WEBHOOK_ALLOWED_SCHEMES: &str = "WEBHOOK_ALLOWED_SCHEMES";
/// Environment variable specifying optional comma-separated allowed hosts (`example.com`, `*.example.com`).
pub const ENV_WEBHOOK_ALLOWED_HOSTS: &str = "WEBHOOK_ALLOWED_HOSTS";
/// Environment variable overriding the outbound HTTP request timeout in milliseconds.
pub const ENV_WEBHOOK_TIMEOUT_MS: &str = "WEBHOOK_TIMEOUT_MS";

/// Errors raised while loading or validating [`WebhookNotifyConfig`].
#[derive(Debug, Error)]
pub enum WebhookNotifyConfigError {
    /// Configured URL is invalid or rejected by the scheme/host allowlist.
    #[error("invalid URL for `{field}`: {reason}")]
    InvalidUrl {
        /// Configuration field name.
        field: String,
        /// Safe diagnostic description.
        reason: String,
    },

    /// Failed to read a secret file via `suyori_plugin_sdk::read_secret_file`.
    #[error("secret load failure for `{field}`: {source}")]
    SecretRead {
        /// Configuration field name.
        field: &'static str,
        /// Underlying redacted SDK error.
        #[source]
        source: suyori_plugin_sdk::SdkError,
    },

    /// Integer configuration field could not be parsed or was zero.
    #[error("invalid integer for `{field}`: {reason}")]
    InvalidInteger {
        /// Configuration field name.
        field: &'static str,
        /// Parse or range failure description.
        reason: String,
    },

    /// Channel map or allowlist value could not be parsed.
    #[error("invalid value for `{field}`: {reason}")]
    InvalidValue {
        /// Configuration field name.
        field: &'static str,
        /// Parse or validation failure description.
        reason: String,
    },
}

/// Runtime configuration for `suyori-plugin-notify-webhook`.
#[derive(Debug, Clone)]
pub struct WebhookNotifyConfig {
    /// Default webhook endpoint URL used when `target_channel` is empty or `"default"`.
    pub default_url: Option<String>,
    /// Optional mapping of logical channel names to configured webhook URLs.
    pub channel_urls: HashMap<String, String>,
    /// HMAC-SHA256 signing secret loaded strictly via `file://`.
    pub signing_secret: Option<SecretString>,
    /// Allowed URL schemes (lowercased; default `["https"]`).
    pub allowed_schemes: Vec<String>,
    /// Optional host allowlist (exact hostnames or `*.domain` wildcards).
    pub allowed_hosts: Vec<String>,
    /// Outbound HTTP request timeout.
    pub request_timeout: Duration,
}

impl Default for WebhookNotifyConfig {
    fn default() -> Self {
        Self {
            default_url: None,
            channel_urls: HashMap::new(),
            signing_secret: None,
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

    /// Add or overwrite a named target channel URL mapping.
    pub fn with_channel_url(mut self, channel: impl Into<String>, url: impl Into<String>) -> Self {
        self.channel_urls
            .insert(channel.into().trim().to_owned(), url.into());
        self
    }

    /// Load the HMAC-SHA256 signing secret from a `file://` URI or local path.
    pub fn with_signing_secret_file(
        mut self,
        uri_or_path: &str,
    ) -> Result<Self, WebhookNotifyConfigError> {
        let secret = read_secret_file(uri_or_path).map_err(|source| {
            WebhookNotifyConfigError::SecretRead {
                field: ENV_WEBHOOK_SIGNING_SECRET_FILE,
                source,
            }
        })?;
        self.signing_secret = Some(secret);
        Ok(self)
    }

    /// Override the permitted URL scheme allowlist.
    pub fn with_allowed_schemes<I, S>(mut self, schemes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_schemes = schemes
            .into_iter()
            .map(|s| s.into().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        self
    }

    /// Override the permitted host allowlist (exact hostnames or `*.domain` wildcards).
    pub fn with_allowed_hosts<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_hosts = hosts
            .into_iter()
            .map(|h| h.into().trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        self
    }

    /// Override the outbound HTTP request timeout.
    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    /// Load configuration from process environment variables and `file://` secret paths.
    pub fn from_env() -> Result<Self, WebhookNotifyConfigError> {
        let mut cfg = Self::default();

        if let Some(raw_schemes) = non_empty_env(ENV_WEBHOOK_ALLOWED_SCHEMES) {
            cfg.allowed_schemes = split_csv_lower(&raw_schemes);
        }
        if let Some(raw_hosts) = non_empty_env(ENV_WEBHOOK_ALLOWED_HOSTS) {
            cfg.allowed_hosts = split_csv_lower(&raw_hosts);
        }
        if let Some(url) = non_empty_env(ENV_WEBHOOK_URL) {
            cfg.default_url = Some(url);
        }
        if let Some(raw_channels) = non_empty_env(ENV_WEBHOOK_CHANNEL_URLS) {
            cfg.channel_urls = parse_channel_map(&raw_channels)?;
        }
        if let Some(secret_path) = non_empty_env(ENV_WEBHOOK_SIGNING_SECRET_FILE) {
            cfg = cfg.with_signing_secret_file(&secret_path)?;
        }
        if let Some(raw_timeout) = non_empty_env(ENV_WEBHOOK_TIMEOUT_MS) {
            let ms = raw_timeout.parse::<u64>().map_err(|err| {
                WebhookNotifyConfigError::InvalidInteger {
                    field: ENV_WEBHOOK_TIMEOUT_MS,
                    reason: err.to_string(),
                }
            })?;
            if ms == 0 {
                return Err(WebhookNotifyConfigError::InvalidInteger {
                    field: ENV_WEBHOOK_TIMEOUT_MS,
                    reason: "must be greater than zero".into(),
                });
            }
            cfg.request_timeout = Duration::from_millis(ms);
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate allowlists and every configured webhook destination URL.
    pub fn validate(&self) -> Result<(), WebhookNotifyConfigError> {
        if self.allowed_schemes.is_empty() {
            return Err(WebhookNotifyConfigError::InvalidValue {
                field: ENV_WEBHOOK_ALLOWED_SCHEMES,
                reason: "at least one allowed URL scheme must be configured".into(),
            });
        }
        for scheme in &self.allowed_schemes {
            match scheme.as_str() {
                "http" | "https" => {}
                other => {
                    return Err(WebhookNotifyConfigError::InvalidValue {
                        field: ENV_WEBHOOK_ALLOWED_SCHEMES,
                        reason: format!("unsupported webhook scheme `{other}`"),
                    });
                }
            }
        }
        for pattern in &self.allowed_hosts {
            validate_host_pattern(pattern)?;
        }
        if let Some(default_url) = &self.default_url {
            self.validate_target_url(default_url, ENV_WEBHOOK_URL)?;
        }
        for (channel, url) in &self.channel_urls {
            if channel.trim().is_empty() {
                return Err(WebhookNotifyConfigError::InvalidValue {
                    field: ENV_WEBHOOK_CHANNEL_URLS,
                    reason: "channel name must not be empty".into(),
                });
            }
            self.validate_target_url(url, &format!("channel.{channel}"))?;
        }
        Ok(())
    }

    /// Validate that `raw_url` parses as a valid HTTP/HTTPS URL satisfying scheme & host allowlists.
    pub fn validate_target_url(
        &self,
        raw_url: &str,
        field: &str,
    ) -> Result<Url, WebhookNotifyConfigError> {
        let parsed = Url::parse(raw_url).map_err(|err| WebhookNotifyConfigError::InvalidUrl {
            field: field.to_owned(),
            reason: err.to_string(),
        })?;

        let scheme = parsed.scheme().to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https") {
            return Err(WebhookNotifyConfigError::InvalidUrl {
                field: field.to_owned(),
                reason: format!("unsupported scheme `{scheme}`"),
            });
        }
        if !self
            .allowed_schemes
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&scheme))
        {
            return Err(WebhookNotifyConfigError::InvalidUrl {
                field: field.to_owned(),
                reason: format!("scheme `{scheme}` is not in allowed_schemes"),
            });
        }

        let Some(host) = parsed.host_str() else {
            return Err(WebhookNotifyConfigError::InvalidUrl {
                field: field.to_owned(),
                reason: "URL must contain a host".into(),
            });
        };

        if !self.allowed_hosts.is_empty() && !host_matches_allowlist(host, &self.allowed_hosts) {
            return Err(WebhookNotifyConfigError::InvalidUrl {
                field: field.to_owned(),
                reason: format!("host `{host}` is not in allowed_hosts"),
            });
        }

        Ok(parsed)
    }

    /// Resolve a `target_channel` from a notification request to a configured destination URL.
    pub fn resolve_target_url(&self, target_channel: &str) -> Result<Option<&str>, String> {
        let ch = target_channel.trim();
        if ch.is_empty() {
            return Ok(self.default_url.as_deref());
        }
        if let Some(url) = self.channel_urls.get(ch) {
            return Ok(Some(url.as_str()));
        }
        if ch.eq_ignore_ascii_case("default") {
            return Ok(self.default_url.as_deref());
        }
        Err(format!("unknown webhook target_channel `{ch}`"))
    }

    /// Collect distinct egress host hints from configured URLs and host allowlists.
    pub fn egress_host_hints(&self) -> Vec<String> {
        let mut hosts = BTreeSet::new();
        for url in self.default_url.iter().chain(self.channel_urls.values()) {
            if let Ok(parsed) = Url::parse(url)
                && let Some(host) = parsed.host_str()
            {
                hosts.insert(host.to_ascii_lowercase());
            }
        }
        for host in &self.allowed_hosts {
            hosts.insert(host.to_ascii_lowercase());
        }
        hosts.into_iter().collect()
    }
}

fn validate_host_pattern(pattern: &str) -> Result<(), WebhookNotifyConfigError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(WebhookNotifyConfigError::InvalidValue {
            field: ENV_WEBHOOK_ALLOWED_HOSTS,
            reason: "host allowlist entry must not be empty".into(),
        });
    }
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') {
            return Err(WebhookNotifyConfigError::InvalidValue {
                field: ENV_WEBHOOK_ALLOWED_HOSTS,
                reason: format!("invalid wildcard host pattern `{trimmed}`"),
            });
        }
    } else if trimmed.contains('*') {
        return Err(WebhookNotifyConfigError::InvalidValue {
            field: ENV_WEBHOOK_ALLOWED_HOSTS,
            reason: format!("wildcards are only supported as `*.domain`, got `{trimmed}`"),
        });
    }
    Ok(())
}

/// Match a parsed URL hostname against exact entries or `*.domain` wildcard patterns.
pub(crate) fn host_matches_allowlist(host: &str, allowlist: &[String]) -> bool {
    let normalized = host
        .trim()
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    allowlist.iter().any(|entry| {
        let pat = entry
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_ascii_lowercase();
        if let Some(suffix) = pat.strip_prefix("*.") {
            normalized.len() > suffix.len() + 1
                && normalized.ends_with(suffix)
                && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.'
        } else {
            normalized == pat
        }
    })
}

fn parse_channel_map(raw: &str) -> Result<HashMap<String, String>, WebhookNotifyConfigError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str::<HashMap<String, String>>(trimmed).map_err(|err| {
            WebhookNotifyConfigError::InvalidValue {
                field: ENV_WEBHOOK_CHANNEL_URLS,
                reason: format!("failed to parse JSON channel map: {err}"),
            }
        });
    }

    let mut map = HashMap::new();
    for pair in trimmed.split(',') {
        let entry = pair.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((channel, url)) = entry.split_once('=') else {
            return Err(WebhookNotifyConfigError::InvalidValue {
                field: ENV_WEBHOOK_CHANNEL_URLS,
                reason: format!("expected `channel=url` pair, got `{entry}`"),
            });
        };
        let channel = channel.trim();
        let url = url.trim();
        if channel.is_empty() || url.is_empty() {
            return Err(WebhookNotifyConfigError::InvalidValue {
                field: ENV_WEBHOOK_CHANNEL_URLS,
                reason: "channel and URL in WEBHOOK_CHANNEL_URLS must not be empty".into(),
            });
        }
        map.insert(channel.to_owned(), url.to_owned());
    }
    Ok(map)
}

fn split_csv_lower(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty())
        .collect()
}

fn non_empty_env(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}
