//! Validate operator URLs and bind the HTTP connector to checked DNS answers.

use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, ClientBuilder};
use url::{Host, Url};

use crate::config::{
    ENV_WEBHOOK_ALLOWED_HOSTS, ENV_WEBHOOK_ALLOWED_SCHEMES, ENV_WEBHOOK_PRIVATE_CA_FILE,
    WebhookNotifyConfig, WebhookNotifyConfigError as ConfigError,
};

pub(crate) fn validate_rules(config: &WebhookNotifyConfig) -> Result<(), ConfigError> {
    if config.allowed_schemes.is_empty()
        || config
            .allowed_schemes
            .iter()
            .any(|s| !matches!(s.as_str(), "http" | "https"))
    {
        return Err(ConfigError::new(
            ENV_WEBHOOK_ALLOWED_SCHEMES,
            "expected http or https",
        ));
    }
    for host in &config.allowed_hosts {
        if !valid_domain(host.strip_prefix("*.").unwrap_or(host)) && literal(host).is_none() {
            return Err(ConfigError::new(
                ENV_WEBHOOK_ALLOWED_HOSTS,
                "invalid host pattern",
            ));
        }
    }
    if config.private_ca.is_some()
        && (config.allowed_schemes != ["https"]
            || !matches!(config.allowed_hosts.as_slice(), [name] if valid_domain(name) && literal(name).is_none()))
    {
        return Err(ConfigError::new(
            ENV_WEBHOOK_PRIVATE_CA_FILE,
            "private delivery requires HTTPS and one exact DNS name",
        ));
    }
    Ok(())
}

fn valid_domain(host: &str) -> bool {
    !host.eq_ignore_ascii_case("localhost")
        && !host.to_ascii_lowercase().ends_with(".localhost")
        && host.len() <= 253
        && host.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn literal(text: &str) -> Option<IpAddr> {
    let plain = text
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(text);
    plain.parse().ok()
}

fn allowed_domain(name: &str, hosts: &[String]) -> bool {
    hosts.is_empty()
        || hosts.iter().any(|entry| {
            if let Some(suffix) = entry.strip_prefix("*.") {
                name.strip_suffix(suffix)
                    .is_some_and(|pre| pre.ends_with('.'))
            } else {
                name.eq_ignore_ascii_case(entry)
            }
        })
}

pub(crate) fn validate_url(
    config: &WebhookNotifyConfig,
    raw: &str,
    field: &str,
) -> Result<Url, ConfigError> {
    let denied = || ConfigError::new(field, "webhook destination denied by policy");
    let url = Url::parse(raw).map_err(|_| denied())?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port() == Some(0)
        || !matches!(url.scheme(), "http" | "https")
        || !config.allowed_schemes.iter().any(|s| s == url.scheme())
    {
        return Err(denied());
    }

    let allowed_ip = |ip| {
        config.private_ca.is_none()
            && public(ip)
            && (config.allowed_hosts.is_empty()
                || config.allowed_hosts.iter().any(|s| literal(s) == Some(ip)))
    };
    let allowed = match url.host() {
        Some(Host::Domain(name)) => {
            valid_domain(name) && allowed_domain(name, &config.allowed_hosts)
        }
        Some(Host::Ipv4(ip)) => allowed_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => allowed_ip(IpAddr::V6(ip)),
        None => false,
    };
    if !allowed {
        return Err(denied());
    }
    Ok(url)
}

// Conservative public unicast policy. Block the entire special-purpose prefixes
// (including globally reachable exceptions) in both IANA registries.
// https://www.iana.org/assignments/iana-ipv4-special-registry/
// https://www.iana.org/assignments/iana-ipv6-special-registry/
fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            // Also exclude the Azure platform address.
            // https://learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16
            !v4.is_private()
                && !matches!(
                    v4.octets(),
                    [0 | 127 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [169, 254, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0 | 2, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18 | 19, ..]
                        | [198, 51, 100, _]
                        | [203, 0, 113, _]
                )
        }
        IpAddr::V6(v6) => {
            // Require 2000::/3. This excludes mapped IPv4, NAT64 and link-local addresses.
            let segments = v6.segments();
            (0x2000..=0x3fff).contains(&segments[0])
                && !matches!(
                    segments,
                    [0x2001, 0..=0x01ff | 0x0db8, ..]
                        | [0x2002, ..]
                        | [0x2620, 0x004f, 0x8000, ..]
                        | [0x3fff, 0..=0x0fff, ..]
                )
        }
    }
}

struct ReceiverDns {
    private: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("webhook address denied")]
struct AddressDenied;

impl ReceiverDns {
    fn checked(&self, answers: impl Iterator<Item = SocketAddr>) -> Result<Addrs, AddressDenied> {
        let mut approved = Vec::new();
        for addr in answers {
            let allowed = if self.private {
                matches!(addr.ip(), IpAddr::V4(ip) if ip.is_private())
            } else {
                public(addr.ip())
            };
            if !allowed || approved.len() >= 64 {
                return Err(AddressDenied);
            }
            approved.push(addr);
        }
        if approved.is_empty() {
            return Err(AddressDenied);
        }
        Ok(Box::new(approved.into_iter()))
    }
}

impl Resolve for ReceiverDns {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = Self {
            private: self.private,
        };
        Box::pin(async move {
            // This is the connector's resolver. There is no second DNS lookup
            // between validation and connecting to the resulting SocketAddrs.
            let answers = tokio::net::lookup_host((name.as_str(), 0)).await?;
            Ok(policy.checked(answers)?)
        })
    }
}

pub(crate) fn denied(err: &reqwest::Error) -> bool {
    let mut source = err.source();
    while let Some(cause) = source {
        if cause.is::<AddressDenied>() {
            return true;
        }
        source = cause.source();
    }
    false
}

pub(crate) fn http(config: &WebhookNotifyConfig) -> ClientBuilder {
    let mut builder = Client::builder()
        .use_rustls_tls()
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(config.request_timeout)
        .dns_resolver(Arc::new(ReceiverDns {
            private: config.private_ca.is_some(),
        }))
        // Resolve and check each attempt, even after a keep-alive reply.
        .http1_only()
        .pool_max_idle_per_host(0);
    if let Some(ca) = &config.private_ca {
        builder = builder
            .https_only(true)
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca.clone());
    }
    builder
}

#[cfg(test)]
mod tests;
