//! Standalone binary entrypoint for `suyori-plugin-notify-webhook`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::net::SocketAddr;

use suyori_plugin_notify_webhook::{WebhookNotifyConfig, build_server};
use suyori_plugin_sdk::bind_axum;
use tracing_subscriber::EnvFilter;

const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8081";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .json()
        .init();

    let raw_addr =
        env::var("SUYORI_LISTEN_ADDR").unwrap_or_else(|_| DEFAULT_LISTEN_ADDR.to_owned());
    let addr: SocketAddr = raw_addr.parse().map_err(|_| "invalid SUYORI_LISTEN_ADDR")?;

    let config = WebhookNotifyConfig::from_env()?;
    bind_axum(addr, build_server(config).into_axum_router())
        .await?
        .serve_until_signal()
        .await?;

    Ok(())
}
