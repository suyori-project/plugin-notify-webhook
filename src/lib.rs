//! Official Suyori signed HTTP webhook notification plugin.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod service;
pub mod webhook;

use std::sync::Arc;

use suyori_contracts::connectrpc::Router;
use suyori_contracts::suyori::plugin::v1::NotificationsPluginServiceExt;
use suyori_plugin_sdk::PluginServer;

pub use config::{WebhookNotifyConfig, WebhookNotifyConfigError};
pub use service::{PLUGIN_ID, PLUGIN_LICENSE_SPDX, PLUGIN_NAME, WebhookNotifyPlugin};
pub use webhook::{
    EVENT_ID_HEADER, EVENT_TYPE_HEADER, SIGNATURE_HEADER, WEBHOOK_SCHEMA_VERSION,
    WebhookEventPayload, compute_signature_header, verify_signature_header,
};

/// Assemble a ConnectRPC [`Router`] exposing `PluginService` and `NotificationsPluginService`.
///
/// Suitable for mounting in-process inside `plugin-runner` or testing in memory.
pub fn build_router(config: WebhookNotifyConfig) -> Router {
    let plugin = WebhookNotifyPlugin::new(config);
    let shared = Arc::new(plugin.clone());
    PluginServer::with_lifecycle(plugin)
        .register(|router| NotificationsPluginServiceExt::register(shared, router))
        .into_router()
}
