# Repository Instructions (`plugin-notify-webhook`)

## Scope
Official Suyori notification plugin (`AGPL-3.0-or-later`) implementing `suyori.plugin.v1.PluginService` and `suyori.plugin.v1.NotificationsPluginService` over ConnectRPC for HMAC-SHA256 signed HTTP webhook delivery.

## Architectural Rules
- Keep this plugin a thin protocol mediator delivering signed JSON payloads to operator-configured webhook endpoints; event triggering, deduplication, and user notification preferences remain in `suyori-core`.
- Enforce scheme and host allowlisting before every outbound request and disable automatic HTTP redirects to prevent SSRF bypasses.
- Load signing secrets strictly via `file://` secret files (`suyori_plugin_sdk::read_secret_file`) wrapped in `SecretString`; never log signing secrets or allow inline secrets in config validation.
- Enforce `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, and zero `.unwrap()` / `.expect()` in production library and binary code.
- Use `reqwest` with `rustls-tls`, `hmac`, `sha2`, and `time`; avoid OpenSSL and banned crates (`serde_yml`, `chrono`).
- Expose both `pub fn build_router(config: WebhookNotifyConfig) -> Router` in `src/lib.rs` and a standalone binary in `src/main.rs`.

## Validation
Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, and `cargo-deny check`, and sign commits (`git commit -S`).
