# Third-Party Notices

`suyori-project/plugin-notify-webhook` is licensed under `AGPL-3.0-or-later`.

CI checks the following direct dependencies with `cargo-deny` and [`deny.toml`](deny.toml).

- `suyori-contracts`, `suyori-plugin-sdk` (`MIT OR Apache-2.0`) — Generated Suyori v1 ConnectRPC contracts and plugin runtime SDK
- `hmac`, `sha2` (`MIT OR Apache-2.0`) — Pure-Rust HMAC-SHA256 webhook payload signing and verification
- `reqwest`, `url` (`MIT OR Apache-2.0`) — Async HTTP/TLS client (using `rustls`) and URL parsing
- `tokio`, `tracing-subscriber` (`MIT`) — Async runtime and structured logging
- `serde`, `serde_json`, `time`, `thiserror` (`MIT OR Apache-2.0`) — Serialization, RFC 3339 timestamps, and error types
- `getrandom`, `httpdate` (`MIT OR Apache-2.0`) — Fallback event identifiers and HTTP date parsing
- `axum` (`MIT`, tests) — Local HTTP receiver
- `http`, `futures-util`, `tempfile` (`MIT OR Apache-2.0`, tests) — Request types, response streams and temporary test files
