//! Serve the actual plugin and an HTTP receiver on independent TCP ports.
//! Only this test harness replaces DNS for its reserved fixture hostname.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::post;
use http::Uri;
use suyori_contracts::connectrpc::client::{ClientConfig, HttpClient};
use suyori_contracts::connectrpc::{ConnectError, Protocol};
use suyori_contracts::suyori::common::v1::HealthState;
use suyori_contracts::suyori::plugin::v1::{
    NotificationsPluginServiceClient, SendNotificationRequest, SendNotificationResponse,
};
use suyori_plugin_sdk::{PluginLifecycle, SecretString, bind_axum, build_http_client};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use crate::{WebhookNotifyConfig, WebhookNotifyPlugin, policy};

pub const TEST_KEY: &str = "webhook-test-signing-fixture";
pub const RECEIVER: &str = "receiver.test";

#[derive(Debug, Clone)]
pub struct Captured {
    pub headers: HeaderMap,
    pub path: String,
    pub body: Bytes,
    pub at: Instant,
}

struct Receiver {
    replies: VecDeque<Response>,
    requests: Vec<Captured>,
}

async fn handle(
    State(state): State<Arc<Mutex<Receiver>>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut receiver = state.lock().unwrap();
    receiver.requests.push(Captured {
        headers,
        path: uri.path().to_owned(),
        body,
        at: Instant::now(),
    });
    receiver
        .replies
        .pop_front()
        .unwrap_or_else(|| reply(StatusCode::BAD_REQUEST))
}

pub fn reply(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap()
}

pub fn event() -> SendNotificationRequest {
    SendNotificationRequest {
        event_id: "evt-001".into(),
        event_type: "episode.available".into(),
        title: "New episode".into(),
        body: "Episode 12 is available.".into(),
        image_url: "https://images.example/poster.jpg".into(),
        metadata: [
            ("episode".to_owned(), "12".to_owned()),
            ("domain".to_owned(), "anime".to_owned()),
        ]
        .into_iter()
        .collect(),
        ..Default::default()
    }
}

pub struct Fixture {
    _tasks: JoinSet<()>,
    receiver: Arc<Mutex<Receiver>>,
    pub client: NotificationsPluginServiceClient<HttpClient>,
    plugin: WebhookNotifyPlugin,
}

impl Fixture {
    pub async fn start(replies: Vec<Response>) -> Self {
        Self::with_timeout(replies, Duration::from_secs(5)).await
    }

    pub async fn with_timeout(replies: Vec<Response>, timeout: Duration) -> Self {
        let mut tasks = JoinSet::new();
        let receiver = Arc::new(Mutex::new(Receiver {
            replies: replies.into(),
            requests: Vec::new(),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = Router::new()
            .fallback(post(handle))
            .with_state(receiver.clone());
        tasks.spawn(async move { axum::serve(listener, router).await.unwrap() });
        let mut config = WebhookNotifyConfig::default()
            .with_allowed_schemes(["http"])
            .with_allowed_hosts([RECEIVER])
            .with_default_url(format!("http://{RECEIVER}:{}/default", addr.port()))
            .with_channel_url(
                "alerts",
                format!("http://{RECEIVER}:{}/alerts", addr.port()),
            )
            .with_request_timeout(timeout);
        config.signing_secret = Some(SecretString::new(TEST_KEY));
        let http = policy::http(&config).resolve(RECEIVER, addr).build();
        let plugin = WebhookNotifyPlugin::with_client(config, http);
        let server = bind_axum(
            "127.0.0.1:0".parse().unwrap(),
            crate::server(plugin.clone()).into_axum_router(),
        )
        .await
        .unwrap();
        let uri: Uri = format!("http://{}", server.local_addr()).parse().unwrap();
        tasks.spawn(async move { server.serve_until(std::future::pending()).await.unwrap() });
        let transport = build_http_client(&uri).unwrap();
        let client = NotificationsPluginServiceClient::new(
            transport,
            ClientConfig::new(uri).with_protocol(Protocol::Connect),
        );
        Self {
            _tasks: tasks,
            receiver,
            client,
            plugin,
        }
    }

    pub async fn send(
        &self,
        request: SendNotificationRequest,
    ) -> Result<SendNotificationResponse, ConnectError> {
        self.client
            .send_notification(request)
            .await
            .map(|r| r.into_view().to_owned_message())
    }

    pub async fn health(&self) -> HealthState {
        self.plugin.health_check().await.state
    }

    pub fn captured(&self) -> Vec<Captured> {
        self.receiver.lock().unwrap().requests.clone()
    }
}
