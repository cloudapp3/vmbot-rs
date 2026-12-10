//! `axum` HTTP Webhook server mounting [`crate::runtime::WebhookIngestor`] + `/healthz`.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use tgbot_rs::Bot;
use tgbot_rs::methods::SetWebhookParams;
use tokio::net::TcpListener;
use tracing::info;

use crate::config::Config;
use crate::runtime::{
    DEFAULT_MAX_WEBHOOK_BODY_BYTES, UpdateKind, UpdateProcessor, WEBHOOK_SECRET_HEADER,
    WebhookIngestor,
};

/// Start the `axum` webhook listener, optionally registering `setWebhook` on startup,
/// and drain in-flight workers on `shutdown`.
pub async fn run_webhook_server<P, S>(
    cfg: &Config,
    bot: &Bot,
    processor: Arc<P>,
    allowed: &[UpdateKind],
    shutdown: S,
) -> Result<(), String>
where
    P: UpdateProcessor,
    S: Future<Output = ()> + Send + 'static,
{
    let addr = cfg
        .webhook_addr
        .as_deref()
        .ok_or_else(|| "webhook_addr is empty".to_owned())?;

    if let Some(ref public_url) = cfg.webhook_url {
        let allowed_names: Vec<String> = allowed.iter().map(|k| k.as_str().to_owned()).collect();
        let params = SetWebhookParams::new(public_url)
            .secret_token(&cfg.webhook_secret)
            .allowed_updates(allowed_names);
        bot.set_webhook(&params)
            .await
            .map_err(|e| format!("register telegram webhook failed: {e}"))?;
        info!(url = %public_url, "registered telegram webhook");
    }

    let ingestor = Arc::new(WebhookIngestor::new(
        processor,
        cfg.webhook_secret.clone(),
        cfg.workers,
        cfg.queue_size,
        cfg.handler_timeout,
    ));

    let router = build_webhook_router(&cfg.webhook_path, ingestor.clone());
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind webhook address {addr}: {e}"))?;

    info!(addr = %addr, path = %cfg.webhook_path, "starting vmbot-rs webhook server");
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| format!("webhook server exited with error: {e}"))?;

    if let Ok(owned) = Arc::try_unwrap(ingestor) {
        let _ = owned.shutdown(Duration::from_secs(10)).await;
    }
    Ok(())
}

pub fn build_webhook_router(webhook_path: &str, ingestor: Arc<WebhookIngestor>) -> Router {
    Router::new()
        .route(webhook_path, post(handle_telegram_webhook))
        .route("/healthz", get(handle_healthz))
        .layer(DefaultBodyLimit::max(DEFAULT_MAX_WEBHOOK_BODY_BYTES + 1024))
        .with_state(ingestor)
}

async fn handle_healthz() -> (StatusCode, &'static str) {
    (StatusCode::OK, "ok")
}

async fn handle_telegram_webhook(
    State(ingestor): State<Arc<WebhookIngestor>>,
    headers: HeaderMap,
    body: Bytes,
) -> (StatusCode, String) {
    let secret = headers
        .get(WEBHOOK_SECRET_HEADER)
        .and_then(|v| v.to_str().ok());
    match ingestor.ingest(secret, &body).await {
        Ok(()) => (StatusCode::OK, "ok".to_owned()),
        Err(err) => {
            let status = StatusCode::from_u16(err.status_code())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::runtime::IncomingUpdate;

    use super::*;

    struct CountProcessor {
        gate: Option<Arc<tokio::sync::Notify>>,
        seen: AtomicUsize,
    }

    impl UpdateProcessor for CountProcessor {
        fn process_update<'a>(
            &'a self,
            _upd: IncomingUpdate,
        ) -> Pin<Box<dyn Future<Output = Result<(), tgbot_rs::Error>> + Send + 'a>> {
            Box::pin(async move {
                if let Some(ref g) = self.gate {
                    g.notified().await;
                }
                self.seen.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn axum_webhook_endpoint_enforces_healthz_auth_and_503_backpressure() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let proc = Arc::new(CountProcessor {
            gate: Some(gate.clone()),
            seen: AtomicUsize::new(0),
        });

        let ingestor = Arc::new(WebhookIngestor::new(
            proc.clone(),
            "wh_secret_123",
            1,
            1,
            Duration::from_secs(5),
        ));
        let router = build_webhook_router("/telegram/webhook", ingestor);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let srv = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });

        let client = reqwest::Client::new();
        let health = client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), 200);

        let unauth = client
            .post(format!("http://{addr}/telegram/webhook"))
            .body(r#"{"update_id":1}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        let make_payload = |id: i64| {
            serde_json::json!({
                "update_id": id,
                "message": {
                    "message_id": id,
                    "date": 1765000000,
                    "chat": { "id": -1001, "type": "supergroup" },
                    "from": { "id": 5, "is_bot": false, "first_name": "U" },
                    "text": "hello"
                }
            })
            .to_string()
        };

        // 1st consumes worker permit; 2nd fills bounded queue (size 1); 3rd triggers HTTP 503 backpressure!
        let r1 = client
            .post(format!("http://{addr}/telegram/webhook"))
            .header("X-Telegram-Bot-Api-Secret-Token", "wh_secret_123")
            .body(make_payload(1))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        tokio::time::sleep(Duration::from_millis(25)).await;

        let r2 = client
            .post(format!("http://{addr}/telegram/webhook"))
            .header("X-Telegram-Bot-Api-Secret-Token", "wh_secret_123")
            .body(make_payload(2))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), 200);

        let r3 = client
            .post(format!("http://{addr}/telegram/webhook"))
            .header("X-Telegram-Bot-Api-Secret-Token", "wh_secret_123")
            .body(make_payload(3))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), 503);

        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(25)).await;
        gate.notify_one();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(proc.seen.load(Ordering::SeqCst), 2);

        let _ = stop_tx.send(());
        srv.await.unwrap();
    }
}
