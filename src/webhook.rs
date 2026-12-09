//! `axum` HTTP Webhook server mounting [`tgbot_ext::WebhookIngestor`] + `/healthz`.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use tgbot_ext::{
    Application, DEFAULT_MAX_WEBHOOK_BODY_BYTES, UpdateKind, WEBHOOK_SECRET_HEADER,
    WebhookIngestor, WebhookMode,
};
use tgbot_rs::Bot;
use tgbot_rs::methods::SetWebhookParams;
use tokio::net::TcpListener;
use tracing::info;

use crate::config::Config;

/// Start the `axum` webhook listener, optionally registering `setWebhook` on startup,
/// and drain in-flight workers on `shutdown`.
pub async fn run_webhook_server<S>(
    cfg: &Config,
    bot: &Bot,
    app: Arc<Application>,
    allowed: &[UpdateKind],
    shutdown: S,
) -> Result<(), String>
where
    S: Future<Output = ()> + Send + 'static,
{
    let addr = cfg
        .webhook_addr
        .as_deref()
        .ok_or_else(|| "webhook_addr is empty".to_owned())?;

    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind webhook address: {e}"))?;

    if let Some(ref public_url) = cfg.webhook_url {
        let allowed_names: Vec<String> = allowed.iter().map(|k| k.as_str().to_owned()).collect();
        let params = SetWebhookParams::new(public_url)
            .secret_token(&cfg.webhook_secret)
            .allowed_updates(allowed_names);
        if !bot.set_webhook(&params).await.map_err(|e| {
            format!(
                "register Telegram webhook failed: {}",
                cfg.redact(&e.to_string())
            )
        })? {
            return Err("Telegram did not confirm webhook registration".to_owned());
        }
        info!("registered Telegram webhook");
    }

    let ingestor = Arc::new(WebhookIngestor::new(
        app,
        cfg.webhook_secret.clone(),
        WebhookMode::AckAfterEnqueue,
    ));

    let router = build_webhook_router(&cfg.webhook_path, ingestor.clone());

    info!("starting vmbot-rs webhook server");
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
            (
                status,
                status
                    .canonical_reason()
                    .unwrap_or("Webhook rejected")
                    .to_owned(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tgbot_ext::{MockTransport, Outcome, filters};

    use super::*;

    #[tokio::test]
    async fn axum_webhook_endpoint_handles_healthz_auth_and_update_delivery() {
        let mock = MockTransport::new();
        let bot = Bot::with_transport("123:TEST", Arc::new(mock));
        let received = Arc::new(AtomicUsize::new(0));
        let received_worker = received.clone();

        let app = Arc::new(
            Application::builder(bot)
                .handler(0, filters::messages(), move |_ctx| {
                    let r = received_worker.clone();
                    async move {
                        r.fetch_add(1, Ordering::SeqCst);
                        Ok(Outcome::Stop)
                    }
                })
                .build(),
        );

        let ingestor = Arc::new(WebhookIngestor::new(
            app,
            "wh_secret_123",
            WebhookMode::AckAfterEnqueue,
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

        let ok_resp = client
            .post(format!("http://{addr}/telegram/webhook"))
            .header("X-Telegram-Bot-Api-Secret-Token", "wh_secret_123")
            .header("Content-Type", "application/json")
            .body(
                serde_json::json!({
                    "update_id": 77,
                    "message": {
                        "message_id": 1,
                        "date": 1765000000,
                        "chat": { "id": -1001, "type": "supergroup" },
                        "from": { "id": 5, "is_bot": false, "first_name": "U" },
                        "text": "hello"
                    }
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), 200);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(received.load(Ordering::SeqCst), 1);

        let _ = stop_tx.send(());
        srv.await.unwrap();
    }
}
