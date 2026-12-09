//! `vmbot-rs` binary entrypoint: CLI/ENV bootstrap, periodic debounced state flush,
//! selective retry transport, and graceful `SIGINT`/`SIGTERM` shutdown.

use std::process::ExitCode;
use std::sync::Arc;

use tgbot_ext::{PollingOptions, RetryTransport, UpdateKind, run_polling};
use tgbot_rs::Bot;
use tgbot_rs::transport::HttpTransport;
use tokio::sync::watch;
use tracing::{error, info, warn};
use vmbot_rs::cas::CasClient;
use vmbot_rs::config::{Config, LoadOutcome};
use vmbot_rs::guard::GuardService;
use vmbot_rs::store::Store;
use vmbot_rs::webhook::run_webhook_server;

#[tokio::main]
async fn main() -> ExitCode {
    let outcome = match Config::load(std::env::args().skip(1), |k| std::env::var(k).ok()) {
        Ok(out) => out,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::from(2);
        }
    };

    let cfg = match outcome {
        LoadOutcome::Help(help) => {
            print!("{help}");
            return ExitCode::SUCCESS;
        }
        LoadOutcome::Version(ver) => {
            println!("{ver}");
            return ExitCode::SUCCESS;
        }
        LoadOutcome::Run(cfg) => *cfg,
    };

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let store = match Store::open(Some(cfg.state_file.clone()), cfg.trust_threshold) {
        Ok(st) => Arc::new(st),
        Err(err) => {
            error!(error = %cfg.redact(&err), "open state store failed");
            return ExitCode::FAILURE;
        }
    };

    let http_transport = match cfg.api_url.as_deref() {
        Some(custom_url) => HttpTransport::with_endpoint(custom_url, &cfg.bot_token),
        None => HttpTransport::new(&cfg.bot_token),
    };
    let retry_transport = RetryTransport::idempotent_moderation(http_transport);
    let bot = Bot::with_transport(&cfg.bot_token, Arc::new(retry_transport));

    let cas_client = cfg
        .cas_enabled
        .then(|| Arc::new(CasClient::new(&cfg.cas_base_url)));

    let (_svc, app) = GuardService::build(cfg.clone(), bot.clone(), store.clone(), cas_client);

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let signal_tx = stop_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    // Background debounced flush loop so busy multi-tenant instances batch disk I/O cleanly.
    let flush_store = store.clone();
    let flush_interval = cfg.flush_interval;
    let flush_cfg = cfg.clone();
    let mut flush_stop_rx = stop_rx.clone();
    let flush_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(flush_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = flush_stop_rx.changed() => break,
                _ = ticker.tick() => {
                    if flush_store.is_dirty()
                        && let Err(err) = flush_store.flush().await
                    {
                        warn!(error = %flush_cfg.redact(&err), "periodic state flush failed");
                    }
                }
            }
        }
    });

    let allowed_updates = [
        UpdateKind::Message,
        UpdateKind::EditedMessage,
        UpdateKind::CallbackQuery,
        UpdateKind::MyChatMember,
    ];

    let run_result = if cfg.webhook_addr.is_none() {
        info!(
            trust_threshold = cfg.trust_threshold,
            punish_action = %cfg.punish_action,
            cas = cfg.cas_enabled,
            bio_check = cfg.bio_check_enabled,
            public_mode = cfg.public_mode,
            workers = cfg.workers,
            "starting vmbot-rs in long-polling mode"
        );
        let opts = PollingOptions::default().with_allowed_kinds(&allowed_updates);
        run_polling(app, opts, async move {
            let _ = stop_rx.wait_for(|stop| *stop).await;
        })
        .await
        .map_err(|e| e.to_string())
    } else {
        run_webhook_server(&cfg, &bot, app, &allowed_updates, async move {
            let _ = stop_rx.wait_for(|stop| *stop).await;
        })
        .await
    };

    let _ = stop_tx.send(true);
    let _ = flush_task.await;
    let flush_result = store.flush().await;
    if let Err(ref err) = flush_result {
        warn!(error = %cfg.redact(err), "final state flush on shutdown failed");
    }

    if let Err(err) = run_result {
        error!(error = %cfg.redact(&err), "vmbot-rs stopped with error");
        return ExitCode::FAILURE;
    }
    if flush_result.is_err() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
