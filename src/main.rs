//! `vmbot-rs` binary entrypoint:
//! - Interactive 8-language 5-step streaming setup wizard (`vmbot-rs init`);
//! - Full-screen `ratatui` daily operations & monitoring console (`vmbot-rs tui`);
//! - Non-interactive CLI status summary (`vmbot-rs status`);
//! - Production bot daemon (`vmbot-rs run` / systemd `ExecStart`), supporting `SIGHUP`
//!   hot reload of `state.json` policies and graceful `SIGINT`/`SIGTERM` shutdown.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use tgbot_rs::Bot;
use tgbot_rs::transport::HttpTransport;
use tokio::sync::watch;
use tracing::{error, info, warn};
use vmbot_rs::cas::CasClient;
use vmbot_rs::config::{CliCommand, Config, VERSION, resolve_cli_command};
use vmbot_rs::envfile::discover_env_file;
use vmbot_rs::guard::GuardService;
use vmbot_rs::i18n::Lang;
use vmbot_rs::ops::{SYSTEMD_UNIT_NAME, query_service_state};
use vmbot_rs::runtime::{RetryTransport, UpdateKind, run_polling};
use vmbot_rs::store::Store;
use vmbot_rs::tui::{TuiExitAction, run_tui_dashboard};
use vmbot_rs::webhook::run_webhook_server;
use vmbot_rs::wizard::{WizardOutcome, run_setup_wizard};

#[tokio::main]
async fn main() -> ExitCode {
    let is_tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();

    let cmd = match resolve_cli_command(std::env::args().skip(1), |k| std::env::var(k).ok(), is_tty)
    {
        Ok(c) => c,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::from(2);
        }
    };

    match cmd {
        CliCommand::Help(help) => {
            print!("{help}");
            ExitCode::SUCCESS
        }
        CliCommand::Version(ver) => {
            println!("{ver}");
            ExitCode::SUCCESS
        }
        CliCommand::Init {
            env_file,
            explicit_lang,
        } => run_interactive_flow(true, env_file, None, explicit_lang).await,
        CliCommand::Tui {
            env_file,
            cfg,
            explicit_lang,
        } => {
            if cfg.is_none() && is_tty && discover_env_file(env_file.as_deref()).is_none() {
                return run_interactive_flow(true, env_file, None, explicit_lang).await;
            }
            run_interactive_flow(false, env_file, cfg, explicit_lang).await
        }
        CliCommand::Status { env_file, cfg } => run_cli_status(env_file, cfg).await,
        CliCommand::Run(cfg) => run_daemon(cfg).await,
    }
}

async fn run_interactive_flow(
    mut start_in_wizard: bool,
    mut env_file: Option<PathBuf>,
    mut cfg: Option<Config>,
    mut explicit_lang: Option<Lang>,
) -> ExitCode {
    loop {
        if start_in_wizard {
            match run_setup_wizard(env_file.clone(), explicit_lang).await {
                Ok(WizardOutcome::RunForeground(run_cfg)) => return run_daemon(run_cfg).await,
                Ok(WizardOutcome::OpenTui {
                    env_file: saved_env,
                    cfg: new_cfg,
                    lang,
                }) => {
                    env_file = Some(saved_env);
                    cfg = Some(new_cfg);
                    explicit_lang = Some(lang);
                    start_in_wizard = false;
                }
                Ok(WizardOutcome::Exit) => return ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("wizard error: {err}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            if cfg.is_none()
                && let Some(ref p) = env_file
                && let Ok(CliCommand::Run(reloaded)) = resolve_cli_command(
                    [format!("--env-file={}", p.display()), "run".to_owned()],
                    |k| std::env::var(k).ok(),
                    false,
                )
            {
                cfg = Some(reloaded);
            }
            match run_tui_dashboard(env_file.clone(), cfg.take(), explicit_lang).await {
                Ok(TuiExitAction::Quit) => return ExitCode::SUCCESS,
                Ok(TuiExitAction::LaunchWizard(cur_lang)) => {
                    explicit_lang = Some(cur_lang);
                    start_in_wizard = true;
                }
                Err(err) => {
                    eprintln!("tui error: {err}");
                    return ExitCode::FAILURE;
                }
            }
        }
    }
}

async fn run_cli_status(env_file: Option<PathBuf>, cfg: Option<Config>) -> ExitCode {
    let resolved_env = discover_env_file(env_file.as_deref()).or(env_file);
    let state_file = cfg
        .as_ref()
        .map(|c| c.state_file.clone())
        .unwrap_or_else(|| Config::fallback_state_path(resolved_env.as_deref()));
    let threshold = cfg.as_ref().map(|c| c.trust_threshold).unwrap_or(5);
    let webhook_addr = cfg.as_ref().and_then(|c| c.webhook_addr.as_deref());

    let svc = query_service_state(SYSTEMD_UNIT_NAME, webhook_addr).await;
    let opened_store = Store::open(Some(state_file.clone()), threshold).ok();
    let effective_db_path = opened_store
        .as_ref()
        .and_then(|st| st.path().map(PathBuf::from))
        .unwrap_or_else(|| state_file.clone());
    let snap = opened_store
        .map(|st| st.snapshot_dashboard())
        .unwrap_or_default();

    println!("vmbot-rs v{VERSION}");
    println!(
        "  systemd unit : {} (enabled: {}, pid: {})",
        svc.active_state, svc.enabled, svc.main_pid
    );
    println!(
        "  env file     : {}",
        resolved_env
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(not found)".to_owned())
    );
    println!("  state db     : {}", effective_db_path.display());
    if let Some(ref c) = cfg {
        let transport = match c.webhook_addr.as_deref() {
            Some(addr) => {
                let h = match svc.local_health_ok {
                    Some(true) => " (healthz: 200 OK)",
                    Some(false) => " (healthz: unreachable)",
                    None => "",
                };
                format!("webhook {addr}{h}")
            }
            None => "long-polling".to_owned(),
        };
        println!("  transport    : {transport}");
        println!(
            "  policy       : punish={}, trust_threshold={}, public_mode={}, lang={}",
            c.punish_action,
            c.trust_threshold,
            c.public_mode,
            c.default_lang.code()
        );
    } else {
        println!("  policy       : (BOT_TOKEN not configured — run `vmbot-rs init`)");
    }
    println!(
        "  protected    : {} groups, {} trusted members, {} custom rules, {} blocked ({} unbanned)",
        snap.groups.len(),
        snap.total_trusted_members,
        snap.total_custom_rules,
        snap.total_blocked,
        snap.total_unbanned
    );
    ExitCode::SUCCESS
}

async fn run_daemon(cfg: Config) -> ExitCode {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();

    let store = match Store::open(Some(cfg.state_file.clone()), cfg.trust_threshold) {
        Ok(st) => Arc::new(st),
        Err(err) => {
            error!(path = %cfg.state_file.display(), error = %err, "open state store failed");
            return ExitCode::FAILURE;
        }
    };

    let http_transport = match cfg.api_url.as_deref() {
        Some(custom_url) => HttpTransport::with_endpoint(custom_url, &cfg.bot_token),
        None => HttpTransport::new(&cfg.bot_token),
    };
    let retry_transport = RetryTransport::idempotent_moderation(http_transport, &cfg.bot_token);
    let bot = Bot::with_transport(&cfg.bot_token, Arc::new(retry_transport));

    let cas_client = cfg
        .cas_enabled
        .then(|| Arc::new(CasClient::new(&cfg.cas_base_url)));

    let svc = GuardService::new(cfg.clone(), bot.clone(), store.clone(), cas_client);

    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = stop_tx.send(true);
    });

    #[cfg(unix)]
    {
        let hup_store = store.clone();
        let mut hup_stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            let Ok(mut sighup) = signal(SignalKind::hangup()) else {
                return;
            };
            loop {
                tokio::select! {
                    _ = hup_stop_rx.changed() => break,
                    res = sighup.recv() => {
                        if res.is_none() {
                            break;
                        }
                        if hup_store.is_dirty()
                            && let Err(e) = hup_store.flush().await
                        {
                            warn!(error = %e, "flush before SIGHUP reload failed");
                        }
                        match hup_store.reload_from_disk() {
                            Ok(true) => info!("reloaded sqlite state db on SIGHUP"),
                            Ok(false) => {}
                            Err(e) => warn!(error = %e, "reload sqlite state db on SIGHUP failed"),
                        }
                    }
                }
            }
        });
    }

    let flush_store = store.clone();
    let flush_interval = cfg.flush_interval;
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
                        warn!(error = %err, "periodic state flush failed");
                    }
                    if let Err(err) = flush_store.sync_if_external_change() {
                        warn!(error = %err, "periodic sqlite external sync failed");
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
        UpdateKind::ChatMember,
    ];

    let run_result = if cfg.webhook_addr.is_none() {
        info!(
            trust_threshold = cfg.trust_threshold,
            punish_action = %cfg.punish_action,
            lang = %cfg.default_lang,
            cas = cfg.cas_enabled,
            bio_check = cfg.bio_check_enabled,
            public_mode = cfg.public_mode,
            workers = cfg.workers,
            "starting vmbot-rs in long-polling mode"
        );
        run_polling(
            &bot,
            svc,
            cfg.workers,
            cfg.queue_size,
            cfg.handler_timeout,
            &allowed_updates,
            async move {
                let _ = stop_rx.changed().await;
            },
        )
        .await
        .map_err(|e| e.to_string())
    } else {
        run_webhook_server(&cfg, &bot, svc, &allowed_updates, async move {
            let _ = stop_rx.changed().await;
        })
        .await
    };

    let _ = flush_task.await;
    if let Err(err) = store.flush().await {
        warn!(error = %err, "final state flush on shutdown failed");
    }

    if let Err(err) = run_result {
        error!(error = %err, "vmbot-rs stopped with error");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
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
