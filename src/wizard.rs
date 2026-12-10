//! 5-Step interactive streaming setup wizard (`vmbot-rs init`, or auto-launched when
//! `vmbot-rs` starts in an interactive TTY without a configured `BOT_TOKEN`), localized
//! across 8 languages (`en`, `zh`, `ru`, `es`, `ja`, `ko`, `pt`, `de`).

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crossterm::cursor;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{self, Clear, ClearType};
use serde::Deserialize;
use tgbot_rs::Bot;
use tgbot_rs::methods::{DeleteWebhookParams, GetMeParams, GetWebhookInfoParams};
use tgbot_rs::transport::HttpTransport;

use crate::config::{Config, PunishAction, VERSION, parse_duration_str};
use crate::envfile::{
    DEFAULT_LOCAL_ENV_PATH, DEFAULT_SYSTEM_ENV_PATH, DEFAULT_SYSTEM_STATE_PATH, EnvDraft,
    ReverseProxyKind, generate_webhook_secret_hex, is_placeholder_token, load_dotenv_map,
    mask_secret, render_reverse_proxy_guide, write_text_atomic,
};
use crate::i18n::Lang;
use crate::ops::{install_systemd_service, is_root_user, is_systemd_host, probe_healthz_url};
use crate::runtime::RetryTransport;

const C_RESET: &str = "\x1b[0m";
const C_BOLD: &str = "\x1b[1m";
const C_DIM: &str = "\x1b[2m";
const C_CYAN: &str = "\x1b[36m";
const C_GREEN: &str = "\x1b[32m";
const C_YELLOW: &str = "\x1b[33m";
const C_MAGENTA: &str = "\x1b[35m";

/// Next action after the 5-step wizard completes.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum WizardOutcome {
    RunForeground(Config),
    OpenTui {
        env_file: PathBuf,
        cfg: Config,
        lang: Lang,
    },
    Exit,
}

/// Verified bot metadata returned by Step 1 (`getMe`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBotInfo {
    pub id: i64,
    pub first_name: String,
    pub username: String,
    pub privacy_disabled: bool,
}

/// Admin account captured by Step 2 (`/start` live pairing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedAdmin {
    pub user_id: i64,
    pub chat_id: i64,
    pub display_name: String,
    pub username: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LitePairingUpdate {
    update_id: i64,
    #[serde(default)]
    message: Option<LitePairingMessage>,
}

#[derive(Debug, Deserialize)]
struct LitePairingMessage {
    chat: LitePairingChat,
    #[serde(default)]
    from: Option<LitePairingUser>,
}

#[derive(Debug, Deserialize)]
struct LitePairingChat {
    id: i64,
    #[serde(rename = "type")]
    chat_type: String,
}

#[derive(Debug, Deserialize)]
struct LitePairingUser {
    id: i64,
    #[serde(default)]
    is_bot: bool,
    first_name: String,
    #[serde(default)]
    last_name: Option<String>,
    #[serde(default)]
    username: Option<String>,
}

struct RawModeGuard;

impl RawModeGuard {
    fn acquire() -> io::Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(io::stdout(), cursor::Show);
    }
}

#[derive(Debug)]
enum PromptError {
    Cancelled,
    Io(String),
}

impl From<io::Error> for PromptError {
    fn from(e: io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

/// Verify `BOT_TOKEN` via `getMe` and inspect `can_read_all_group_messages`.
pub async fn verify_bot_identity(bot: &Bot) -> Result<VerifiedBotInfo, String> {
    let me = bot
        .get_me(&GetMeParams::new())
        .await
        .map_err(|e| e.to_string())?;
    Ok(VerifiedBotInfo {
        id: me.id,
        first_name: me.first_name,
        username: me.username.unwrap_or_default(),
        privacy_disabled: me.can_read_all_group_messages.unwrap_or(false),
    })
}

/// Drain stale Telegram updates (`offset = -1, limit = 1`) and return the next `offset`.
pub async fn fast_forward_update_offset(bot: &Bot) -> Result<i64, String> {
    let params = serde_json::json!({
        "offset": -1,
        "limit": 1,
        "timeout": 0,
        "allowed_updates": ["message"]
    });
    let items: Vec<LitePairingUpdate> = bot
        .call("getUpdates", &params)
        .await
        .map_err(|e| e.to_string())?;
    Ok(items.last().map(|u| u.update_id + 1).unwrap_or(0))
}

/// Poll `getUpdates` once for a fresh private-chat message from a human user.
pub async fn poll_pairing_candidate(
    bot: &Bot,
    offset: &mut i64,
    timeout_secs: i64,
) -> Result<Option<PairedAdmin>, String> {
    let params = serde_json::json!({
        "offset": *offset,
        "limit": 10,
        "timeout": timeout_secs,
        "allowed_updates": ["message"]
    });
    let items: Vec<LitePairingUpdate> = bot
        .call("getUpdates", &params)
        .await
        .map_err(|e| e.to_string())?;

    for upd in items {
        if upd.update_id >= *offset {
            *offset = upd.update_id + 1;
        }
        let Some(msg) = upd.message else {
            continue;
        };
        if msg.chat.chat_type != "private" {
            continue;
        }
        let Some(user) = msg.from else {
            continue;
        };
        if user.is_bot {
            continue;
        }
        let display_name = match user.last_name.as_deref() {
            Some(last) if !last.trim().is_empty() => {
                format!("{} {}", user.first_name.trim(), last.trim())
            }
            _ => user.first_name.trim().to_owned(),
        };
        return Ok(Some(PairedAdmin {
            user_id: user.id,
            chat_id: msg.chat.id,
            display_name,
            username: user.username,
        }));
    }
    Ok(None)
}

/// Send a localized confirmation DM to the newly paired admin chat.
pub async fn send_pairing_confirmation(
    bot: &Bot,
    chat_id: i64,
    bot_username: &str,
    lang: Lang,
) -> Result<(), String> {
    let handle = if bot_username.is_empty() {
        "vmbot-rs".to_owned()
    } else {
        format!("@{bot_username}")
    };
    let text = lang.render_pairing_confirmation_dm(&handle);
    let payload = serde_json::json!({
        "chat_id": chat_id,
        "text": text,
    });
    let _: serde_json::Value = bot
        .call("sendMessage", &payload)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn build_wizard_bot(token: &str) -> Bot {
    let http = HttpTransport::new(token);
    let retry = RetryTransport::idempotent_moderation(http, token);
    Bot::with_transport(token, Arc::new(retry))
}

/// Launch the interactive 8-language 5-step streaming setup wizard.
pub async fn run_setup_wizard(
    existing_env_path: Option<PathBuf>,
    explicit_lang: Option<Lang>,
) -> Result<WizardOutcome, String> {
    let mut draft = if let Some(ref p) = existing_env_path
        && p.is_file()
        && let Ok(map) = load_dotenv_map(p)
    {
        EnvDraft::from_env_map(&map)
    } else {
        EnvDraft::default()
    };

    if let Some(l) = explicit_lang {
        draft.default_lang = l;
    }

    println!();
    println!("{C_CYAN}┌{C_RESET}  {C_BOLD}vmbot-rs v{VERSION}{C_RESET}");

    // Language picker (skipped if `--lang` was explicitly provided)
    if explicit_lang.is_none() {
        let lang_labels: Vec<&str> = Lang::ALL.iter().map(|l| l.native_name()).collect();
        let default_idx = Lang::ALL
            .iter()
            .position(|&l| l == draft.default_lang)
            .unwrap_or(0);
        match prompt_select(
            "🌍 Language / 选择语言 / Язык / Idioma / 言語 / 언어:",
            &lang_labels,
            default_idx,
        ) {
            Ok(idx) => draft.default_lang = Lang::ALL[idx],
            Err(PromptError::Cancelled) => {
                println!(
                    "{C_CYAN}└{C_RESET}  {C_YELLOW}{}{C_RESET}\n",
                    draft.default_lang.wizard().cancelled
                );
                return Ok(WizardOutcome::Exit);
            }
            Err(PromptError::Io(e)) => return Err(e),
        }
    }

    let w = draft.default_lang.wizard();
    println!("{C_CYAN}│{C_RESET}  {C_BOLD}{}{C_RESET}", w.banner_title);
    println!("{C_CYAN}│{C_RESET}  {C_DIM}{}{C_RESET}", w.banner_hint);

    match run_wizard_steps(&mut draft, existing_env_path.as_deref()).await {
        Ok(outcome) => Ok(outcome),
        Err(PromptError::Cancelled) => {
            println!("{C_CYAN}│{C_RESET}");
            println!(
                "{C_CYAN}└{C_RESET}  {C_YELLOW}{}{C_RESET}\n",
                draft.default_lang.wizard().cancelled
            );
            Ok(WizardOutcome::Exit)
        }
        Err(PromptError::Io(e)) => Err(e),
    }
}

async fn run_wizard_steps(
    draft: &mut EnvDraft,
    existing_env_path: Option<&Path>,
) -> Result<WizardOutcome, PromptError> {
    let lang = draft.default_lang;
    let w = lang.wizard();

    // =========================================================================
    // STEP 1: BOT_TOKEN & Group Privacy Check
    // =========================================================================
    rail_step(1, 5, w.step1_title);

    let (bot, bot_info) = loop {
        let candidate_token =
            if !draft.bot_token.is_empty() && !is_placeholder_token(&draft.bot_token) {
                let masked = mask_secret(&draft.bot_token);
                let keep_opt = format!("Keep existing BOT_TOKEN ({masked})");
                let new_opt = w.step1_prompt_token;
                let idx = prompt_select("BOT_TOKEN:", &[&keep_opt, new_opt], 0)?;
                if idx == 0 {
                    draft.bot_token.clone()
                } else {
                    draft.bot_token.clear();
                    prompt_secret(w.step1_prompt_token)?
                }
            } else {
                prompt_secret(w.step1_prompt_token)?
            };

        if is_placeholder_token(&candidate_token) || !candidate_token.contains(':') {
            rail_warn(w.step1_invalid_format);
            draft.bot_token.clear();
            continue;
        }

        rail_info(w.step1_verifying);
        let bot = build_wizard_bot(&candidate_token);
        match verify_bot_identity(&bot).await {
            Ok(info) => {
                draft.bot_token = candidate_token;
                let handle = if info.username.is_empty() {
                    format!("ID: {}", info.id)
                } else {
                    format!("@{} (ID: {})", info.username, info.id)
                };
                rail_ok(&format!("{} · {handle}", info.first_name));
                break (bot, info);
            }
            Err(err) => {
                rail_warn(&format!("getMe error: {err}"));
                draft.bot_token.clear();
            }
        }
    };

    let mut privacy_ok = bot_info.privacy_disabled;
    while !privacy_ok {
        rail_warn(w.step1_privacy_warn);
        let choice = prompt_select(
            "@BotFather /setprivacy:",
            &[w.step1_privacy_recheck, w.step1_privacy_skip],
            0,
        )?;
        if choice == 1 {
            break;
        }
        match verify_bot_identity(&bot).await {
            Ok(refreshed) if refreshed.privacy_disabled => {
                privacy_ok = true;
                rail_ok(w.step1_privacy_ok);
            }
            Ok(_) => rail_warn(w.step1_privacy_warn),
            Err(e) => rail_warn(&format!("getMe error: {e}")),
        }
    }
    if bot_info.privacy_disabled {
        rail_ok(w.step1_privacy_ok);
    }

    // =========================================================================
    // STEP 2: 1-Tap Phone `/start` Admin & Audit Chat Pairing
    // =========================================================================
    rail_step(2, 5, w.step2_title);

    let active_webhook_url = bot
        .get_webhook_info(&GetWebhookInfoParams::new())
        .await
        .ok()
        .map(|wh| wh.url)
        .unwrap_or_default();

    step2_pair_admin(&bot, &bot_info, &active_webhook_url, draft, lang).await?;

    // =========================================================================
    // STEP 3: Protection Mode Preset
    // =========================================================================
    rail_step(3, 5, w.step3_title);

    let default_preset = if draft.public_mode {
        2
    } else if draft.punish_action == PunishAction::Ban {
        1
    } else {
        0
    };

    let preset_idx = prompt_select(
        w.step3_prompt,
        &[
            w.step3_opt_observe,
            w.step3_opt_ban,
            w.step3_opt_public,
            w.step3_opt_custom,
        ],
        default_preset,
    )?;

    match preset_idx {
        0 => {
            draft.punish_action = PunishAction::Delete;
            draft.public_mode = false;
            draft.trust_threshold = 5;
            rail_ok("PUNISH_ACTION=delete, TRUST_THRESHOLD=5");
        }
        1 => {
            draft.punish_action = PunishAction::Ban;
            draft.public_mode = false;
            draft.trust_threshold = 5;
            rail_ok("PUNISH_ACTION=ban, TRUST_THRESHOLD=5");
        }
        2 => {
            draft.punish_action = PunishAction::Ban;
            draft.public_mode = true;
            draft.trust_threshold = 5;
            rail_ok("PUBLIC_MODE=true, PUNISH_ACTION=ban");
        }
        _ => {
            let act_idx = prompt_select(
                "PUNISH_ACTION:",
                &["delete", "mute", "ban"],
                match draft.punish_action {
                    PunishAction::Delete => 0,
                    PunishAction::Mute => 1,
                    PunishAction::Ban => 2,
                },
            )?;
            draft.punish_action = match act_idx {
                0 => PunishAction::Delete,
                1 => PunishAction::Mute,
                _ => PunishAction::Ban,
            };

            loop {
                let raw =
                    prompt_text("TRUST_THRESHOLD (>= 1)", &draft.trust_threshold.to_string())?;
                if let Ok(n) = raw.parse::<usize>()
                    && n >= 1
                {
                    draft.trust_threshold = n;
                    break;
                }
                rail_warn("TRUST_THRESHOLD >= 1");
            }

            if draft.punish_action == PunishAction::Mute {
                loop {
                    let raw =
                        prompt_text("MUTE_DURATION (e.g. 24h, 72h, 30m)", &draft.mute_duration)?;
                    if parse_duration_str(&raw).is_ok() {
                        draft.mute_duration = raw;
                        break;
                    }
                    rail_warn("Invalid duration (e.g. 24h, 30m)");
                }
            }

            draft.public_mode = prompt_confirm_i18n("PUBLIC_MODE?", draft.public_mode, lang)?;
            draft.cas_enabled = prompt_confirm_i18n("CAS_ENABLED?", draft.cas_enabled, lang)?;
            draft.bio_check_enabled =
                prompt_confirm_i18n("BIO_CHECK_ENABLED?", draft.bio_check_enabled, lang)?;
            draft.extra_keywords =
                prompt_text("EXTRA_KEYWORDS (comma-separated)", &draft.extra_keywords)?;
            rail_ok(&format!(
                "PUNISH_ACTION={}, TRUST_THRESHOLD={}, PUBLIC_MODE={}",
                draft.punish_action, draft.trust_threshold, draft.public_mode
            ));
        }
    }

    // =========================================================================
    // STEP 4: Network Transport (Long Polling vs HTTPS Webhook)
    // =========================================================================
    rail_step(4, 5, w.step4_title);

    let default_transport = if !draft.webhook_addr.is_empty() { 1 } else { 0 };
    let transport_idx = prompt_select(
        w.step4_prompt,
        &[w.step4_opt_polling, w.step4_opt_webhook],
        default_transport,
    )?;

    if transport_idx == 0 {
        draft.webhook_addr.clear();
        draft.webhook_url.clear();
        if let Ok(wh) = bot.get_webhook_info(&GetWebhookInfoParams::new()).await
            && !wh.url.is_empty()
        {
            let _ = bot.delete_webhook(&DeleteWebhookParams::new()).await;
            rail_info(&format!("Cleared previous webhook ({})", wh.url));
        }
        rail_ok("Long Polling");
    } else {
        let existing_domain = draft
            .webhook_url
            .strip_prefix("https://")
            .and_then(|s| s.split('/').next())
            .unwrap_or("")
            .to_owned();

        let domain = loop {
            let raw = prompt_text(w.step4_domain_prompt, &existing_domain)?;
            let cleaned = raw
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .to_owned();
            if cleaned.contains('.') && !cleaned.contains(' ') {
                break cleaned;
            }
            rail_warn("Invalid domain (e.g. bot.example.com)");
        };

        let default_addr = if draft.webhook_addr.is_empty() {
            "127.0.0.1:8081"
        } else {
            &draft.webhook_addr
        };
        draft.webhook_addr = prompt_text(w.step4_addr_prompt, default_addr)?;
        if draft.webhook_path.trim().is_empty() {
            draft.webhook_path = "/telegram/webhook".to_owned();
        }
        if draft.webhook_secret.trim().is_empty() {
            draft.webhook_secret = generate_webhook_secret_hex();
        }
        draft.webhook_url = format!("https://{domain}{}", draft.webhook_path);

        let gw_idx = prompt_select(
            "Reverse Proxy Snippet:",
            &[
                "elite cf_gateway (ecli kv + reload)",
                "Caddy (Caddyfile)",
                "Nginx (location block)",
                "Skip snippet",
            ],
            0,
        )?;

        if gw_idx < 3 {
            let host_alias = if gw_idx == 0 {
                let guessed = std::env::var("HOSTNAME")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "nj".to_owned());
                prompt_text("elite host alias", &guessed)?
            } else {
                String::new()
            };
            let kind = match gw_idx {
                0 => ReverseProxyKind::EliteCfGateway,
                1 => ReverseProxyKind::Caddy,
                _ => ReverseProxyKind::Nginx,
            };
            let snippet = render_reverse_proxy_guide(
                kind,
                &domain,
                &draft.webhook_addr,
                &draft.webhook_path,
                &host_alias,
            );
            println!("{C_CYAN}│{C_RESET}");
            println!("{C_CYAN}│{C_RESET}  {C_BOLD}{C_MAGENTA}▼ Reverse Proxy Config:{C_RESET}");
            for line in snippet.lines() {
                println!("{C_CYAN}│{C_RESET}    {C_DIM}{line}{C_RESET}");
            }
            println!("{C_CYAN}│{C_RESET}");
        }

        rail_ok(&format!("{} -> {}", draft.webhook_url, draft.webhook_addr));
    }

    // =========================================================================
    // STEP 5: 1-Click Deployment & Launch
    // =========================================================================
    rail_step(5, 5, w.step5_title);

    let systemd_ready = is_systemd_host();
    let root_ok = is_root_user();

    let deploy_choice = if systemd_ready && root_ok {
        prompt_select(
            w.step5_title,
            &[
                w.step5_opt_systemd,
                w.step5_opt_foreground,
                w.step5_opt_save_only,
            ],
            0,
        )?
    } else {
        if systemd_ready && !root_ok {
            rail_info("Tip: run `sudo ./vmbot-rs init` to install as a systemd service.");
        }
        let sub = prompt_select(
            w.step5_title,
            &[w.step5_opt_foreground, w.step5_opt_save_only],
            0,
        )?;
        sub + 1
    };

    match deploy_choice {
        0 => {
            draft.state_file = DEFAULT_SYSTEM_STATE_PATH.to_owned();
            match install_systemd_service(draft).await {
                Ok(report) => {
                    rail_ok(&format!(
                        "{} ({})",
                        report.unit_path.display(),
                        if report.active { "active" } else { "installed" }
                    ));
                    if !draft.webhook_url.is_empty() {
                        let public_health = format!(
                            "{}/healthz",
                            draft
                                .webhook_url
                                .trim_end_matches(&draft.webhook_path)
                                .trim_end_matches('/')
                        );
                        if probe_healthz_url(&public_health, Duration::from_secs(3)).await {
                            rail_ok(&format!("{public_health} -> 200 OK"));
                        }
                    }
                    print_group_checklist(lang, &bot_info.username);

                    let open_panel = prompt_confirm_i18n(w.step5_open_tui_prompt, true, lang)?;
                    println!(
                        "{C_CYAN}└{C_RESET}  {C_GREEN}{C_BOLD}{}{C_RESET}\n",
                        w.step5_done
                    );
                    if open_panel && let Ok(cfg) = draft.to_runtime_config() {
                        return Ok(WizardOutcome::OpenTui {
                            env_file: report.env_path,
                            cfg,
                            lang,
                        });
                    }
                    Ok(WizardOutcome::Exit)
                }
                Err(err) => {
                    rail_warn(&format!("systemd install error: {err}"));
                    let fallback = PathBuf::from(DEFAULT_LOCAL_ENV_PATH);
                    draft.state_file = "state.json".to_owned();
                    write_text_atomic(&fallback, &draft.render(), 0o600)
                        .map_err(PromptError::Io)?;
                    rail_ok(&format!("Saved fallback {}", fallback.display()));
                    Ok(WizardOutcome::Exit)
                }
            }
        }
        1 => {
            let target_env = existing_env_path
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_LOCAL_ENV_PATH));
            if target_env != Path::new(DEFAULT_SYSTEM_ENV_PATH)
                && draft.state_file == DEFAULT_SYSTEM_STATE_PATH
            {
                draft.state_file = "state.json".to_owned();
            }
            write_text_atomic(&target_env, &draft.render(), 0o600).map_err(PromptError::Io)?;
            rail_ok(&format!("Saved {}", target_env.display()));
            print_group_checklist(lang, &bot_info.username);
            println!(
                "{C_CYAN}└{C_RESET}  {C_GREEN}{C_BOLD}Starting vmbot-rs (Ctrl+C to stop)...{C_RESET}\n"
            );
            let cfg = draft.to_runtime_config().map_err(PromptError::Io)?;
            Ok(WizardOutcome::RunForeground(cfg))
        }
        _ => {
            let default_save = existing_env_path
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| {
                    if root_ok && systemd_ready {
                        DEFAULT_SYSTEM_ENV_PATH.to_owned()
                    } else {
                        DEFAULT_LOCAL_ENV_PATH.to_owned()
                    }
                });
            let chosen = prompt_text(".env path", &default_save)?;
            let target_path = PathBuf::from(&chosen);
            if target_path != Path::new(DEFAULT_SYSTEM_ENV_PATH)
                && draft.state_file == DEFAULT_SYSTEM_STATE_PATH
            {
                draft.state_file = "state.json".to_owned();
            }
            write_text_atomic(&target_path, &draft.render(), 0o600).map_err(PromptError::Io)?;
            rail_ok(&format!("Saved {}", target_path.display()));
            print_group_checklist(lang, &bot_info.username);
            println!("{C_CYAN}└{C_RESET}  {C_GREEN}{}{C_RESET}\n", w.step5_done);
            Ok(WizardOutcome::Exit)
        }
    }
}

async fn step2_pair_admin(
    bot: &Bot,
    bot_info: &VerifiedBotInfo,
    active_webhook_url: &str,
    draft: &mut EnvDraft,
    lang: Lang,
) -> Result<(), PromptError> {
    let w = lang.wizard();
    if draft.audit_chat_id != 0 {
        let keep_label = format!("Keep AUDIT_CHAT_ID={}", draft.audit_chat_id);
        let keep = prompt_select(
            "AUDIT_CHAT_ID:",
            &[
                &keep_label,
                "📱 Pair via /start link",
                "⌨️ Enter numeric ID manually",
                "⏭️ Disable global audit chat (0)",
            ],
            0,
        )?;
        match keep {
            0 => {
                if draft.audit_chat_id > 0 && !draft.owner_ids.contains(&draft.audit_chat_id) {
                    draft.owner_ids.push(draft.audit_chat_id);
                }
                return Ok(());
            }
            2 => return prompt_manual_audit_id(draft, lang),
            3 => {
                draft.audit_chat_id = 0;
                rail_ok("AUDIT_CHAT_ID=0");
                return Ok(());
            }
            _ => {}
        }
    }

    if !active_webhook_url.is_empty() {
        rail_info(&format!("Active webhook detected: {active_webhook_url}"));
        let wh_choice = prompt_select(
            "Pairing method:",
            &[
                "⌨️ Enter numeric ID manually (keep webhook untouched)",
                "📱 Temporarily clear webhook to pair via /start",
                "⏭️ Skip (AUDIT_CHAT_ID=0)",
            ],
            0,
        )?;
        match wh_choice {
            0 => return prompt_manual_audit_id(draft, lang),
            2 => {
                draft.audit_chat_id = 0;
                return Ok(());
            }
            _ => {
                let _ = bot.delete_webhook(&DeleteWebhookParams::new()).await;
            }
        }
    }

    let mut offset = fast_forward_update_offset(bot).await.unwrap_or(0);
    let deep_link = if bot_info.username.is_empty() {
        "/start".to_owned()
    } else {
        format!("https://t.me/{}?start=setup", bot_info.username)
    };

    rail_info(&format!(
        "{}\n│    {C_BOLD}{C_GREEN}{deep_link}{C_RESET}",
        w.step2_open_link
    ));

    loop {
        match wait_for_phone_pairing_or_hotkey(bot, &mut offset, w.step2_waiting_hint).await? {
            PairingWaitResult::Paired(admin) => {
                let tag = match admin.username.as_deref() {
                    Some(u) if !u.is_empty() => {
                        format!("{} (@{u}, ID: {})", admin.display_name, admin.user_id)
                    }
                    _ => format!("{} (ID: {})", admin.display_name, admin.user_id),
                };
                rail_ok(&tag);
                if prompt_confirm_i18n(w.step2_confirm_admin, true, lang)? {
                    draft.audit_chat_id = admin.chat_id;
                    if !draft.owner_ids.contains(&admin.user_id) {
                        draft.owner_ids.push(admin.user_id);
                    }
                    if send_pairing_confirmation(bot, admin.chat_id, &bot_info.username, lang)
                        .await
                        .is_ok()
                    {
                        rail_ok(w.step2_dm_sent);
                    }
                    return Ok(());
                }
            }
            PairingWaitResult::SwitchToManual => return prompt_manual_audit_id(draft, lang),
            PairingWaitResult::Skip => {
                draft.audit_chat_id = 0;
                rail_info("AUDIT_CHAT_ID=0");
                return Ok(());
            }
        }
    }
}

fn prompt_manual_audit_id(draft: &mut EnvDraft, lang: Lang) -> Result<(), PromptError> {
    let default_str = if draft.audit_chat_id != 0 {
        draft.audit_chat_id.to_string()
    } else {
        String::new()
    };
    loop {
        let raw = prompt_text(lang.wizard().step2_manual_prompt, &default_str)?;
        if let Ok(id) = raw.trim().parse::<i64>() {
            draft.audit_chat_id = id;
            if id > 0 && !draft.owner_ids.contains(&id) {
                draft.owner_ids.push(id);
            }
            rail_ok(&format!("AUDIT_CHAT_ID={id}"));
            return Ok(());
        }
        rail_warn("Invalid integer ID");
    }
}

enum PairingWaitResult {
    Paired(PairedAdmin),
    SwitchToManual,
    Skip,
}

async fn wait_for_phone_pairing_or_hotkey(
    bot: &Bot,
    offset: &mut i64,
    waiting_hint: &str,
) -> Result<PairingWaitResult, PromptError> {
    let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let mut tick: usize = 0;
    let _guard = RawModeGuard::acquire()?;
    let _ = execute!(io::stdout(), cursor::Hide);

    loop {
        let spinner = frames[tick % frames.len()];
        tick = tick.wrapping_add(1);
        print!("\r{C_CYAN}│{C_RESET}  {C_YELLOW}{spinner}{C_RESET} {waiting_hint}   ");
        io::stdout().flush()?;

        let key_action = tokio::task::spawn_blocking(|| -> io::Result<Option<KeyEvent>> {
            if event::poll(Duration::from_millis(120))?
                && let Event::Key(k) = event::read()?
                && k.kind == KeyEventKind::Press
            {
                return Ok(Some(k));
            }
            Ok(None)
        })
        .await
        .map_err(|e| PromptError::Io(e.to_string()))??;

        if let Some(k) = key_action {
            match k.code {
                KeyCode::Esc => {
                    clear_current_raw_line()?;
                    return Err(PromptError::Cancelled);
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    clear_current_raw_line()?;
                    return Err(PromptError::Cancelled);
                }
                KeyCode::Char('m' | 'M') => {
                    clear_current_raw_line()?;
                    return Ok(PairingWaitResult::SwitchToManual);
                }
                KeyCode::Char('s' | 'S') => {
                    clear_current_raw_line()?;
                    return Ok(PairingWaitResult::Skip);
                }
                _ => {}
            }
        }

        if let Ok(Some(admin)) = poll_pairing_candidate(bot, offset, 1).await {
            clear_current_raw_line()?;
            return Ok(PairingWaitResult::Paired(admin));
        }
    }
}

fn clear_current_raw_line() -> io::Result<()> {
    print!("\r");
    execute!(io::stdout(), Clear(ClearType::CurrentLine), cursor::Show)?;
    io::stdout().flush()
}

fn print_group_checklist(lang: Lang, bot_username: &str) {
    let w = lang.wizard();
    let handle = if bot_username.is_empty() {
        "vmbot-rs".to_owned()
    } else {
        format!("@{bot_username}")
    };
    println!("{C_CYAN}│{C_RESET}");
    println!(
        "{C_CYAN}│{C_RESET}  {C_BOLD}{} ({C_GREEN}{handle}{C_RESET}{C_BOLD}){C_RESET}",
        w.checklist_title
    );
    println!("{C_CYAN}│{C_RESET}    {}", w.checklist_1);
    println!("{C_CYAN}│{C_RESET}    {}", w.checklist_2);
    println!("{C_CYAN}│{C_RESET}    {}", w.checklist_3);
    println!("{C_CYAN}│{C_RESET}");
}

fn rail_step(step: usize, total: usize, title: &str) {
    println!("{C_CYAN}│{C_RESET}");
    println!("{C_CYAN}◆{C_RESET}  {C_BOLD}[{step}/{total}] {title}{C_RESET}");
}

fn rail_ok(msg: &str) {
    println!("{C_CYAN}◇{C_RESET}  {C_GREEN}✔ {msg}{C_RESET}");
}

fn rail_info(msg: &str) {
    println!("{C_CYAN}│{C_RESET}  {C_DIM}{msg}{C_RESET}");
}

fn rail_warn(msg: &str) {
    println!("{C_CYAN}▲{C_RESET}  {C_YELLOW}⚠ {msg}{C_RESET}");
}

fn prompt_select(label: &str, options: &[&str], default_idx: usize) -> Result<usize, PromptError> {
    let mut selected = default_idx.min(options.len().saturating_sub(1));
    println!("{C_CYAN}│{C_RESET}  {label}");

    let _guard = RawModeGuard::acquire()?;
    let _ = execute!(io::stdout(), cursor::Hide);

    let render_options = |sel: usize, first: bool| -> io::Result<()> {
        let mut out = io::stdout();
        if !first {
            execute!(
                out,
                cursor::MoveUp(options.len() as u16),
                cursor::MoveToColumn(0),
                Clear(ClearType::FromCursorDown)
            )?;
        }
        for (i, opt) in options.iter().enumerate() {
            if i == sel {
                write!(
                    out,
                    "\r{C_CYAN}│{C_RESET}    {C_GREEN}●{C_RESET} {C_BOLD}{opt}{C_RESET}\r\n"
                )?;
            } else {
                write!(out, "\r{C_CYAN}│{C_RESET}    {C_DIM}○ {opt}{C_RESET}\r\n")?;
            }
        }
        out.flush()
    };

    render_options(selected, true)?;

    loop {
        if let Event::Key(k) = event::read()? {
            if k.kind != KeyEventKind::Press {
                continue;
            }
            match k.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    selected = if selected == 0 {
                        options.len() - 1
                    } else {
                        selected - 1
                    };
                    render_options(selected, false)?;
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    selected = (selected + 1) % options.len();
                    render_options(selected, false)?;
                }
                KeyCode::Char(c @ '1'..='9') => {
                    let idx = (c as usize) - ('1' as usize);
                    if idx < options.len() {
                        selected = idx;
                        render_options(selected, false)?;
                    }
                }
                KeyCode::Enter => {
                    let mut out = io::stdout();
                    execute!(
                        out,
                        cursor::MoveUp(options.len() as u16),
                        cursor::MoveToColumn(0),
                        Clear(ClearType::FromCursorDown),
                        cursor::Show
                    )?;
                    write!(
                        out,
                        "\r{C_CYAN}│{C_RESET}    {C_CYAN}▸{C_RESET} {}\r\n",
                        options[selected]
                    )?;
                    out.flush()?;
                    return Ok(selected);
                }
                KeyCode::Esc => return Err(PromptError::Cancelled),
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Err(PromptError::Cancelled);
                }
                _ => {}
            }
        }
    }
}

fn prompt_confirm_i18n(label: &str, default_yes: bool, lang: Lang) -> Result<bool, PromptError> {
    let w = lang.wizard();
    let idx = prompt_select(label, &[w.yes, w.no], if default_yes { 0 } else { 1 })?;
    Ok(idx == 0)
}

fn prompt_text(label: &str, default_val: &str) -> Result<String, PromptError> {
    if default_val.is_empty() {
        println!("{C_CYAN}│{C_RESET}  {label}:");
    } else {
        println!("{C_CYAN}│{C_RESET}  {label} {C_DIM}[Enter = {default_val}]{C_RESET}:");
    }

    let _guard = RawModeGuard::acquire()?;
    let mut buf = String::new();

    let redraw = |val: &str| -> io::Result<()> {
        let mut out = io::stdout();
        write!(out, "\r")?;
        execute!(out, Clear(ClearType::CurrentLine))?;
        if val.is_empty() && !default_val.is_empty() {
            write!(out, "{C_CYAN}│{C_RESET}  > {C_DIM}{default_val}{C_RESET}")?;
        } else {
            write!(out, "{C_CYAN}│{C_RESET}  > {val}")?;
        }
        out.flush()
    };

    redraw(&buf)?;

    loop {
        if let Event::Key(k) = event::read()? {
            if k.kind != KeyEventKind::Press {
                continue;
            }
            match k.code {
                KeyCode::Enter => {
                    let final_val = if buf.trim().is_empty() {
                        default_val.to_owned()
                    } else {
                        buf.trim().to_owned()
                    };
                    let mut out = io::stdout();
                    write!(out, "\r")?;
                    execute!(out, Clear(ClearType::CurrentLine))?;
                    write!(
                        out,
                        "{C_CYAN}│{C_RESET}    {C_CYAN}▸{C_RESET} {}\r\n",
                        if final_val.is_empty() {
                            "(empty)"
                        } else {
                            &final_val
                        }
                    )?;
                    out.flush()?;
                    return Ok(final_val);
                }
                KeyCode::Backspace => {
                    buf.pop();
                    redraw(&buf)?;
                }
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    buf.clear();
                    redraw(&buf)?;
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    write!(io::stdout(), "\r\n")?;
                    return Err(PromptError::Cancelled);
                }
                KeyCode::Esc => {
                    write!(io::stdout(), "\r\n")?;
                    return Err(PromptError::Cancelled);
                }
                KeyCode::Char(ch) if !k.modifiers.contains(KeyModifiers::CONTROL) => {
                    buf.push(ch);
                    redraw(&buf)?;
                }
                _ => {}
            }
        }
    }
}

fn prompt_secret(label: &str) -> Result<String, PromptError> {
    println!("{C_CYAN}│{C_RESET}  {label}:");

    let _guard = RawModeGuard::acquire()?;
    let mut buf = String::new();

    let redraw = |len: usize| -> io::Result<()> {
        let mut out = io::stdout();
        write!(out, "\r")?;
        execute!(out, Clear(ClearType::CurrentLine))?;
        let dots = "•".repeat(len.min(48));
        write!(out, "{C_CYAN}│{C_RESET}  > {dots}")?;
        out.flush()
    };

    redraw(0)?;

    loop {
        if let Event::Key(k) = event::read()? {
            if k.kind != KeyEventKind::Press {
                continue;
            }
            match k.code {
                KeyCode::Enter => {
                    let trimmed = buf.trim().to_owned();
                    let mut out = io::stdout();
                    write!(out, "\r")?;
                    execute!(out, Clear(ClearType::CurrentLine))?;
                    write!(
                        out,
                        "{C_CYAN}│{C_RESET}    {C_CYAN}▸{C_RESET} {}\r\n",
                        mask_secret(&trimmed)
                    )?;
                    out.flush()?;
                    return Ok(trimmed);
                }
                KeyCode::Backspace => {
                    buf.pop();
                    redraw(buf.chars().count())?;
                }
                KeyCode::Char('u') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    buf.clear();
                    redraw(0)?;
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    write!(io::stdout(), "\r\n")?;
                    return Err(PromptError::Cancelled);
                }
                KeyCode::Esc => {
                    write!(io::stdout(), "\r\n")?;
                    return Err(PromptError::Cancelled);
                }
                KeyCode::Char(ch) if !k.modifiers.contains(KeyModifiers::CONTROL) => {
                    buf.push(ch);
                    redraw(buf.chars().count())?;
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use tgbot_rs::transport::{BoxFuture, Call, Transport};

    use super::*;

    struct QueueMockTransport {
        responses: Mutex<VecDeque<(&'static str, serde_json::Value)>>,
    }

    impl QueueMockTransport {
        fn new(items: Vec<(&'static str, serde_json::Value)>) -> Self {
            Self {
                responses: Mutex::new(items.into()),
            }
        }
    }

    impl Transport for QueueMockTransport {
        fn send(&self, call: &Call) -> BoxFuture<'_, Result<String, tgbot_rs::Error>> {
            let method = call.method;
            Box::pin(async move {
                let (expected_method, payload) = self
                    .responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected extra Bot API call");
                assert_eq!(method, expected_method);
                Ok(serde_json::to_string(&payload).unwrap())
            })
        }
    }

    #[tokio::test]
    async fn step1_verifies_token_and_detects_group_privacy_mode() {
        let transport = QueueMockTransport::new(vec![
            (
                "getMe",
                serde_json::json!({
                    "ok": true,
                    "result": {
                        "id": 77889900,
                        "is_bot": true,
                        "first_name": "VM Guard",
                        "username": "vmguard_bot",
                        "can_read_all_group_messages": false
                    }
                }),
            ),
            (
                "getMe",
                serde_json::json!({
                    "ok": true,
                    "result": {
                        "id": 77889900,
                        "is_bot": true,
                        "first_name": "VM Guard",
                        "username": "vmguard_bot",
                        "can_read_all_group_messages": true
                    }
                }),
            ),
        ]);
        let bot = Bot::with_transport("123:TEST", Arc::new(transport));

        let first = verify_bot_identity(&bot).await.unwrap();
        assert_eq!(first.username, "vmguard_bot");
        assert!(!first.privacy_disabled);

        let second = verify_bot_identity(&bot).await.unwrap();
        assert!(second.privacy_disabled);
    }

    #[tokio::test]
    async fn step2_drains_stale_updates_and_pairs_fresh_private_start_message() {
        let transport = QueueMockTransport::new(vec![
            (
                "getUpdates",
                serde_json::json!({
                    "ok": true,
                    "result": [{ "update_id": 100 }]
                }),
            ),
            (
                "getUpdates",
                serde_json::json!({
                    "ok": true,
                    "result": [
                        {
                            "update_id": 101,
                            "message": {
                                "chat": { "id": -100555, "type": "supergroup" },
                                "from": { "id": 999, "is_bot": false, "first_name": "Stranger" }
                            }
                        },
                        {
                            "update_id": 102,
                            "message": {
                                "chat": { "id": 591953276, "type": "private" },
                                "from": {
                                    "id": 591953276,
                                    "is_bot": false,
                                    "first_name": "Cloud",
                                    "last_name": "Admin",
                                    "username": "cloudapp3"
                                }
                            }
                        }
                    ]
                }),
            ),
            (
                "sendMessage",
                serde_json::json!({
                    "ok": true,
                    "result": { "message_id": 1 }
                }),
            ),
        ]);
        let bot = Bot::with_transport("123:TEST", Arc::new(transport));

        let mut offset = fast_forward_update_offset(&bot).await.unwrap();
        assert_eq!(offset, 101);

        let paired = poll_pairing_candidate(&bot, &mut offset, 1)
            .await
            .unwrap()
            .expect("should pair private admin message");
        assert_eq!(offset, 103);
        assert_eq!(paired.user_id, 591953276);
        assert_eq!(paired.chat_id, 591953276);
        assert_eq!(paired.display_name, "Cloud Admin");
        assert_eq!(paired.username.as_deref(), Some("cloudapp3"));

        send_pairing_confirmation(&bot, paired.chat_id, "vmguard_bot", Lang::Es)
            .await
            .unwrap();
    }
}
