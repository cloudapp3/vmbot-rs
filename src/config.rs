//! Environment-variable, `.env`, subcommand (`init` / `tui` / `run` / `status`),
//! and CLI-flag configuration parser compatible with Go `vmbot`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::envfile::{discover_env_file, is_placeholder_token, load_dotenv_map};
use crate::i18n::Lang;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Static help text: never interpolates runtime environment values so secrets
/// (`BOT_TOKEN`, `WEBHOOK_SECRET`) can never leak into `-h` / `--help` output.
pub const HELP_TEXT: &str = "\
vmbot-rs - Zero-Captcha Telegram Group Anti-Ad Bot (built on cloudapp3/tgbot-rs)

USAGE:
  vmbot-rs [COMMAND] [OPTIONS]

COMMANDS:
  init, setup                          5-step interactive setup wizard & 1-click systemd installer
  tui, panel, dash                     Full-screen ratatui operations & stats management console
  run                                  Run the bot daemon directly (default when BOT_TOKEN is set)
  status                               Print non-interactive service & interception status summary
  (no command)                         Auto-launches `init` in an unconfigured TTY, else runs daemon

OPTIONS:
      --env-file <PATH>                Explicit .env file path (auto-discovers ./.env or /etc/vmbot/vmbot.env)
      --lang <CODE>                    UI & fallback Bot language: en|zh|ru|es|ja|ko|pt|de (env: DEFAULT_LANG)
  -t, --token <TOKEN>                  Telegram bot token (env: BOT_TOKEN)
      --api-url <URL>                  Custom Bot API base URL (env: BOT_API_URL)
      --audit-chat <CHAT_ID>           Default audit user/group chat ID (env: AUDIT_CHAT_ID)
      --owners <ID1,ID2,...>           Comma-separated global owner IDs (env: OWNER_IDS)
      --state-file <PATH>              Persistent JSON state file (env: STATE_FILE)
      --trust-threshold <N>            Clean messages required for trust promotion (env: TRUST_THRESHOLD, default: 5)
      --punish <ban|mute|delete>       Enforcement mode on spam hit (env: PUNISH_ACTION, default: ban)
      --mute-duration <DUR>            Mute duration when punish=mute, e.g. 24h, 30m (env: MUTE_DURATION, default: 24h)
      --strike-mute-threshold <N>      Auto-mute after N deletions in delete mode, cyclic (env: STRIKE_MUTE_THRESHOLD, default: 3)
      --strike-mute-duration <DUR>     Auto-mute duration on Nth strike, e.g. 7d, 1w (env: STRIKE_MUTE_DURATION, default: 7d)
      --cas <true|false>               Enable Combot Anti-Spam check (env: CAS_ENABLED, default: true)
      --cas-url <URL>                  CAS API base URL (env: CAS_BASE_URL, default: https://api.cas.chat)
      --bio-check <true|false>         Enable newcomer GetChat Bio & PersonalChat inspection (env: BIO_CHECK_ENABLED, default: true)
      --join-check <true|false>        Enable silent join-time Display Name/CAS/Bio inspection (env: JOIN_CHECK_ENABLED, default: true)
      --clean-service-msg <BOOL>       Auto-delete group join/leave service banners (env: CLEAN_SERVICE_MESSAGES, default: true)
      --sticker-check <true|false>     Inspect newcomer StickerSet titles via getStickerSet (env: STICKER_CHECK_ENABLED, default: true)
      --media-unlock <N>               Clean texts required before unlocking photos/stickers/videos (env: MEDIA_UNLOCK_MESSAGES, default: 2)
      --block-personal-channel <BOOL>  Flag first-time speakers mounting promo PersonalChat (env: BLOCK_PERSONAL_CHANNEL_ON_FIRST_MSG, default: true)
      --extra-keywords <KW1,KW2,...>   Comma-separated extra blocked keywords (env: EXTRA_KEYWORDS)
      --public-mode <true|false>       Multi-tenant public hosted privacy mode (env: PUBLIC_MODE, default: false)
      --flush-interval <DUR>           Debounced state flush interval, e.g. 5s (env: FLUSH_INTERVAL, default: 5s)
      --per-chat-rate-limit <N>        Max L1 profile/CAS lookups per chat per 10s window (env: PER_CHAT_RATE_LIMIT, default: 20)
      --webhook-addr <HOST:PORT>       Enable HTTP webhook listener instead of long polling (env: WEBHOOK_ADDR)
      --webhook-path <PATH>            HTTP path for webhook endpoint (env: WEBHOOK_PATH, default: /telegram/webhook)
      --webhook-secret <SECRET>        Required X-Telegram-Bot-Api-Secret-Token in webhook mode (env: WEBHOOK_SECRET)
      --webhook-url <HTTPS_URL>        Public HTTPS URL registered via setWebhook on startup (env: WEBHOOK_URL)
      --workers <N>                    Concurrent update workers (env: WORKERS, default: 8)
      --queue-size <N>                 Bounded update queue size (env: QUEUE_SIZE, default: 256)
  -V, --version                        Print version and exit 0
  -h, --help                           Print this help message and exit 0
";

/// Enforcement mode applied after deleting a spam message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PunishAction {
    Ban,
    Mute,
    Delete,
}

impl PunishAction {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ban" => Ok(Self::Ban),
            "mute" => Ok(Self::Mute),
            "delete" => Ok(Self::Delete),
            other => Err(format!(
                "unsupported punish action {other:?} (want ban, mute, or delete)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ban => "ban",
            Self::Mute => "mute",
            Self::Delete => "delete",
        }
    }

    pub fn next_cycle(self) -> Self {
        match self {
            Self::Delete => Self::Mute,
            Self::Mute => Self::Ban,
            Self::Ban => Self::Delete,
        }
    }
}

impl std::fmt::Display for PunishAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of parsing CLI arguments and environment variables.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum LoadOutcome {
    Run(Config),
    Help(String),
    Version(String),
}

/// Top-level CLI routing decision including interactive wizard & TUI panel modes.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum CliCommand {
    Help(String),
    Version(String),
    Init {
        env_file: Option<PathBuf>,
        explicit_lang: Option<Lang>,
    },
    Tui {
        env_file: Option<PathBuf>,
        cfg: Option<Config>,
        explicit_lang: Option<Lang>,
    },
    Status {
        env_file: Option<PathBuf>,
        cfg: Option<Config>,
    },
    Run(Config),
}

/// Complete runtime settings for `vmbot-rs`.
#[derive(Debug, Clone)]
pub struct Config {
    pub default_lang: Lang,
    pub bot_token: String,
    pub api_url: Option<String>,
    pub audit_chat_id: i64,
    pub owner_ids: HashSet<i64>,
    pub state_file: PathBuf,
    pub trust_threshold: usize,
    pub punish_action: PunishAction,
    pub mute_duration: Duration,
    pub strike_mute_threshold: usize,
    pub strike_mute_duration: Duration,
    pub cas_enabled: bool,
    pub cas_base_url: String,
    pub bio_check_enabled: bool,
    pub join_check_enabled: bool,
    pub clean_service_messages: bool,
    pub sticker_check_enabled: bool,
    pub media_unlock_messages: usize,
    pub block_personal_channel_on_first_msg: bool,
    pub extra_keywords: Vec<String>,
    pub public_mode: bool,
    pub flush_interval: Duration,
    pub per_chat_rate_limit: usize,
    pub webhook_addr: Option<String>,
    pub webhook_path: String,
    pub webhook_secret: String,
    pub webhook_url: Option<String>,
    pub workers: usize,
    pub queue_size: usize,
    pub handler_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_lang: Lang::En,
            bot_token: String::new(),
            api_url: None,
            audit_chat_id: 0,
            owner_ids: HashSet::new(),
            state_file: PathBuf::from("state.json"),
            trust_threshold: 5,
            punish_action: PunishAction::Ban,
            mute_duration: Duration::from_secs(24 * 3600),
            strike_mute_threshold: 3,
            strike_mute_duration: Duration::from_secs(7 * 24 * 3600),
            cas_enabled: true,
            cas_base_url: "https://api.cas.chat".to_owned(),
            bio_check_enabled: true,
            join_check_enabled: true,
            clean_service_messages: true,
            sticker_check_enabled: true,
            media_unlock_messages: 2,
            block_personal_channel_on_first_msg: true,
            extra_keywords: Vec::new(),
            public_mode: false,
            flush_interval: Duration::from_secs(5),
            per_chat_rate_limit: 20,
            webhook_addr: None,
            webhook_path: "/telegram/webhook".to_owned(),
            webhook_secret: String::new(),
            webhook_url: None,
            workers: 8,
            queue_size: 256,
            handler_timeout: Duration::from_secs(20),
        }
    }
}

/// Route top-level CLI subcommands (`init`, `tui`, `run`, `status`, or auto-detect).
pub fn resolve_cli_command<I, S, F>(
    args: I,
    getenv: F,
    interactive_tty: bool,
) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    F: Fn(&str) -> Option<String>,
{
    let raw_args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();

    // Check `-h`/`--help` and `-V`/`--version` before reading any env or disk files.
    for arg in &raw_args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliCommand::Help(HELP_TEXT.to_owned())),
            "-V" | "--version" => {
                return Ok(CliCommand::Version(format!("vmbot-rs v{VERSION}")));
            }
            _ => {}
        }
    }

    let (explicit_env, explicit_lang, mut filtered_args) = extract_global_flags(&raw_args)?;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Sub {
        Auto,
        Run,
        Init,
        Tui,
        Status,
    }

    let sub = match filtered_args.first().map(String::as_str) {
        Some("init" | "setup" | "wizard") => {
            filtered_args.remove(0);
            Sub::Init
        }
        Some("tui" | "panel" | "dash" | "dashboard") => {
            filtered_args.remove(0);
            Sub::Tui
        }
        Some("status") => {
            filtered_args.remove(0);
            Sub::Status
        }
        Some("run" | "serve" | "daemon") => {
            filtered_args.remove(0);
            Sub::Run
        }
        _ => Sub::Auto,
    };

    let discovered_env = discover_env_file(explicit_env.as_deref());
    let file_map: BTreeMap<String, String> = match discovered_env.as_deref() {
        Some(p) if p.is_file() => load_dotenv_map(p)?,
        _ => BTreeMap::new(),
    };

    let merged_env = |key: &str| -> Option<String> {
        if let Some(v) = non_empty(getenv(key))
            && !(key == "BOT_TOKEN" && is_placeholder_token(&v))
        {
            return Some(v);
        }
        file_map
            .get(key)
            .cloned()
            .filter(|v| !v.trim().is_empty() && !(key == "BOT_TOKEN" && is_placeholder_token(v)))
    };

    let apply_lang = |mut c: Config| {
        if let Some(l) = explicit_lang {
            c.default_lang = l;
        }
        c
    };

    match sub {
        Sub::Init => Ok(CliCommand::Init {
            env_file: explicit_env.or(discovered_env),
            explicit_lang,
        }),
        Sub::Tui => {
            let cfg = match Config::load(&filtered_args, merged_env) {
                Ok(LoadOutcome::Run(c)) => Some(apply_lang(c)),
                _ => None,
            };
            Ok(CliCommand::Tui {
                env_file: explicit_env.or(discovered_env),
                cfg,
                explicit_lang,
            })
        }
        Sub::Status => {
            let cfg = match Config::load(&filtered_args, merged_env) {
                Ok(LoadOutcome::Run(c)) => Some(apply_lang(c)),
                _ => None,
            };
            Ok(CliCommand::Status {
                env_file: explicit_env.or(discovered_env),
                cfg,
            })
        }
        Sub::Run => match Config::load(&filtered_args, merged_env)? {
            LoadOutcome::Run(cfg) => Ok(CliCommand::Run(apply_lang(cfg))),
            LoadOutcome::Help(h) => Ok(CliCommand::Help(h)),
            LoadOutcome::Version(v) => Ok(CliCommand::Version(v)),
        },
        Sub::Auto => {
            // Check if token was passed explicitly via CLI flag (`-t` / `--token`).
            let has_token_flag = filtered_args.iter().any(|a| {
                matches!(a.as_str(), "-t" | "-token" | "--token")
                    || a.starts_with("-t=")
                    || a.starts_with("-token=")
                    || a.starts_with("--token=")
            });
            let has_token_env = merged_env("BOT_TOKEN").is_some();

            if !has_token_flag && !has_token_env && interactive_tty {
                return Ok(CliCommand::Init {
                    env_file: explicit_env.or(discovered_env),
                    explicit_lang,
                });
            }

            match Config::load(&filtered_args, merged_env)? {
                LoadOutcome::Run(cfg) => Ok(CliCommand::Run(apply_lang(cfg))),
                LoadOutcome::Help(h) => Ok(CliCommand::Help(h)),
                LoadOutcome::Version(v) => Ok(CliCommand::Version(v)),
            }
        }
    }
}

type ExtractedGlobalFlags = (Option<PathBuf>, Option<Lang>, Vec<String>);

fn extract_global_flags(args: &[String]) -> Result<ExtractedGlobalFlags, String> {
    let mut env_path: Option<PathBuf> = None;
    let mut lang_opt: Option<Lang> = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--env-file" || arg == "-env-file" {
            let val = iter
                .next()
                .ok_or_else(|| format!("flag {arg} requires a file path"))?;
            env_path = Some(PathBuf::from(val.trim()));
        } else if let Some(val) = arg
            .strip_prefix("--env-file=")
            .or_else(|| arg.strip_prefix("-env-file="))
        {
            if val.trim().is_empty() {
                return Err("--env-file requires a non-empty path".to_owned());
            }
            env_path = Some(PathBuf::from(val.trim()));
        } else if arg == "--lang" || arg == "-lang" {
            let val = iter
                .next()
                .ok_or_else(|| format!("flag {arg} requires a language code"))?;
            lang_opt = Some(Lang::parse_tag(val).ok_or_else(|| {
                format!("unsupported language {val:?} (want en, zh, ru, es, ja, ko, pt, de)")
            })?);
        } else if let Some(val) = arg
            .strip_prefix("--lang=")
            .or_else(|| arg.strip_prefix("-lang="))
        {
            lang_opt = Some(Lang::parse_tag(val).ok_or_else(|| {
                format!("unsupported language {val:?} (want en, zh, ru, es, ja, ko, pt, de)")
            })?);
        } else {
            rest.push(arg.clone());
        }
    }
    Ok((env_path, lang_opt, rest))
}

impl Config {
    /// Parse configuration from environment variables and CLI arguments.
    pub fn load<I, S, F>(args: I, getenv: F) -> Result<LoadOutcome, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: Fn(&str) -> Option<String>,
    {
        let arg_vec: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
        for arg in &arg_vec {
            match arg.as_str() {
                "-h" | "--help" => return Ok(LoadOutcome::Help(HELP_TEXT.to_owned())),
                "-V" | "--version" => {
                    return Ok(LoadOutcome::Version(format!("vmbot-rs v{VERSION}")));
                }
                _ => {}
            }
        }

        let mut cfg = Self {
            default_lang: Lang::detect_from_env(&getenv),
            ..Self::default()
        };

        if let Some(state_dir) = non_empty(getenv("STATE_DIRECTORY")) {
            let first = state_dir.split(':').next().unwrap_or(&state_dir).trim();
            if !first.is_empty() {
                cfg.state_file = PathBuf::from(first).join("state.json");
            }
        }

        if let Some(v) = non_empty(getenv("BOT_TOKEN")) {
            cfg.bot_token = v;
        }
        if let Some(v) = non_empty(getenv("BOT_API_URL")) {
            cfg.api_url = Some(v.trim_end_matches('/').to_owned());
        }
        if let Some(v) = non_empty(getenv("AUDIT_CHAT_ID")) {
            cfg.audit_chat_id = v
                .parse::<i64>()
                .map_err(|e| format!("invalid AUDIT_CHAT_ID {v:?}: {e}"))?;
        }
        if let Some(v) = non_empty(getenv("OWNER_IDS")) {
            cfg.owner_ids = parse_id_set(&v)?;
        }
        if let Some(v) = non_empty(getenv("STATE_FILE")) {
            cfg.state_file = resolve_state_path(&v, getenv("STATE_DIRECTORY").as_deref());
        }
        if let Some(v) = non_empty(getenv("TRUST_THRESHOLD")) {
            let parsed = v
                .parse::<usize>()
                .map_err(|_| format!("TRUST_THRESHOLD must be >= 1, got {v:?}"))?;
            if parsed < 1 {
                return Err(format!("TRUST_THRESHOLD must be >= 1, got {v:?}"));
            }
            cfg.trust_threshold = parsed;
        }
        if let Some(v) = non_empty(getenv("PUNISH_ACTION")) {
            cfg.punish_action = PunishAction::parse(&v)?;
        }
        if let Some(v) = non_empty(getenv("MUTE_DURATION")) {
            cfg.mute_duration = parse_duration_str(&v)?;
        }
        if let Some(v) = non_empty(getenv("STRIKE_MUTE_THRESHOLD")) {
            cfg.strike_mute_threshold = v
                .parse::<usize>()
                .map_err(|_| format!("invalid STRIKE_MUTE_THRESHOLD {v:?}"))?;
        }
        if let Some(v) = non_empty(getenv("STRIKE_MUTE_DURATION")) {
            cfg.strike_mute_duration = parse_duration_str(&v)?;
        }
        if let Some(v) = non_empty(getenv("CAS_ENABLED")) {
            cfg.cas_enabled = parse_bool(&v, "CAS_ENABLED")?;
        }
        if let Some(v) = non_empty(getenv("CAS_BASE_URL")) {
            cfg.cas_base_url = v.trim_end_matches('/').to_owned();
        }
        if let Some(v) = non_empty(getenv("BIO_CHECK_ENABLED")) {
            cfg.bio_check_enabled = parse_bool(&v, "BIO_CHECK_ENABLED")?;
        }
        if let Some(v) = non_empty(getenv("JOIN_CHECK_ENABLED")) {
            cfg.join_check_enabled = parse_bool(&v, "JOIN_CHECK_ENABLED")?;
        }
        if let Some(v) = non_empty(getenv("CLEAN_SERVICE_MESSAGES")) {
            cfg.clean_service_messages = parse_bool(&v, "CLEAN_SERVICE_MESSAGES")?;
        }
        if let Some(v) = non_empty(getenv("STICKER_CHECK_ENABLED")) {
            cfg.sticker_check_enabled = parse_bool(&v, "STICKER_CHECK_ENABLED")?;
        }
        if let Some(v) = non_empty(getenv("MEDIA_UNLOCK_MESSAGES")) {
            cfg.media_unlock_messages = v
                .parse::<usize>()
                .map_err(|_| format!("invalid MEDIA_UNLOCK_MESSAGES {v:?}"))?;
        }
        if let Some(v) = non_empty(getenv("BLOCK_PERSONAL_CHANNEL_ON_FIRST_MSG")) {
            cfg.block_personal_channel_on_first_msg =
                parse_bool(&v, "BLOCK_PERSONAL_CHANNEL_ON_FIRST_MSG")?;
        }
        if let Some(v) = non_empty(getenv("EXTRA_KEYWORDS")) {
            cfg.extra_keywords = split_csv(&v);
        }
        if let Some(v) = non_empty(getenv("PUBLIC_MODE")) {
            cfg.public_mode = parse_bool(&v, "PUBLIC_MODE")?;
        }
        if let Some(v) = non_empty(getenv("FLUSH_INTERVAL")) {
            cfg.flush_interval = parse_duration_str(&v)?;
        }
        if let Some(v) = non_empty(getenv("PER_CHAT_RATE_LIMIT")) {
            cfg.per_chat_rate_limit = v
                .parse::<usize>()
                .map_err(|_| format!("invalid PER_CHAT_RATE_LIMIT {v:?}"))?;
        }
        if let Some(v) = non_empty(getenv("WEBHOOK_ADDR")) {
            cfg.webhook_addr = Some(v);
        }
        if let Some(v) = non_empty(getenv("WEBHOOK_PATH")) {
            cfg.webhook_path = if v.starts_with('/') {
                v
            } else {
                format!("/{v}")
            };
        }
        if let Some(v) = non_empty(getenv("WEBHOOK_SECRET")) {
            cfg.webhook_secret = v;
        }
        if let Some(v) = non_empty(getenv("WEBHOOK_URL")) {
            cfg.webhook_url = Some(v);
        }
        if let Some(v) = non_empty(getenv("WORKERS")) {
            let parsed = v
                .parse::<usize>()
                .map_err(|_| format!("WORKERS must be >= 1, got {v:?}"))?;
            if parsed < 1 {
                return Err(format!("WORKERS must be >= 1, got {v:?}"));
            }
            cfg.workers = parsed;
        }
        if let Some(v) = non_empty(getenv("QUEUE_SIZE")) {
            let parsed = v
                .parse::<usize>()
                .map_err(|_| format!("QUEUE_SIZE must be >= 1, got {v:?}"))?;
            if parsed < 1 {
                return Err(format!("QUEUE_SIZE must be >= 1, got {v:?}"));
            }
            cfg.queue_size = parsed;
        }

        let mut iter = arg_vec.into_iter();
        while let Some(raw_flag) = iter.next() {
            let (flag, inline_val) = match raw_flag.split_once('=') {
                Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
                None => (raw_flag, None),
            };
            let mut next_val = |name: &str| -> Result<String, String> {
                if let Some(v) = inline_val.clone() {
                    Ok(v)
                } else {
                    iter.next()
                        .ok_or_else(|| format!("flag {name} requires a value"))
                }
            };

            match flag.as_str() {
                "-lang" | "--lang" => {
                    let v = next_val(&flag)?;
                    cfg.default_lang = Lang::parse_tag(&v).ok_or_else(|| {
                        format!("unsupported --lang {v:?} (want en, zh, ru, es, ja, ko, pt, de)")
                    })?;
                }
                "-t" | "-token" | "--token" => cfg.bot_token = next_val(&flag)?.trim().to_owned(),
                "-api-url" | "--api-url" => {
                    let v = next_val(&flag)?;
                    cfg.api_url = non_empty(Some(v)).map(|u| u.trim_end_matches('/').to_owned());
                }
                "-audit-chat" | "--audit-chat" => {
                    let v = next_val(&flag)?;
                    cfg.audit_chat_id = v
                        .trim()
                        .parse::<i64>()
                        .map_err(|e| format!("invalid {flag}: {e}"))?;
                }
                "-owners" | "--owners" => {
                    let v = next_val(&flag)?;
                    for id in parse_id_set(&v)? {
                        cfg.owner_ids.insert(id);
                    }
                }
                "-state-file" | "--state-file" => {
                    let v = next_val(&flag)?;
                    cfg.state_file =
                        resolve_state_path(v.trim(), getenv("STATE_DIRECTORY").as_deref());
                }
                "-trust-threshold" | "--trust-threshold" => {
                    let v = next_val(&flag)?;
                    cfg.trust_threshold = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|e| format!("invalid {flag}: {e}"))?;
                }
                "-punish" | "--punish" => {
                    let v = next_val(&flag)?;
                    cfg.punish_action = PunishAction::parse(&v)?;
                }
                "-mute-duration" | "--mute-duration" => {
                    let v = next_val(&flag)?;
                    cfg.mute_duration = parse_duration_str(&v)?;
                }
                "-strike-mute-threshold" | "--strike-mute-threshold" => {
                    let v = next_val(&flag)?;
                    cfg.strike_mute_threshold = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|e| format!("invalid {flag}: {e}"))?;
                }
                "-strike-mute-duration" | "--strike-mute-duration" => {
                    let v = next_val(&flag)?;
                    cfg.strike_mute_duration = parse_duration_str(&v)?;
                }
                "-cas" | "--cas" => {
                    let v = next_val(&flag)?;
                    cfg.cas_enabled = parse_bool(&v, &flag)?;
                }
                "--cas-url" => {
                    cfg.cas_base_url = next_val(&flag)?.trim_end_matches('/').to_owned();
                }
                "-bio-check" | "--bio-check" => {
                    let v = next_val(&flag)?;
                    cfg.bio_check_enabled = parse_bool(&v, &flag)?;
                }
                "-join-check" | "--join-check" => {
                    let v = next_val(&flag)?;
                    cfg.join_check_enabled = parse_bool(&v, &flag)?;
                }
                "-clean-service-msg"
                | "--clean-service-msg"
                | "-clean-service-messages"
                | "--clean-service-messages" => {
                    let v = next_val(&flag)?;
                    cfg.clean_service_messages = parse_bool(&v, &flag)?;
                }
                "-sticker-check" | "--sticker-check" => {
                    let v = next_val(&flag)?;
                    cfg.sticker_check_enabled = parse_bool(&v, &flag)?;
                }
                "-media-unlock" | "--media-unlock" => {
                    let v = next_val(&flag)?;
                    cfg.media_unlock_messages = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|e| format!("invalid {flag}: {e}"))?;
                }
                "-block-personal-channel" | "--block-personal-channel" => {
                    let v = next_val(&flag)?;
                    cfg.block_personal_channel_on_first_msg = parse_bool(&v, &flag)?;
                }
                "-extra-keywords" | "--extra-keywords" => {
                    let v = next_val(&flag)?;
                    cfg.extra_keywords.extend(split_csv(&v));
                }
                "--public-mode" => {
                    let v = next_val(&flag)?;
                    cfg.public_mode = parse_bool(&v, &flag)?;
                }
                "--flush-interval" => {
                    let v = next_val(&flag)?;
                    cfg.flush_interval = parse_duration_str(&v)?;
                }
                "--per-chat-rate-limit" => {
                    let v = next_val(&flag)?;
                    cfg.per_chat_rate_limit = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|e| format!("invalid {flag}: {e}"))?;
                }
                "-webhook-addr" | "--webhook-addr" => {
                    cfg.webhook_addr = non_empty(Some(next_val(&flag)?));
                }
                "-webhook-path" | "--webhook-path" => {
                    let v = next_val(&flag)?;
                    let trimmed = v.trim();
                    cfg.webhook_path = if trimmed.starts_with('/') {
                        trimmed.to_owned()
                    } else {
                        format!("/{trimmed}")
                    };
                }
                "-webhook-secret" | "--webhook-secret" => {
                    cfg.webhook_secret = next_val(&flag)?.trim().to_owned();
                }
                "-webhook-url" | "--webhook-url" => {
                    cfg.webhook_url = non_empty(Some(next_val(&flag)?));
                }
                "-workers" | "--workers" => {
                    let v = next_val(&flag)?;
                    cfg.workers = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|e| format!("invalid {flag}: {e}"))?;
                }
                "-queue-size" | "--queue-size" => {
                    let v = next_val(&flag)?;
                    cfg.queue_size = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|e| format!("invalid {flag}: {e}"))?;
                }
                other => return Err(format!("unrecognized flag: {other}")),
            }
        }

        cfg.validate()?;
        Ok(LoadOutcome::Run(cfg))
    }

    pub fn validate(&mut self) -> Result<(), String> {
        if self.bot_token.trim().is_empty() || is_placeholder_token(&self.bot_token) {
            return Err("BOT_TOKEN (or --token) is required".to_owned());
        }
        if self.trust_threshold < 1 {
            return Err("trust_threshold must be >= 1".to_owned());
        }
        if self.mute_duration.is_zero() {
            return Err("mute_duration must be > 0".to_owned());
        }
        if self.strike_mute_threshold > 0 && self.strike_mute_duration.is_zero() {
            return Err("strike_mute_duration must be > 0".to_owned());
        }
        if self.workers < 1 {
            return Err("workers must be >= 1".to_owned());
        }
        if self.queue_size < 1 {
            return Err("queue_size must be >= 1".to_owned());
        }
        if self.webhook_addr.is_some() && self.webhook_secret.trim().is_empty() {
            return Err(
                "WEBHOOK_SECRET (or --webhook-secret) is required when webhook mode is enabled"
                    .to_owned(),
            );
        }
        if self.audit_chat_id > 0 {
            self.owner_ids.insert(self.audit_chat_id);
        }
        Ok(())
    }

    /// Infer the default `state.json` path even when `Config::load` could not complete.
    pub fn fallback_state_path(env_file: Option<&Path>) -> PathBuf {
        if let Some(p) = env_file
            && let Ok(map) = load_dotenv_map(p)
            && let Some(sf) = map.get("STATE_FILE")
            && !sf.trim().is_empty()
        {
            return PathBuf::from(sf.trim());
        }
        let sys = PathBuf::from("/var/lib/vmbot/state.json");
        if sys.exists() {
            sys
        } else {
            PathBuf::from("state.json")
        }
    }
}

fn resolve_state_path(raw: &str, state_dir_env: Option<&str>) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        return p;
    }
    if let Some(dir_raw) = state_dir_env {
        let first = dir_raw.split(':').next().unwrap_or(dir_raw).trim();
        if !first.is_empty() && p.components().count() == 1 {
            return PathBuf::from(first).join(p);
        }
    }
    p
}

fn non_empty(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn parse_bool(raw: &str, field: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "yes" | "on" => Ok(true),
        "0" | "f" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean for {field}: {raw:?}")),
    }
}

fn parse_id_set(raw: &str) -> Result<HashSet<i64>, String> {
    let mut out = HashSet::new();
    for item in split_csv(raw) {
        let id = item
            .parse::<i64>()
            .map_err(|e| format!("invalid user ID {item:?}: {e}"))?;
        out.insert(id);
    }
    Ok(out)
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Format a `Duration` in compact human units (`7d`, `24h`, `30m`, `45s`).
pub fn format_compact_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs > 0 && secs % 86_400 == 0 {
        format!("{}d", secs / 86_400)
    } else if secs > 0 && secs % 3_600 == 0 {
        format!("{}h", secs / 3_600)
    } else if secs > 0 && secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Parse Go-compatible compound durations such as `7d`, `1w`, `24h`, `1h30m`, `5s`, `500ms`.
pub fn parse_duration_str(raw: &str) -> Result<Duration, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("empty duration".to_owned());
    }
    let mut total_millis: u128 = 0;
    while !s.is_empty() {
        let num_end = s
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| format!("duration {raw:?} missing unit (ms, s, m, h, d, w)"))?;
        if num_end == 0 {
            return Err(format!("invalid duration {raw:?}"));
        }
        let value: u128 = s[..num_end]
            .parse()
            .map_err(|_| format!("invalid number in duration {raw:?}"))?;
        let rest = &s[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let unit = &rest[..unit_end];
        let factor_ms: u128 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 7 * 86_400_000,
            _ => return Err(format!("unsupported duration unit {unit:?} in {raw:?}")),
        };
        total_millis = total_millis
            .checked_add(value.saturating_mul(factor_ms))
            .ok_or_else(|| format!("duration overflow in {raw:?}"))?;
        s = &rest[unit_end..];
    }
    if total_millis == 0 {
        return Err(format!("duration must be > 0, got {raw:?}"));
    }
    Ok(Duration::from_millis(total_millis as u64))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn help_exits_cleanly_and_never_echoes_secrets() {
        let secret_token = "999888777:SUPER_SECRET_BOT_TOKEN_XYZ";
        let secret_wh = "TOP_SECRET_WEBHOOK_KEY_123";
        let env_map = HashMap::from([("BOT_TOKEN", secret_token), ("WEBHOOK_SECRET", secret_wh)]);
        let outcome = Config::load(["-h"], |k| env_map.get(k).map(|v| (*v).to_owned())).unwrap();
        match outcome {
            LoadOutcome::Help(text) => {
                assert!(!text.contains(secret_token));
                assert!(!text.contains(secret_wh));
                assert!(text.contains("BOT_TOKEN"));
                assert!(text.contains("init"));
                assert!(text.contains("tui"));
            }
            other => panic!("expected Help outcome, got {other:?}"),
        }
    }

    #[test]
    fn unconfigured_tty_auto_routes_to_init_while_non_tty_errors() {
        let empty_env = HashMap::<&str, &str>::new();
        let non_existent = "--env-file=/tmp/vmbot-rs-nonexistent-test.env";
        let cmd = resolve_cli_command(
            [non_existent],
            |k| empty_env.get(k).map(|v| (*v).to_owned()),
            true,
        )
        .unwrap();
        assert!(matches!(cmd, CliCommand::Init { .. }));

        let err = resolve_cli_command(
            [non_existent],
            |k| empty_env.get(k).map(|v| (*v).to_owned()),
            false,
        )
        .unwrap_err();
        assert!(err.contains("BOT_TOKEN"));
    }

    #[test]
    fn systemd_state_directory_resolves_relative_default_path() {
        let env_map = HashMap::from([
            ("BOT_TOKEN", "123:ABC"),
            ("STATE_DIRECTORY", "/var/lib/vmbot"),
            ("AUDIT_CHAT_ID", "777000"),
            ("PUNISH_ACTION", "mute"),
            ("MUTE_DURATION", "1h30m"),
            ("PUBLIC_MODE", "true"),
        ]);
        let outcome = Config::load(Vec::<String>::new(), |k| {
            env_map.get(k).map(|v| (*v).to_owned())
        })
        .unwrap();
        let LoadOutcome::Run(cfg) = outcome else {
            panic!("expected Run");
        };
        assert_eq!(cfg.state_file, PathBuf::from("/var/lib/vmbot/state.json"));
        assert!(cfg.owner_ids.contains(&777000));
        assert_eq!(cfg.punish_action, PunishAction::Mute);
        assert_eq!(cfg.mute_duration, Duration::from_secs(5400));
        assert!(cfg.public_mode);
    }

    #[test]
    fn clean_service_messages_defaults_true_and_parses_env_or_cli_override() {
        let default_env = HashMap::from([("BOT_TOKEN", "123:ABC")]);
        let LoadOutcome::Run(default_cfg) = Config::load(Vec::<String>::new(), |k| {
            default_env.get(k).map(|v| (*v).to_owned())
        })
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(default_cfg.clean_service_messages);

        let disabled_env = HashMap::from([
            ("BOT_TOKEN", "123:ABC"),
            ("CLEAN_SERVICE_MESSAGES", "false"),
        ]);
        let LoadOutcome::Run(env_cfg) = Config::load(Vec::<String>::new(), |k| {
            disabled_env.get(k).map(|v| (*v).to_owned())
        })
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(!env_cfg.clean_service_messages);

        let LoadOutcome::Run(cli_cfg) = Config::load(["--clean-service-msg=true"], |k| {
            disabled_env.get(k).map(|v| (*v).to_owned())
        })
        .unwrap() else {
            panic!("expected Run");
        };
        assert!(cli_cfg.clean_service_messages);
    }

    #[test]
    fn webhook_mode_requires_webhook_secret() {
        let env_map = HashMap::from([("BOT_TOKEN", "123:ABC"), ("WEBHOOK_ADDR", "127.0.0.1:8080")]);
        let err = Config::load(Vec::<String>::new(), |k| {
            env_map.get(k).map(|v| (*v).to_owned())
        })
        .unwrap_err();
        assert!(err.contains("WEBHOOK_SECRET"));
    }
}
