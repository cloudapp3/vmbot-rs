//! Environment-variable and CLI-flag configuration parser compatible with Go `vmbot`.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Static help text: never interpolates runtime environment values so secrets
/// (`BOT_TOKEN`, `WEBHOOK_SECRET`) can never leak into `-h` / `--help` output.
pub const HELP_TEXT: &str = "\
vmbot-rs - Zero-Captcha Telegram Group Anti-Ad Bot (built on cloudapp3/tgbot-rs)

USAGE:
  vmbot-rs [OPTIONS]

OPTIONS:
  -t, --token <TOKEN>                  Telegram bot token (env: BOT_TOKEN)
      --api-url <URL>                  Custom Bot API base URL (env: BOT_API_URL)
      --audit-chat <CHAT_ID>           Default audit user/group chat ID (env: AUDIT_CHAT_ID)
      --owners <ID1,ID2,...>           Comma-separated global owner IDs (env: OWNER_IDS)
      --state-file <PATH>              Persistent JSON state file (env: STATE_FILE)
      --trust-threshold <N>            Clean messages required for trust promotion (env: TRUST_THRESHOLD, default: 5)
      --punish <ban|mute|delete>       Enforcement mode on spam hit (env: PUNISH_ACTION, default: ban)
      --mute-duration <DUR>            Mute duration when punish=mute, e.g. 24h, 30m (env: MUTE_DURATION, default: 24h)
      --cas <true|false>               Enable Combot Anti-Spam check (env: CAS_ENABLED, default: true)
      --cas-url <URL>                  CAS API base URL (env: CAS_BASE_URL, default: https://api.cas.chat)
      --bio-check <true|false>         Enable newcomer GetChat Bio & PersonalChat inspection (env: BIO_CHECK_ENABLED, default: true)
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
            _ => Err("unsupported punish action (want ban, mute, or delete)".to_owned()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ban => "ban",
            Self::Mute => "mute",
            Self::Delete => "delete",
        }
    }
}

impl std::fmt::Display for PunishAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of parsing CLI arguments and environment variables.
#[derive(Clone)]
pub enum LoadOutcome {
    Run(Box<Config>),
    Help(String),
    Version(String),
}

/// Complete runtime settings for `vmbot-rs`.
#[derive(Clone)]
pub struct Config {
    pub bot_token: String,
    pub api_url: Option<String>,
    pub audit_chat_id: i64,
    pub owner_ids: HashSet<i64>,
    pub state_file: PathBuf,
    pub trust_threshold: usize,
    pub punish_action: PunishAction,
    pub mute_duration: Duration,
    pub cas_enabled: bool,
    pub cas_base_url: String,
    pub bio_check_enabled: bool,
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
            bot_token: String::new(),
            api_url: None,
            audit_chat_id: 0,
            owner_ids: HashSet::new(),
            state_file: PathBuf::from("state.json"),
            trust_threshold: 5,
            punish_action: PunishAction::Ban,
            mute_duration: Duration::from_secs(24 * 3600),
            cas_enabled: true,
            cas_base_url: "https://api.cas.chat".to_owned(),
            bio_check_enabled: true,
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

impl Config {
    /// Parse configuration from environment variables and CLI arguments.
    pub fn load<I, S, F>(args: I, getenv: F) -> Result<LoadOutcome, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: Fn(&str) -> Option<String>,
    {
        let arg_vec: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
        // Check `-h`/`--help` and `-V`/`--version` first so help works even without BOT_TOKEN.
        for arg in &arg_vec {
            match arg.as_str() {
                "-h" | "--help" => return Ok(LoadOutcome::Help(HELP_TEXT.to_owned())),
                "-V" | "--version" => {
                    return Ok(LoadOutcome::Version(format!("vmbot-rs v{VERSION}")));
                }
                _ => {}
            }
        }

        let mut cfg = Self::default();

        // When launched by systemd with `StateDirectory=vmbot`, default relative state path
        // to `$STATE_DIRECTORY/state.json` (`/var/lib/vmbot/state.json`).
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
                .map_err(|_| "invalid AUDIT_CHAT_ID".to_owned())?;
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
                .map_err(|_| "TRUST_THRESHOLD must be >= 1".to_owned())?;
            if parsed < 1 {
                return Err("TRUST_THRESHOLD must be >= 1".to_owned());
            }
            cfg.trust_threshold = parsed;
        }
        if let Some(v) = non_empty(getenv("PUNISH_ACTION")) {
            cfg.punish_action = PunishAction::parse(&v)?;
        }
        if let Some(v) = non_empty(getenv("MUTE_DURATION")) {
            cfg.mute_duration = parse_duration_str(&v)?;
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
                .map_err(|_| "invalid PER_CHAT_RATE_LIMIT".to_owned())?;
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
                .map_err(|_| "WORKERS must be >= 1".to_owned())?;
            if parsed < 1 {
                return Err("WORKERS must be >= 1".to_owned());
            }
            cfg.workers = parsed;
        }
        if let Some(v) = non_empty(getenv("QUEUE_SIZE")) {
            let parsed = v
                .parse::<usize>()
                .map_err(|_| "QUEUE_SIZE must be >= 1".to_owned())?;
            if parsed < 1 {
                return Err("QUEUE_SIZE must be >= 1".to_owned());
            }
            cfg.queue_size = parsed;
        }

        // CLI flag overrides (accepts both `--flag val`, `--flag=val`, and single-dash `-flag val` Go style).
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
                        .map_err(|_| format!("invalid {flag}"))?;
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
                        .map_err(|_| format!("invalid {flag}"))?;
                }
                "-punish" | "--punish" => {
                    let v = next_val(&flag)?;
                    cfg.punish_action = PunishAction::parse(&v)?;
                }
                "-mute-duration" | "--mute-duration" => {
                    let v = next_val(&flag)?;
                    cfg.mute_duration = parse_duration_str(&v)?;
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
                        .map_err(|_| format!("invalid {flag}"))?;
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
                        .map_err(|_| format!("invalid {flag}"))?;
                }
                "-queue-size" | "--queue-size" => {
                    let v = next_val(&flag)?;
                    cfg.queue_size = v
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| format!("invalid {flag}"))?;
                }
                _ => return Err("unrecognized command-line flag (see --help)".to_owned()),
            }
        }

        cfg.validate()?;
        Ok(LoadOutcome::Run(Box::new(cfg)))
    }

    pub fn redact(&self, text: &str) -> String {
        redact_credentials(text, [&self.bot_token, &self.webhook_secret])
    }

    pub fn validate(&mut self) -> Result<(), String> {
        if self.bot_token.trim().is_empty() {
            return Err("BOT_TOKEN (or --token) is required".to_owned());
        }
        if self.trust_threshold < 1 {
            return Err("trust_threshold must be >= 1".to_owned());
        }
        if self.mute_duration.is_zero() {
            return Err("mute_duration must be > 0".to_owned());
        }
        if self.workers < 1 {
            return Err("workers must be >= 1".to_owned());
        }
        if self.queue_size < 1 {
            return Err("queue_size must be >= 1".to_owned());
        }
        if self.webhook_addr.is_some() {
            if self.webhook_secret.is_empty()
                || self.webhook_secret.len() > 256
                || !self
                    .webhook_secret
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(
                    "WEBHOOK_SECRET must contain 1–256 letters, digits, hyphens or underscores"
                        .to_owned(),
                );
            }
            if self.webhook_path == "/"
                || self.webhook_path == "/healthz"
                || !self.webhook_path.starts_with('/')
                || !self
                    .webhook_path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
            {
                return Err(
                    "WEBHOOK_PATH must be a literal path distinct from / and /healthz".to_owned(),
                );
            }
        }
        if self.audit_chat_id > 0 {
            self.owner_ids.insert(self.audit_chat_id);
        }
        Ok(())
    }
}

pub(crate) fn redact_credentials(text: &str, mut credentials: [&str; 2]) -> String {
    // Redact the longer credential first if one happens to contain the other.
    credentials.sort_unstable_by_key(|credential| std::cmp::Reverse(credential.len()));
    credentials
        .into_iter()
        .filter(|credential| !credential.is_empty())
        .fold(text.to_owned(), |out, credential| {
            out.replace(credential, "[redacted]")
        })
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
        _ => Err(format!("invalid boolean for {field}")),
    }
}

fn parse_id_set(raw: &str) -> Result<HashSet<i64>, String> {
    let mut out = HashSet::new();
    for item in split_csv(raw) {
        let id = item
            .parse::<i64>()
            .map_err(|_| "invalid OWNER_IDS".to_owned())?;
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

/// Parse Go-compatible compound durations such as `24h`, `1h30m`, `5s`, `500ms`.
pub fn parse_duration_str(raw: &str) -> Result<Duration, String> {
    let mut s = raw.trim();
    if s.is_empty() {
        return Err("empty duration".to_owned());
    }
    let mut total_millis: u128 = 0;
    while !s.is_empty() {
        let num_end = s
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| "duration missing unit (ms, s, m, h, d)".to_owned())?;
        if num_end == 0 {
            return Err("invalid duration".to_owned());
        }
        let value: u128 = s[..num_end]
            .parse()
            .map_err(|_| "invalid number in duration".to_owned())?;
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
            _ => return Err("unsupported duration unit".to_owned()),
        };
        total_millis = total_millis
            .checked_add(value.saturating_mul(factor_ms))
            .ok_or_else(|| "duration overflow".to_owned())?;
        s = &rest[unit_end..];
    }
    if total_millis == 0 {
        return Err("duration must be > 0".to_owned());
    }
    let millis = u64::try_from(total_millis).map_err(|_| "duration overflow".to_owned())?;
    Ok(Duration::from_millis(millis))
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
            }
            _ => panic!("expected Help outcome"),
        }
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
    fn webhook_mode_requires_webhook_secret() {
        let env_map = HashMap::from([("BOT_TOKEN", "123:ABC"), ("WEBHOOK_ADDR", "127.0.0.1:8080")]);
        let err = Config::load(Vec::<String>::new(), |k| {
            env_map.get(k).map(|v| (*v).to_owned())
        })
        .err()
        .expect("expected webhook configuration error");
        assert!(err.contains("WEBHOOK_SECRET"));
    }
}
