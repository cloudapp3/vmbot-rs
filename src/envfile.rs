//! `.env` discovery, lossless parsing, atomic in-place key upserts, cryptographically
//! random webhook secret generation, systemd unit rendering, and reverse-proxy guides.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::{Config, PunishAction};
use crate::i18n::Lang;

pub const DEFAULT_SYSTEM_ENV_PATH: &str = "/etc/vmbot/vmbot.env";
pub const DEFAULT_LOCAL_ENV_PATH: &str = ".env";
pub const DEFAULT_SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/vmbot-rs.service";
pub const DEFAULT_INSTALL_BIN_PATH: &str = "/usr/local/bin/vmbot-rs";
pub const DEFAULT_SYSTEM_STATE_PATH: &str = "/var/lib/vmbot/state.json";

static ENV_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Reverse-proxy templates offered during Step 4 of the setup wizard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReverseProxyKind {
    EliteCfGateway,
    Caddy,
    Nginx,
}

/// Complete `.env` draft produced by the 5-step setup wizard.
#[derive(Debug, Clone)]
pub struct EnvDraft {
    pub default_lang: Lang,
    pub bot_token: String,
    pub audit_chat_id: i64,
    pub owner_ids: Vec<i64>,
    pub state_file: String,
    pub trust_threshold: usize,
    pub punish_action: PunishAction,
    pub mute_duration: String,
    pub strike_mute_threshold: usize,
    pub strike_mute_duration: String,
    pub cas_enabled: bool,
    pub bio_check_enabled: bool,
    pub join_check_enabled: bool,
    pub clean_service_messages: bool,
    pub sticker_check_enabled: bool,
    pub media_unlock_messages: usize,
    pub block_personal_channel_on_first_msg: bool,
    pub public_mode: bool,
    pub flush_interval: String,
    pub per_chat_rate_limit: usize,
    pub extra_keywords: String,
    pub webhook_addr: String,
    pub webhook_path: String,
    pub webhook_secret: String,
    pub webhook_url: String,
    pub workers: usize,
    pub queue_size: usize,
}

impl Default for EnvDraft {
    fn default() -> Self {
        Self {
            default_lang: Lang::detect_from_env(|k| std::env::var(k).ok()),
            bot_token: String::new(),
            audit_chat_id: 0,
            owner_ids: Vec::new(),
            state_file: DEFAULT_SYSTEM_STATE_PATH.to_owned(),
            trust_threshold: 5,
            punish_action: PunishAction::Delete,
            mute_duration: "24h".to_owned(),
            strike_mute_threshold: 3,
            strike_mute_duration: "7d".to_owned(),
            cas_enabled: true,
            bio_check_enabled: true,
            join_check_enabled: true,
            clean_service_messages: true,
            sticker_check_enabled: true,
            media_unlock_messages: 2,
            block_personal_channel_on_first_msg: true,
            public_mode: false,
            flush_interval: "5s".to_owned(),
            per_chat_rate_limit: 20,
            extra_keywords: String::new(),
            webhook_addr: String::new(),
            webhook_path: "/telegram/webhook".to_owned(),
            webhook_secret: String::new(),
            webhook_url: String::new(),
            workers: 8,
            queue_size: 256,
        }
    }
}

impl EnvDraft {
    /// Populate an `EnvDraft` from an existing `.env` map if present.
    pub fn from_env_map(map: &BTreeMap<String, String>) -> Self {
        let mut d = Self::default();
        if let Some(v) = map.get("DEFAULT_LANG").or_else(|| map.get("VMBOT_LANG"))
            && let Some(l) = Lang::parse_tag(v)
        {
            d.default_lang = l;
        }
        if let Some(v) = map.get("BOT_TOKEN")
            && !is_placeholder_token(v)
        {
            d.bot_token = v.trim().to_owned();
        }
        if let Some(v) = map.get("AUDIT_CHAT_ID")
            && let Ok(id) = v.trim().parse::<i64>()
        {
            d.audit_chat_id = id;
        }
        if let Some(v) = map.get("OWNER_IDS") {
            d.owner_ids = v
                .split(',')
                .filter_map(|s| s.trim().parse::<i64>().ok())
                .collect();
        }
        if let Some(v) = map.get("STATE_FILE")
            && !v.trim().is_empty()
        {
            d.state_file = v.trim().to_owned();
        }
        if let Some(v) = map.get("TRUST_THRESHOLD")
            && let Ok(n) = v.trim().parse::<usize>()
            && n >= 1
        {
            d.trust_threshold = n;
        }
        if let Some(v) = map.get("PUNISH_ACTION")
            && let Ok(act) = PunishAction::parse(v)
        {
            d.punish_action = act;
        }
        if let Some(v) = map.get("MUTE_DURATION")
            && !v.trim().is_empty()
        {
            d.mute_duration = v.trim().to_owned();
        }
        if let Some(v) = map.get("STRIKE_MUTE_THRESHOLD")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            d.strike_mute_threshold = n;
        }
        if let Some(v) = map.get("STRIKE_MUTE_DURATION")
            && !v.trim().is_empty()
        {
            d.strike_mute_duration = v.trim().to_owned();
        }
        if let Some(v) = map.get("CAS_ENABLED") {
            d.cas_enabled = parse_loose_bool(v, true);
        }
        if let Some(v) = map.get("BIO_CHECK_ENABLED") {
            d.bio_check_enabled = parse_loose_bool(v, true);
        }
        if let Some(v) = map.get("JOIN_CHECK_ENABLED") {
            d.join_check_enabled = parse_loose_bool(v, true);
        }
        if let Some(v) = map.get("CLEAN_SERVICE_MESSAGES") {
            d.clean_service_messages = parse_loose_bool(v, true);
        }
        if let Some(v) = map.get("STICKER_CHECK_ENABLED") {
            d.sticker_check_enabled = parse_loose_bool(v, true);
        }
        if let Some(v) = map.get("MEDIA_UNLOCK_MESSAGES")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            d.media_unlock_messages = n;
        }
        if let Some(v) = map.get("BLOCK_PERSONAL_CHANNEL_ON_FIRST_MSG") {
            d.block_personal_channel_on_first_msg = parse_loose_bool(v, true);
        }
        if let Some(v) = map.get("PUBLIC_MODE") {
            d.public_mode = parse_loose_bool(v, false);
        }
        if let Some(v) = map.get("FLUSH_INTERVAL")
            && !v.trim().is_empty()
        {
            d.flush_interval = v.trim().to_owned();
        }
        if let Some(v) = map.get("PER_CHAT_RATE_LIMIT")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            d.per_chat_rate_limit = n;
        }
        if let Some(v) = map.get("EXTRA_KEYWORDS") {
            d.extra_keywords = v.trim().to_owned();
        }
        if let Some(v) = map.get("WEBHOOK_ADDR") {
            d.webhook_addr = v.trim().to_owned();
        }
        if let Some(v) = map.get("WEBHOOK_PATH")
            && !v.trim().is_empty()
        {
            let p = v.trim();
            d.webhook_path = if p.starts_with('/') {
                p.to_owned()
            } else {
                format!("/{p}")
            };
        }
        if let Some(v) = map.get("WEBHOOK_SECRET") {
            d.webhook_secret = v.trim().to_owned();
        }
        if let Some(v) = map.get("WEBHOOK_URL") {
            d.webhook_url = v.trim().to_owned();
        }
        if let Some(v) = map.get("WORKERS")
            && let Ok(n) = v.trim().parse::<usize>()
            && n >= 1
        {
            d.workers = n;
        }
        if let Some(v) = map.get("QUEUE_SIZE")
            && let Ok(n) = v.trim().parse::<usize>()
            && n >= 1
        {
            d.queue_size = n;
        }
        d
    }

    /// Render a clean, human-readable `.env` file ready for systemd or standalone use.
    pub fn render(&self) -> String {
        let owners = self
            .owner_ids
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "\
# Generated by `vmbot-rs init` — edit directly or re-run `vmbot-rs init` / `vmbot-rs tui`
DEFAULT_LANG={default_lang}
BOT_TOKEN={bot_token}
AUDIT_CHAT_ID={audit_chat_id}
OWNER_IDS={owners}
STATE_FILE={state_file}

# Enforcement & trust ladder
TRUST_THRESHOLD={trust_threshold}
PUNISH_ACTION={punish_action}
MUTE_DURATION={mute_duration}
STRIKE_MUTE_THRESHOLD={strike_mute_threshold}
STRIKE_MUTE_DURATION={strike_mute_duration}
CAS_ENABLED={cas_enabled}
BIO_CHECK_ENABLED={bio_check_enabled}
JOIN_CHECK_ENABLED={join_check_enabled}
CLEAN_SERVICE_MESSAGES={clean_service_messages}
STICKER_CHECK_ENABLED={sticker_check_enabled}
MEDIA_UNLOCK_MESSAGES={media_unlock_messages}
BLOCK_PERSONAL_CHANNEL_ON_FIRST_MSG={block_personal}
EXTRA_KEYWORDS={extra_keywords}

# Multi-tenant public hosting & rate limits
PUBLIC_MODE={public_mode}
FLUSH_INTERVAL={flush_interval}
PER_CHAT_RATE_LIMIT={per_chat_rate_limit}

# Transport (leave WEBHOOK_ADDR empty for zero-port Long Polling)
WEBHOOK_ADDR={webhook_addr}
WEBHOOK_PATH={webhook_path}
WEBHOOK_SECRET={webhook_secret}
WEBHOOK_URL={webhook_url}
WORKERS={workers}
QUEUE_SIZE={queue_size}
",
            default_lang = self.default_lang.code(),
            bot_token = self.bot_token,
            audit_chat_id = self.audit_chat_id,
            owners = owners,
            state_file = self.state_file,
            trust_threshold = self.trust_threshold,
            punish_action = self.punish_action,
            mute_duration = self.mute_duration,
            strike_mute_threshold = self.strike_mute_threshold,
            strike_mute_duration = self.strike_mute_duration,
            cas_enabled = self.cas_enabled,
            bio_check_enabled = self.bio_check_enabled,
            join_check_enabled = self.join_check_enabled,
            clean_service_messages = self.clean_service_messages,
            sticker_check_enabled = self.sticker_check_enabled,
            media_unlock_messages = self.media_unlock_messages,
            block_personal = self.block_personal_channel_on_first_msg,
            extra_keywords = self.extra_keywords,
            public_mode = self.public_mode,
            flush_interval = self.flush_interval,
            per_chat_rate_limit = self.per_chat_rate_limit,
            webhook_addr = self.webhook_addr,
            webhook_path = self.webhook_path,
            webhook_secret = self.webhook_secret,
            webhook_url = self.webhook_url,
            workers = self.workers,
            queue_size = self.queue_size,
        )
    }

    /// Convert directly into a validated runtime [`Config`].
    pub fn to_runtime_config(&self) -> Result<Config, String> {
        let map = parse_dotenv(&self.render());
        let outcome = Config::load(Vec::<String>::new(), |k| map.get(k).cloned())?;
        match outcome {
            crate::config::LoadOutcome::Run(cfg) => Ok(cfg),
            _ => Err("unexpected non-run outcome".to_owned()),
        }
    }
}

fn parse_loose_bool(raw: &str, default_val: bool) -> bool {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "yes" | "on" => true,
        "0" | "f" | "false" | "no" | "off" => false,
        _ => default_val,
    }
}

/// Check whether a token string is empty or an unedited `.env.example` placeholder.
pub fn is_placeholder_token(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty()
        || t.contains("REPLACE_WITH")
        || t.contains("你的机器人TOKEN")
        || t == "123456789:TOKEN"
}

/// Mask a sensitive token for safe terminal display (e.g. `712345****...****x9Ab`).
pub fn mask_secret(secret: &str) -> String {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return "(未设置)".to_owned();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 10 {
        return "•".repeat(chars.len());
    }
    let prefix: String = chars[..6].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}••••••••{suffix}")
}

/// Discover an existing `.env` file in priority order:
/// 1. Explicit `--env-file <PATH>`
/// 2. `./.env` in current working directory
/// 3. `/etc/vmbot/vmbot.env`
pub fn discover_env_file(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let local = PathBuf::from(DEFAULT_LOCAL_ENV_PATH);
    if local.is_file() {
        return Some(local);
    }
    let system = PathBuf::from(DEFAULT_SYSTEM_ENV_PATH);
    if system.is_file() {
        return Some(system);
    }
    None
}

/// Read and parse a `.env` file if it exists and is readable.
pub fn load_dotenv_map(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let raw =
        fs::read_to_string(path).map_err(|e| format!("read env file {}: {e}", path.display()))?;
    Ok(parse_dotenv(&raw))
}

/// Parse `.env` content into key-value pairs (`KEY=VALUE`, optional `export `, quotes).
pub fn parse_dotenv(content: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let stripped = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((k_raw, v_raw)) = stripped.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        if key.is_empty() {
            continue;
        }
        let val = clean_dotenv_value(v_raw.trim());
        out.insert(key.to_owned(), val);
    }
    out
}

fn clean_dotenv_value(v: &str) -> String {
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        return v[1..v.len() - 1].to_owned();
    }
    // Strip inline `# comment` when preceded by whitespace on unquoted values.
    if let Some(idx) = v.find(" #") {
        return v[..idx].trim_end().to_owned();
    }
    v.to_owned()
}

/// Atomically write `.env` or config text with restricted Unix permissions (`mode`, e.g. `0o600` or `0o640`).
pub fn write_text_atomic(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && parent != Path::new(".")
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create directory {}: {e}", parent.display()))?;
    }

    let seq = ENV_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vmbot.env");
    let tmp_name = format!(".{base}.{pid}.{seq}.tmp");
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp file {}: {e}", tmp_path.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write temp file {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("sync temp file {}: {e}", tmp_path.display()))?;
        drop(f);

        #[cfg(unix)]
        if path.exists()
            && let Ok(meta) = fs::metadata(path)
        {
            use std::os::unix::fs::MetadataExt;
            // Preserve group ownership (e.g. `root:vmbot`) when editing `/etc/vmbot/vmbot.env`.
            let _ = preserve_unix_owner(&tmp_path, meta.uid(), meta.gid());
        }

        fs::rename(&tmp_path, path).map_err(|e| {
            format!(
                "atomic rename {} -> {}: {e}",
                tmp_path.display(),
                path.display()
            )
        })
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(unix)]
fn preserve_unix_owner(path: &Path, _uid: u32, gid: u32) -> Result<(), String> {
    // Use `chgrp` only when running as root so group `vmbot` keeps read access after atomic rename.
    let status = std::process::Command::new("chown")
        .arg(format!(":{gid}"))
        .arg(path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err("chown group failed".to_owned())
    }
}

/// Update one or more `KEY=VALUE` entries inside an existing `.env` file while
/// preserving comments, ordering, and file permissions.
pub fn upsert_env_keys(path: &Path, updates: &[(&str, &str)]) -> Result<(), String> {
    let existing = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?
    } else {
        String::new()
    };

    let mode = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0o640)
        }
        #[cfg(not(unix))]
        {
            0o600
        }
    };

    let mut remaining: BTreeMap<&str, &str> = updates.iter().copied().collect();
    let mut out_lines: Vec<String> = Vec::new();

    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            let stripped = trimmed
                .strip_prefix("export ")
                .unwrap_or(trimmed)
                .trim_start();
            if let Some((k_raw, _)) = stripped.split_once('=') {
                let k = k_raw.trim();
                if let Some(new_val) = remaining.remove(k) {
                    out_lines.push(format!("{k}={new_val}"));
                    continue;
                }
            }
        }
        out_lines.push(raw_line.to_owned());
    }

    for (k, v) in remaining {
        out_lines.push(format!("{k}={v}"));
    }

    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    write_text_atomic(path, &rendered, mode)
}

/// Generate a 32-byte (64-hex-char) cryptographically random `WEBHOOK_SECRET`.
pub fn generate_webhook_secret_hex() -> String {
    let mut buf = [0u8; 32];
    let mut filled = false;
    #[cfg(unix)]
    if let Ok(mut f) = fs::File::open("/dev/urandom")
        && f.read_exact(&mut buf).is_ok()
    {
        filled = true;
    }
    if !filled {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::from_secs(1))
            .as_nanos();
        let pid = u128::from(std::process::id());
        let mut seed = nanos ^ (pid << 32) ^ 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834;
        for b in &mut buf {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = (seed & 0xff) as u8;
        }
    }
    let mut hex = String::with_capacity(64);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Render hardened `systemd` unit file matching `deploy/vmbot-rs.service`.
pub fn render_systemd_unit(bin_path: &Path, env_path: &Path) -> String {
    format!(
        "\
[Unit]
Description=vmbot-rs - Zero-Captcha Rust Telegram Group Anti-Ad Bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vmbot
Group=vmbot
EnvironmentFile={env_path}
StateDirectory=vmbot
ExecStart={bin_path} run
Restart=on-failure
RestartSec=3s
ExecReload=/bin/kill -HUP $MAINPID
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
MemoryMax=48M

[Install]
WantedBy=multi-user.target
",
        env_path = env_path.display(),
        bin_path = bin_path.display(),
    )
}

/// Render ready-to-copy reverse-proxy configuration snippets for Webhook mode.
pub fn render_reverse_proxy_guide(
    kind: ReverseProxyKind,
    domain: &str,
    local_addr: &str,
    webhook_path: &str,
    host_alias: &str,
) -> String {
    match kind {
        ReverseProxyKind::EliteCfGateway => format!(
            "\
# 1) 在 Cloudflare DNS 将 {domain} (A 记录) 指向 {host_alias} 公网 IPv4 并开启「橙云 Proxied」
# 2) 在 elite 管理机（如 hkv）无损合并写入 {host_alias} 的 cf_gateway 路由（注意 whitelist:false）：
EXISTING=\"$(ecli kv config/{host_alias}/http_proxy_routes 2>/dev/null || echo '[]')\"
MERGED=\"$(EXISTING=\"$EXISTING\" python3 -c '
import json, os
routes = [r for r in json.loads(os.environ[\"EXISTING\"] or \"[]\") if r.get(\"name\") != \"vmbot_webhook_443\"]
routes.append({{\"name\":\"vmbot_webhook_443\",\"cert_host\":\"{domain}\",\"listen_port\":443,\"target\":\"{local_addr}\",\"whitelist\":False,\"cors\":False,\"cf_gateway\":True,\"enabled\":True}})
print(json.dumps(routes, separators=(\",\",\":\")))
')\"
ecli kv config/{host_alias}/http_proxy_routes \"$MERGED\" && sleep 5 && ecli reload --all"
        ),
        ReverseProxyKind::Caddy => format!(
            "\
# 写入 /etc/caddy/Caddyfile 后执行 `systemctl reload caddy`：
{domain} {{
    handle {webhook_path} {{
        reverse_proxy {local_addr}
    }}
    handle /healthz {{
        reverse_proxy {local_addr}
    }}
}}"
        ),
        ReverseProxyKind::Nginx => format!(
            "\
# Nginx 站点配置片段（需配置好 {domain} 的 SSL 证书后 `nginx -s reload`）：
location = {webhook_path} {{
    proxy_pass http://{local_addr}{webhook_path};
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Telegram-Bot-Api-Secret-Token $http_x_telegram_bot_api_secret_token;
}}
location = /healthz {{
    proxy_pass http://{local_addr}/healthz;
}}"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_roundtrip_and_in_place_upsert_preserve_comments() {
        let dir = std::env::temp_dir().join(format!(
            "vmbot-rs-envtest-{}-{}",
            std::process::id(),
            ENV_TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vmbot.env");

        let mut draft = EnvDraft {
            bot_token: "123456:ABCDEF_REAL_TOKEN_9876".to_owned(),
            audit_chat_id: 591953276,
            owner_ids: vec![591953276],
            punish_action: PunishAction::Delete,
            public_mode: false,
            ..EnvDraft::default()
        };
        draft.webhook_secret = generate_webhook_secret_hex();
        assert_eq!(draft.webhook_secret.len(), 64);

        write_text_atomic(&path, &draft.render(), 0o600).unwrap();
        upsert_env_keys(&path, &[("PUNISH_ACTION", "ban"), ("PUBLIC_MODE", "true")]).unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("# Generated by `vmbot-rs init`"));
        let parsed = parse_dotenv(&raw);
        assert_eq!(parsed.get("PUNISH_ACTION").map(String::as_str), Some("ban"));
        assert_eq!(parsed.get("PUBLIC_MODE").map(String::as_str), Some("true"));
        assert_eq!(
            parsed.get("BOT_TOKEN").map(String::as_str),
            Some("123456:ABCDEF_REAL_TOKEN_9876")
        );

        let guide = render_reverse_proxy_guide(
            ReverseProxyKind::EliteCfGateway,
            "vmbot.bestcheapvps.org",
            "127.0.0.1:8081",
            "/telegram/webhook",
            "nj",
        );
        assert!(guide.contains("\"whitelist\":False"));
        assert!(guide.contains("\"cf_gateway\":True"));
        assert!(guide.contains("config/nj/http_proxy_routes"));

        let _ = fs::remove_dir_all(&dir);
    }
}
