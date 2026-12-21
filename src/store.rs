//! Crash-safe embedded SQLite (WAL) state store with in-memory L0 `HotCache`,
//! delta-batched background flushes, cross-process `PRAGMA data_version` sync,
//! `root` vs `User=vmbot` WAL permission preservation, and automatic one-shot
//! atomic migration from legacy `state.json` (`state.json.v0.1.bak` rollback backup).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::config::PunishAction;
use crate::detector::{compact_text, normalize_text};
use crate::i18n::Lang;

/// Global rule scope (`scope_chat_id = 0`) shared across all groups on this bot instance.
pub const GLOBAL_RULE_SCOPE: i64 = 0;

/// Per-chat trust progression for one user (wire-compatible with legacy `state.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRecord {
    #[serde(default)]
    pub approved_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub strikes: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub whitelisted: bool,
    #[serde(default)]
    pub updated_at: i64,
}

/// Per-chat cumulative interception metrics (wire-compatible with legacy `state.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatStats {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chat_title: String,
    #[serde(default)]
    pub total: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_rule: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub unbanned: u64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub last_blocked: i64,
}

/// Built-in one-click group policy presets for `/settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyPreset {
    StrictTrade,
    TechCommunity,
    ChillChat,
}

impl PolicyPreset {
    pub fn parse(code: &str) -> Option<Self> {
        match code.trim().to_ascii_lowercase().as_str() {
            "strict" => Some(Self::StrictTrade),
            "tech" => Some(Self::TechCommunity),
            "chill" => Some(Self::ChillChat),
            _ => None,
        }
    }
}

/// Optional per-group policy overrides enabling multi-tenant self-service governance.
/// Any `None` field inherits the daemon's global `Config` default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_chat_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub punish_action: Option<PunishAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_threshold: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_unlock_messages: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strike_mute_threshold: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strike_mute_duration_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_check_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_service_msg_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bio_check_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticker_check_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cas_enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<Lang>,
}

impl ChatPolicy {
    pub fn is_empty(&self) -> bool {
        self.audit_chat_id.is_none()
            && self.punish_action.is_none()
            && self.trust_threshold.is_none()
            && self.media_unlock_messages.is_none()
            && self.strike_mute_threshold.is_none()
            && self.strike_mute_duration_secs.is_none()
            && self.join_check_enabled.is_none()
            && self.clean_service_msg_enabled.is_none()
            && self.bio_check_enabled.is_none()
            && self.sticker_check_enabled.is_none()
            && self.cas_enabled.is_none()
            && self.lang.is_none()
    }

    /// Apply a built-in scenario preset while preserving `audit_chat_id` and `lang`.
    pub fn apply_preset(&mut self, preset: PolicyPreset) {
        match preset {
            PolicyPreset::StrictTrade => {
                self.punish_action = Some(PunishAction::Delete);
                self.strike_mute_threshold = Some(2);
                self.strike_mute_duration_secs = Some(7 * 86_400);
                self.trust_threshold = Some(6);
                self.media_unlock_messages = Some(3);
                self.join_check_enabled = Some(true);
                self.clean_service_msg_enabled = Some(true);
                self.bio_check_enabled = Some(true);
                self.sticker_check_enabled = Some(true);
                self.cas_enabled = Some(true);
            }
            PolicyPreset::TechCommunity => {
                self.punish_action = Some(PunishAction::Delete);
                self.strike_mute_threshold = Some(3);
                self.strike_mute_duration_secs = Some(7 * 86_400);
                self.trust_threshold = Some(5);
                self.media_unlock_messages = Some(2);
                self.join_check_enabled = Some(true);
                self.clean_service_msg_enabled = Some(true);
                self.bio_check_enabled = Some(true);
                self.sticker_check_enabled = Some(true);
                self.cas_enabled = Some(true);
            }
            PolicyPreset::ChillChat => {
                self.punish_action = Some(PunishAction::Delete);
                self.strike_mute_threshold = Some(5);
                self.strike_mute_duration_secs = Some(24 * 3600);
                self.trust_threshold = Some(3);
                self.media_unlock_messages = Some(1);
                self.join_check_enabled = Some(true);
                self.clean_service_msg_enabled = Some(true);
                self.bio_check_enabled = Some(false);
                self.sticker_check_enabled = Some(true);
                self.cas_enabled = Some(true);
            }
        }
    }

    /// Reset moderation threshold overrides back to global `.env` defaults,
    /// preserving `audit_chat_id` and `lang` bindings.
    pub fn reset_moderation_overrides(&mut self) {
        self.punish_action = None;
        self.trust_threshold = None;
        self.media_unlock_messages = None;
        self.strike_mute_threshold = None;
        self.strike_mute_duration_secs = None;
        self.join_check_enabled = None;
        self.clean_service_msg_enabled = None;
        self.bio_check_enabled = None;
        self.sticker_check_enabled = None;
        self.cas_enabled = None;
    }
}

/// Dynamic blacklist / whitelist rule category stored in SQLite `custom_rules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CustomRuleKind {
    BlockKeyword,
    AllowDomain,
    BlockStickerSet,
    BlockHandle,
}

impl CustomRuleKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockKeyword => "block_kw",
            Self::AllowDomain => "allow_domain",
            Self::BlockStickerSet => "block_sticker",
            Self::BlockHandle => "block_handle",
        }
    }

    pub const fn short_code(self) -> &'static str {
        match self {
            Self::BlockKeyword => "kw",
            Self::AllowDomain => "dom",
            Self::BlockStickerSet => "stk",
            Self::BlockHandle => "hdl",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "block_kw" | "kw" => Some(Self::BlockKeyword),
            "allow_domain" | "dom" => Some(Self::AllowDomain),
            "block_sticker" | "stk" => Some(Self::BlockStickerSet),
            "block_handle" | "hdl" => Some(Self::BlockHandle),
            _ => None,
        }
    }
}

/// Normalize and validate a user-supplied custom rule token, returning `(clean_display, norm_key)`.
pub fn normalize_custom_rule_value(
    kind: CustomRuleKind,
    raw: &str,
) -> Result<(String, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty rule pattern".to_owned());
    }
    match kind {
        CustomRuleKind::BlockKeyword => {
            let clean: String = trimmed.chars().take(64).collect();
            let norm = compact_text(&normalize_text(&clean));
            let char_cnt = norm.chars().count();
            let has_non_ascii = !norm.is_ascii();
            let min_len = if has_non_ascii { 2 } else { 3 };
            if char_cnt < min_len {
                return Err(format!("keyword too short after normalization: {clean:?}"));
            }
            Ok((clean, norm))
        }
        CustomRuleKind::AllowDomain => {
            let mut s = trimmed.to_ascii_lowercase();
            for prefix in ["https://", "http://"] {
                if let Some(rest) = s.strip_prefix(prefix) {
                    s = rest.to_owned();
                }
            }
            if let Some((host_port, _)) = s.split_once('/') {
                s = host_port.to_owned();
            }
            if let Some((host, _)) = s.split_once(':') {
                s = host.to_owned();
            }
            if let Some(rest) = s.strip_prefix("www.") {
                s = rest.to_owned();
            }
            let host = s.trim_matches('.').to_owned();
            if host.len() < 4
                || !host.contains('.')
                || !host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            {
                return Err(format!("invalid domain name: {trimmed:?}"));
            }
            Ok((host.clone(), host))
        }
        CustomRuleKind::BlockStickerSet => {
            let mut s = trimmed;
            for prefix in [
                "https://t.me/addstickers/",
                "http://t.me/addstickers/",
                "t.me/addstickers/",
            ] {
                if s.len() > prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
                    s = &s[prefix.len()..];
                    break;
                }
            }
            let s = s.split(['/', '?', ' ']).next().unwrap_or("").trim();
            if s.len() < 3
                || s.len() > 64
                || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(format!("invalid sticker set_name: {trimmed:?}"));
            }
            Ok((s.to_owned(), s.to_ascii_lowercase()))
        }
        CustomRuleKind::BlockHandle => {
            let mut s = trimmed;
            for prefix in [
                "https://t.me/",
                "http://t.me/",
                "t.me/",
                "https://telegram.me/",
                "telegram.me/",
            ] {
                if s.len() > prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
                    s = &s[prefix.len()..];
                    break;
                }
            }
            let s = s
                .trim_start_matches(['@', '＠'])
                .split(['/', '?', ' '])
                .next()
                .unwrap_or("")
                .trim();
            if s.len() < 4
                || s.len() > 32
                || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(format!("invalid Telegram @handle: {trimmed:?}"));
            }
            Ok((format!("@{s}"), s.to_ascii_lowercase()))
        }
    }
}

/// Persisted custom rule entry in `custom_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: i64,
    pub scope_chat_id: i64,
    pub kind: CustomRuleKind,
    pub raw_value: String,
    pub norm_value: String,
    pub source: String,
    pub created_by: i64,
    pub created_at: i64,
}

/// Pre-merged, zero-allocation L0 rule snapshot for a group (`scope_chat_id` + `GLOBAL_RULE_SCOPE`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompiledChatRules {
    pub block_keywords: Vec<String>,
    pub allow_domains: BTreeSet<String>,
    pub block_sticker_sets: BTreeSet<String>,
    pub block_handles: BTreeSet<String>,
}

impl CompiledChatRules {
    pub fn is_empty(&self) -> bool {
        self.block_keywords.is_empty()
            && self.allow_domains.is_empty()
            && self.block_sticker_sets.is_empty()
            && self.block_handles.is_empty()
    }

    pub fn is_domain_allowed(&self, host: &str) -> bool {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let stripped = lower.strip_prefix("www.").unwrap_or(&lower);
        if self.allow_domains.contains(stripped) {
            return true;
        }
        self.allow_domains.iter().any(|allowed| {
            stripped.len() > allowed.len()
                && stripped.ends_with(allowed.as_str())
                && stripped.as_bytes()[stripped.len() - allowed.len() - 1] == b'.'
        })
    }
}

/// One candidate feature extracted by `/spam` awaiting 1-click confirmation or rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportCandidate {
    pub id: i64,
    pub batch_id: i64,
    pub chat_id: i64,
    pub target_id: i64,
    pub target_is_sender_chat: bool,
    pub kind: CustomRuleKind,
    pub raw_value: String,
    pub norm_value: String,
    pub applied_rule_id: Option<i64>,
    pub global_rule_id: Option<i64>,
    pub created_at: i64,
}

/// Input candidate item before database ID assignment.
#[derive(Debug, Clone)]
pub struct NewCandidateItem {
    pub kind: CustomRuleKind,
    pub raw_value: String,
    pub norm_value: String,
    pub auto_apply: bool,
}

/// Result of undoing a `/spam` report batch (`vms:undo:<cid>:<batch_id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoBatchOutcome {
    pub chat_id: i64,
    pub target_id: i64,
    pub target_is_sender_chat: bool,
    pub removed_rules: usize,
}

/// Read-only per-group overview row rendered by `ratatui` and `/settings` group picker.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupOverviewRow {
    pub chat_id: i64,
    pub chat_title: String,
    pub blocked_total: u64,
    pub unbanned_total: u64,
    pub trusted_members: usize,
    pub tracked_members: usize,
    pub custom_rules_count: usize,
    pub last_blocked: i64,
    pub by_rule: BTreeMap<String, u64>,
    pub policy: ChatPolicy,
}

/// Complete read-only snapshot of all protected groups and interception counters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DashboardSnapshot {
    pub total_blocked: u64,
    pub total_unbanned: u64,
    pub total_trusted_members: usize,
    pub total_tracked_members: usize,
    pub total_custom_rules: usize,
    pub last_blocked: i64,
    pub by_rule: BTreeMap<String, u64>,
    pub groups: Vec<GroupOverviewRow>,
}

/// Legacy `v0.1.0–v0.1.5` JSON schema retained strictly for seamless 1-shot migration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct LegacyPersistedSnapshot {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    members: BTreeMap<String, MemberRecord>,
    #[serde(default)]
    allowed_sender_chats: BTreeMap<String, bool>,
    #[serde(default)]
    stats: BTreeMap<String, ChatStats>,
    #[serde(default)]
    chat_policies: BTreeMap<String, ChatPolicy>,
}

fn default_version() -> u32 {
    1
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Default, Clone)]
struct HotData {
    members: BTreeMap<(i64, i64), MemberRecord>,
    allowed_sender_chats: BTreeSet<(i64, i64)>,
    stats: BTreeMap<i64, ChatStats>,
    chat_policies: BTreeMap<i64, ChatPolicy>,
    custom_rules: Vec<CustomRule>,
}

#[derive(Default, Clone)]
struct PendingDelta {
    upserted_members: BTreeSet<(i64, i64)>,
    deleted_members: BTreeSet<(i64, i64)>,
    upserted_sender_chats: BTreeSet<(i64, i64)>,
    upserted_stats: BTreeSet<i64>,
    upserted_policies: BTreeSet<i64>,
    deleted_policies: BTreeSet<i64>,
    purged_chats: BTreeSet<i64>,
}

impl PendingDelta {
    fn is_empty(&self) -> bool {
        self.upserted_members.is_empty()
            && self.deleted_members.is_empty()
            && self.upserted_sender_chats.is_empty()
            && self.upserted_stats.is_empty()
            && self.upserted_policies.is_empty()
            && self.deleted_policies.is_empty()
            && self.purged_chats.is_empty()
    }

    fn merge_back_failed(&mut self, failed: Self) {
        for k in failed.upserted_members {
            if !self.deleted_members.contains(&k) {
                self.upserted_members.insert(k);
            }
        }
        for k in failed.deleted_members {
            if !self.upserted_members.contains(&k) {
                self.deleted_members.insert(k);
            }
        }
        self.upserted_sender_chats
            .extend(failed.upserted_sender_chats);
        self.upserted_stats.extend(failed.upserted_stats);
        for cid in failed.upserted_policies {
            if !self.deleted_policies.contains(&cid) {
                self.upserted_policies.insert(cid);
            }
        }
        for cid in failed.deleted_policies {
            if !self.upserted_policies.contains(&cid) {
                self.deleted_policies.insert(cid);
            }
        }
        self.purged_chats.extend(failed.purged_chats);
    }
}

struct StoreInner {
    data: HotData,
    delta: PendingDelta,
    dirty_gen: u64,
    flushed_gen: u64,
    last_data_version: i64,
}

/// Thread-safe embedded SQLite (WAL) store backed by an in-memory `HotData` read cache.
pub struct Store {
    configured_path: Option<PathBuf>,
    db_path: Option<PathBuf>,
    legacy_json_path: Option<PathBuf>,
    default_threshold: usize,
    inner: RwLock<StoreInner>,
    db_conn: Arc<StdMutex<Option<Connection>>>,
    flush_mu: AsyncMutex<()>,
}

/// Derive `(sqlite_db_path, optional_legacy_json_path)` without requiring `.env` edits.
pub fn resolve_sqlite_paths(raw: &Path) -> (PathBuf, Option<PathBuf>) {
    let ext_is_json = raw
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    if ext_is_json {
        (raw.with_extension("db"), Some(raw.to_path_buf()))
    } else {
        (raw.to_path_buf(), Some(raw.with_extension("json")))
    }
}

impl Store {
    /// Open SQLite state store (automatically migrating legacy `state.json` if present)
    /// or initialize an in-memory SQLite database when `path` is `None`.
    pub fn open(path: Option<PathBuf>, default_threshold: usize) -> Result<Self, String> {
        let threshold = default_threshold.max(1);
        let clean_path = path.filter(|p| !p.as_os_str().is_empty());

        let (db_path, legacy_json_path) = match clean_path.as_deref() {
            Some(p) => {
                let (db, leg) = resolve_sqlite_paths(p);
                (Some(db), leg)
            }
            None => (None, None),
        };

        let mut conn_opt: Option<Connection> = None;
        let mut hot = HotData::default();
        let mut data_ver = 0i64;

        match db_path.as_deref() {
            None => {
                let mut conn = Connection::open_in_memory()
                    .map_err(|e| format!("open in-memory sqlite failed: {e}"))?;
                init_sqlite_schema(&conn)?;
                data_ver = query_data_version(&conn);
                hot = load_all_from_sqlite(&mut conn)?;
                conn_opt = Some(conn);
            }
            Some(dbp) => {
                let legacy_exists = legacy_json_path.as_deref().is_some_and(Path::exists);
                let db_exists = dbp.exists();

                match open_and_prepare_file_db(dbp, legacy_json_path.as_deref()) {
                    Ok(mut conn) => {
                        data_ver = query_data_version(&conn);
                        hot = load_all_from_sqlite(&mut conn)?;
                        conn_opt = Some(conn);
                    }
                    Err(err) => {
                        // Fail immediately if an existing `state.db` or `state.json` could not be
                        // opened/migrated; if neither file existed yet (e.g. unwritable parent dir),
                        // defer connection open error to `flush()` so `is_dirty()` retains retry state.
                        if db_exists || legacy_exists {
                            return Err(err);
                        }
                    }
                }
            }
        }

        Ok(Self {
            configured_path: clean_path,
            db_path,
            legacy_json_path,
            default_threshold: threshold,
            inner: RwLock::new(StoreInner {
                data: hot,
                delta: PendingDelta::default(),
                dirty_gen: 0,
                flushed_gen: 0,
                last_data_version: data_ver,
            }),
            db_conn: Arc::new(StdMutex::new(conn_opt)),
            flush_mu: AsyncMutex::new(()),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.db_path.as_deref().or(self.configured_path.as_deref())
    }

    pub fn sqlite_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// Reload committed SQLite state into `HotData` (used on `SIGHUP`, every `2s` in
    /// `vmbot-rs tui`, and automatically when `PRAGMA data_version` detects external writes).
    pub fn reload_from_disk(&self) -> Result<bool, String> {
        let Some(ref dbp) = self.db_path else {
            return Ok(false);
        };
        if !dbp.exists() {
            return Ok(false);
        }

        let mut conn_guard = self.db_conn.lock().expect("sqlite mutex poisoned");
        if conn_guard.is_none() {
            *conn_guard = Some(open_and_prepare_file_db(
                dbp,
                self.legacy_json_path.as_deref(),
            )?);
        }
        let conn = conn_guard.as_mut().expect("sqlite connection initialized");
        let fresh_ver = query_data_version(conn);
        let fresh_data = load_all_from_sqlite(conn)?;
        drop(conn_guard);

        let mut guard = self.inner.write().expect("store lock poisoned");
        let mut merged = fresh_data;
        // Preserve any un-flushed in-memory delta rows so live traffic is never lost.
        for cid in &guard.delta.purged_chats {
            merged.members.retain(|(c, _), _| c != cid);
            merged.allowed_sender_chats.retain(|(c, _)| c != cid);
            merged.stats.remove(cid);
            merged.chat_policies.remove(cid);
        }
        for k in &guard.delta.deleted_members {
            merged.members.remove(k);
        }
        for k in &guard.delta.upserted_members {
            if let Some(rec) = guard.data.members.get(k) {
                merged.members.insert(*k, rec.clone());
            }
        }
        for k in &guard.delta.upserted_sender_chats {
            if guard.data.allowed_sender_chats.contains(k) {
                merged.allowed_sender_chats.insert(*k);
            }
        }
        for cid in &guard.delta.upserted_stats {
            if let Some(st) = guard.data.stats.get(cid) {
                merged.stats.insert(*cid, st.clone());
            }
        }
        for cid in &guard.delta.deleted_policies {
            merged.chat_policies.remove(cid);
        }
        for cid in &guard.delta.upserted_policies {
            if let Some(p) = guard.data.chat_policies.get(cid) {
                merged.chat_policies.insert(*cid, p.clone());
            }
        }

        guard.data = merged;
        guard.last_data_version = fresh_ver;
        Ok(true)
    }

    /// Check `PRAGMA data_version` (~microseconds, zero table scan) and reload `HotData`
    /// only if another process (such as `vmbot-rs tui`) committed changes to `state.db`.
    pub fn sync_if_external_change(&self) -> Result<bool, String> {
        if self.db_path.is_none() {
            return Ok(false);
        }
        let ext_changed = {
            let conn_guard = self.db_conn.lock().expect("sqlite mutex poisoned");
            let Some(ref conn) = *conn_guard else {
                return Ok(false);
            };
            let current_ver = query_data_version(conn);
            let inner = self.inner.read().expect("store lock poisoned");
            current_ver != inner.last_data_version
        };
        if ext_changed {
            return self.reload_from_disk();
        }
        Ok(false)
    }

    /// Record or update a group's human-readable title in memory so newly joined groups
    /// appear immediately in `/settings` even before blocking their first spam message.
    pub fn register_chat(&self, chat_id: i64, chat_title: Option<&str>) {
        if chat_id >= 0 {
            return;
        }
        let clean_title = chat_title.map(str::trim).unwrap_or("");
        let mut guard = self.inner.write().expect("store lock poisoned");
        if let Some(existing) = guard.data.stats.get_mut(&chat_id) {
            if !clean_title.is_empty() && existing.chat_title != clean_title {
                existing.chat_title = clean_title.to_owned();
                guard.delta.upserted_stats.insert(chat_id);
                guard.dirty_gen += 1;
            }
            return;
        }
        let cs = ChatStats {
            chat_title: clean_title.to_owned(),
            ..ChatStats::default()
        };
        guard.data.stats.insert(chat_id, cs);
        guard.delta.upserted_stats.insert(chat_id);
        guard.dirty_gen += 1;
    }

    pub fn chat_title(&self, chat_id: i64) -> Option<String> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .stats
            .get(&chat_id)
            .map(|s| s.chat_title.clone())
            .filter(|t| !t.is_empty())
    }

    /// Return all known group `(chat_id, chat_title)` entries sorted by activity/ID.
    pub fn known_groups(&self) -> Vec<(i64, String)> {
        let snap = self.snapshot_dashboard();
        snap.groups
            .into_iter()
            .map(|g| (g.chat_id, g.chat_title))
            .collect()
    }

    pub fn effective_threshold(&self, chat_id: i64) -> usize {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .chat_policies
            .get(&chat_id)
            .and_then(|p| p.trust_threshold)
            .unwrap_or(self.default_threshold)
            .max(1)
    }

    pub fn chat_policy(&self, chat_id: i64) -> ChatPolicy {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .chat_policies
            .get(&chat_id)
            .cloned()
            .unwrap_or_default()
    }

    pub async fn update_chat_policy<F>(
        &self,
        chat_id: i64,
        updater: F,
    ) -> Result<ChatPolicy, String>
    where
        F: FnOnce(&mut ChatPolicy),
    {
        let updated = {
            let mut guard = self.inner.write().expect("store lock poisoned");
            let entry = guard.data.chat_policies.entry(chat_id).or_default();
            updater(entry);
            let snapshot = entry.clone();
            if snapshot.is_empty() {
                guard.data.chat_policies.remove(&chat_id);
                guard.delta.upserted_policies.remove(&chat_id);
                guard.delta.deleted_policies.insert(chat_id);
            } else {
                guard.delta.deleted_policies.remove(&chat_id);
                guard.delta.upserted_policies.insert(chat_id);
            }
            guard.dirty_gen += 1;
            snapshot
        };
        self.flush().await?;
        Ok(updated)
    }

    /// Build pre-merged L0 custom rules for `chat_id` (`GLOBAL_RULE_SCOPE` + `chat_id`).
    pub fn compiled_rules(&self, chat_id: i64) -> CompiledChatRules {
        let guard = self.inner.read().expect("store lock poisoned");
        let mut out = CompiledChatRules::default();
        for rule in &guard.data.custom_rules {
            if rule.scope_chat_id != GLOBAL_RULE_SCOPE && rule.scope_chat_id != chat_id {
                continue;
            }
            match rule.kind {
                CustomRuleKind::BlockKeyword => {
                    if !out.block_keywords.contains(&rule.norm_value) {
                        out.block_keywords.push(rule.norm_value.clone());
                    }
                }
                CustomRuleKind::AllowDomain => {
                    out.allow_domains.insert(rule.norm_value.clone());
                }
                CustomRuleKind::BlockStickerSet => {
                    out.block_sticker_sets.insert(rule.norm_value.clone());
                }
                CustomRuleKind::BlockHandle => {
                    out.block_handles.insert(rule.norm_value.clone());
                }
            }
        }
        out
    }

    /// List custom rules scoped to `scope_chat_id` (e.g. a group ID or `GLOBAL_RULE_SCOPE`).
    pub fn list_custom_rules(&self, scope_chat_id: i64) -> Vec<CustomRule> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .custom_rules
            .iter()
            .filter(|r| r.scope_chat_id == scope_chat_id)
            .cloned()
            .collect()
    }

    /// Count `(group_rules, global_rules)` effective for `chat_id`.
    pub fn count_effective_custom_rules(&self, chat_id: i64) -> (usize, usize) {
        let guard = self.inner.read().expect("store lock poisoned");
        let mut grp = 0usize;
        let mut glob = 0usize;
        for r in &guard.data.custom_rules {
            if r.scope_chat_id == chat_id {
                grp += 1;
            } else if r.scope_chat_id == GLOBAL_RULE_SCOPE {
                glob += 1;
            }
        }
        (grp, glob)
    }

    /// Insert (or return existing) custom rule into SQLite and update `HotData` atomically.
    pub async fn add_custom_rule(
        &self,
        scope_chat_id: i64,
        kind: CustomRuleKind,
        raw_input: &str,
        source: &str,
        created_by: i64,
    ) -> Result<CustomRule, String> {
        let (clean_raw, norm_val) = normalize_custom_rule_value(kind, raw_input)?;
        let src_owned = source.to_owned();
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        let rule = tokio::task::spawn_blocking(move || -> Result<CustomRule, String> {
            let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
            if guard.is_none()
                && let Some(ref dbp) = db_path
            {
                *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
            }
            let conn = guard
                .as_mut()
                .ok_or_else(|| "sqlite connection unavailable".to_owned())?;
            let now = now_unix();
            conn.execute(
                "INSERT INTO custom_rules (scope_chat_id, kind, raw_value, norm_value, source, created_by, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(scope_chat_id, kind, norm_value) DO UPDATE SET
                   raw_value = excluded.raw_value",
                params![
                    scope_chat_id,
                    kind.as_str(),
                    clean_raw,
                    norm_val,
                    src_owned,
                    created_by,
                    now
                ],
            )
            .map_err(|e| format!("insert custom_rule failed: {e}"))?;

            let row = conn
                .query_row(
                    "SELECT id, scope_chat_id, kind, raw_value, norm_value, source, created_by, created_at
                     FROM custom_rules
                     WHERE scope_chat_id = ?1 AND kind = ?2 AND norm_value = ?3",
                    params![scope_chat_id, kind.as_str(), norm_val],
                    row_to_custom_rule,
                )
                .map_err(|e| format!("query inserted custom_rule failed: {e}"))?;

            if let Some(ref dbp) = db_path {
                sync_db_permissions(dbp);
            }
            Ok(row)
        })
        .await
        .map_err(|e| format!("add_custom_rule task join failed: {e}"))??;

        let mut guard = self.inner.write().expect("store lock poisoned");
        if let Some(existing) = guard.data.custom_rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule.clone();
        } else {
            guard.data.custom_rules.push(rule.clone());
        }
        Ok(rule)
    }

    /// Delete a custom rule by ID (requiring `scope_chat_id` to match for tenant safety).
    pub async fn remove_custom_rule(
        &self,
        scope_chat_id: i64,
        rule_id: i64,
    ) -> Result<bool, String> {
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        let deleted = tokio::task::spawn_blocking(move || -> Result<bool, String> {
            let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
            if guard.is_none()
                && let Some(ref dbp) = db_path
            {
                *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
            }
            let conn = guard
                .as_mut()
                .ok_or_else(|| "sqlite connection unavailable".to_owned())?;
            let changed = conn
                .execute(
                    "DELETE FROM custom_rules WHERE id = ?1 AND scope_chat_id = ?2",
                    params![rule_id, scope_chat_id],
                )
                .map_err(|e| format!("delete custom_rule failed: {e}"))?;
            if let Some(ref dbp) = db_path {
                sync_db_permissions(dbp);
            }
            Ok(changed > 0)
        })
        .await
        .map_err(|e| format!("remove_custom_rule join failed: {e}"))??;

        if deleted {
            let mut guard = self.inner.write().expect("store lock poisoned");
            guard
                .data
                .custom_rules
                .retain(|r| !(r.id == rule_id && r.scope_chat_id == scope_chat_id));
        }
        Ok(deleted)
    }

    /// Persist a `/spam` report batch (including any auto-applied explicit keywords and
    /// clickable candidate items) and return `(batch_id, saved_candidates)`.
    pub async fn create_report_batch(
        &self,
        chat_id: i64,
        target_id: i64,
        target_is_sender_chat: bool,
        operator_id: i64,
        items: Vec<NewCandidateItem>,
    ) -> Result<(i64, Vec<ReportCandidate>), String> {
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        let (batch_id, candidates, new_rules) = tokio::task::spawn_blocking(
            move || -> Result<(i64, Vec<ReportCandidate>, Vec<CustomRule>), String> {
                let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
                if guard.is_none()
                    && let Some(ref dbp) = db_path
                {
                    *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
                }
                let conn = guard
                    .as_mut()
                    .ok_or_else(|| "sqlite connection unavailable".to_owned())?;

                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| format!("begin report batch tx failed: {e}"))?;
                let now = now_unix();
                let next_batch: i64 = tx
                    .query_row(
                        "SELECT COALESCE(MAX(batch_id), 0) + 1 FROM report_candidates",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| format!("alloc batch_id failed: {e}"))?;

                let target_sc_int = i64::from(target_is_sender_chat);
                let mut saved = Vec::new();
                let mut added_rules = Vec::new();

                if items.is_empty() {
                    // Always insert an anchor row so `[↩️ Undo]` can look up `(chat_id, target_id)` by `batch_id`.
                    tx.execute(
                        "INSERT INTO report_candidates
                         (batch_id, chat_id, target_id, target_is_sender_chat, kind, raw_value, norm_value, applied_rule_id, global_rule_id, created_at)
                         VALUES (?1, ?2, ?3, ?4, '', '', '', NULL, NULL, ?5)",
                        params![next_batch, chat_id, target_id, target_sc_int, now],
                    )
                    .map_err(|e| format!("insert batch anchor failed: {e}"))?;
                } else {
                    for item in items {
                        let mut applied_id: Option<i64> = None;
                        if item.auto_apply {
                            let existing_id: Option<i64> = tx
                                .query_row(
                                    "SELECT id FROM custom_rules WHERE scope_chat_id = ?1 AND kind = ?2 AND norm_value = ?3",
                                    params![chat_id, item.kind.as_str(), item.norm_value],
                                    |r| r.get(0),
                                )
                                .optional()
                                .map_err(|e| format!("check existing custom_rule failed: {e}"))?;
                            if let Some(eid) = existing_id {
                                applied_id = Some(eid);
                            } else {
                                tx.execute(
                                    "INSERT INTO custom_rules
                                     (scope_chat_id, kind, raw_value, norm_value, source, created_by, created_at)
                                     VALUES (?1, ?2, ?3, ?4, 'spam_cmd', ?5, ?6)",
                                    params![
                                        chat_id,
                                        item.kind.as_str(),
                                        item.raw_value,
                                        item.norm_value,
                                        operator_id,
                                        now
                                    ],
                                )
                                .map_err(|e| format!("auto-apply custom_rule failed: {e}"))?;
                                let rid = tx.last_insert_rowid();
                                applied_id = Some(rid);
                                added_rules.push(CustomRule {
                                    id: rid,
                                    scope_chat_id: chat_id,
                                    kind: item.kind,
                                    raw_value: item.raw_value.clone(),
                                    norm_value: item.norm_value.clone(),
                                    source: "spam_cmd".to_owned(),
                                    created_by: operator_id,
                                    created_at: now,
                                });
                            }
                        }

                        tx.execute(
                            "INSERT INTO report_candidates
                             (batch_id, chat_id, target_id, target_is_sender_chat, kind, raw_value, norm_value, applied_rule_id, global_rule_id, created_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9)",
                            params![
                                next_batch,
                                chat_id,
                                target_id,
                                target_sc_int,
                                item.kind.as_str(),
                                item.raw_value,
                                item.norm_value,
                                applied_id,
                                now
                            ],
                        )
                        .map_err(|e| format!("insert report_candidate failed: {e}"))?;

                        let cid = tx.last_insert_rowid();
                        saved.push(ReportCandidate {
                            id: cid,
                            batch_id: next_batch,
                            chat_id,
                            target_id,
                            target_is_sender_chat,
                            kind: item.kind,
                            raw_value: item.raw_value,
                            norm_value: item.norm_value,
                            applied_rule_id: applied_id,
                            global_rule_id: None,
                            created_at: now,
                        });
                    }
                }

                // Prune stale candidate batches older than 30 days to bound table growth.
                let cutoff = now.saturating_sub(30 * 86_400);
                let _ = tx.execute(
                    "DELETE FROM report_candidates WHERE created_at > 0 AND created_at < ?1",
                    params![cutoff],
                );

                tx.commit()
                    .map_err(|e| format!("commit report batch failed: {e}"))?;
                if let Some(ref dbp) = db_path {
                    sync_db_permissions(dbp);
                }
                Ok((next_batch, saved, added_rules))
            },
        )
        .await
        .map_err(|e| format!("create_report_batch join failed: {e}"))??;

        if !new_rules.is_empty() {
            let mut guard = self.inner.write().expect("store lock poisoned");
            for r in new_rules {
                if !guard.data.custom_rules.iter().any(|x| x.id == r.id) {
                    guard.data.custom_rules.push(r);
                }
            }
        }
        Ok((batch_id, candidates))
    }

    /// Fetch all non-anchor candidates belonging to `batch_id` in `chat_id`.
    pub async fn get_report_batch(
        &self,
        chat_id: i64,
        batch_id: i64,
    ) -> Result<Vec<ReportCandidate>, String> {
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        tokio::task::spawn_blocking(move || -> Result<Vec<ReportCandidate>, String> {
            let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
            if guard.is_none()
                && let Some(ref dbp) = db_path
            {
                *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
            }
            let conn = guard
                .as_mut()
                .ok_or_else(|| "sqlite connection unavailable".to_owned())?;
            query_batch_candidates(conn, chat_id, batch_id)
        })
        .await
        .map_err(|e| format!("get_report_batch join failed: {e}"))?
    }

    /// Apply one `/spam` candidate (`vms:add:<cid>:<cand_id>`) into the group's `custom_rules`
    /// and return the refreshed candidate list for that `batch_id`.
    pub async fn apply_report_candidate(
        &self,
        chat_id: i64,
        candidate_id: i64,
        operator_id: i64,
    ) -> Result<Vec<ReportCandidate>, String> {
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        let (batch_list, maybe_rule) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<ReportCandidate>, Option<CustomRule>), String> {
                let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
                if guard.is_none()
                    && let Some(ref dbp) = db_path
                {
                    *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
                }
                let conn = guard
                    .as_mut()
                    .ok_or_else(|| "sqlite connection unavailable".to_owned())?;
                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| format!("begin apply_candidate tx failed: {e}"))?;

                let cand = tx
                    .query_row(
                        "SELECT id, batch_id, chat_id, target_id, target_is_sender_chat, kind, raw_value, norm_value, applied_rule_id, global_rule_id, created_at
                         FROM report_candidates
                         WHERE id = ?1 AND chat_id = ?2 AND kind != ''",
                        params![candidate_id, chat_id],
                        row_to_report_candidate,
                    )
                    .map_err(|e| format!("candidate not found: {e}"))?;

                let mut created_rule = None;
                if cand.applied_rule_id.is_none() {
                    let now = now_unix();
                    let existing_id: Option<i64> = tx
                        .query_row(
                            "SELECT id FROM custom_rules WHERE scope_chat_id = ?1 AND kind = ?2 AND norm_value = ?3",
                            params![chat_id, cand.kind.as_str(), cand.norm_value],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| format!("query existing rule failed: {e}"))?;

                    let rid = if let Some(eid) = existing_id {
                        eid
                    } else {
                        tx.execute(
                            "INSERT INTO custom_rules
                             (scope_chat_id, kind, raw_value, norm_value, source, created_by, created_at)
                             VALUES (?1, ?2, ?3, ?4, 'audit_card', ?5, ?6)",
                            params![
                                chat_id,
                                cand.kind.as_str(),
                                cand.raw_value,
                                cand.norm_value,
                                operator_id,
                                now
                            ],
                        )
                        .map_err(|e| format!("insert candidate rule failed: {e}"))?;
                        let id = tx.last_insert_rowid();
                        created_rule = Some(CustomRule {
                            id,
                            scope_chat_id: chat_id,
                            kind: cand.kind,
                            raw_value: cand.raw_value.clone(),
                            norm_value: cand.norm_value.clone(),
                            source: "audit_card".to_owned(),
                            created_by: operator_id,
                            created_at: now,
                        });
                        id
                    };

                    tx.execute(
                        "UPDATE report_candidates SET applied_rule_id = ?1 WHERE id = ?2",
                        params![rid, candidate_id],
                    )
                    .map_err(|e| format!("update applied_rule_id failed: {e}"))?;
                }

                let updated_batch = query_batch_candidates(&tx, chat_id, cand.batch_id)?;
                tx.commit()
                    .map_err(|e| format!("commit apply_candidate failed: {e}"))?;
                if let Some(ref dbp) = db_path {
                    sync_db_permissions(dbp);
                }
                Ok((updated_batch, created_rule))
            },
        )
        .await
        .map_err(|e| format!("apply_report_candidate join failed: {e}"))??;

        if let Some(r) = maybe_rule {
            let mut guard = self.inner.write().expect("store lock poisoned");
            if !guard.data.custom_rules.iter().any(|x| x.id == r.id) {
                guard.data.custom_rules.push(r);
            }
        }
        Ok(batch_list)
    }

    /// Promote all extracted candidates in `batch_id` to `GLOBAL_RULE_SCOPE (0)` (`OWNER_IDS` action).
    pub async fn promote_batch_to_global(
        &self,
        chat_id: i64,
        batch_id: i64,
        operator_id: i64,
    ) -> Result<Vec<ReportCandidate>, String> {
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        let (batch_list, created_rules) = tokio::task::spawn_blocking(
            move || -> Result<(Vec<ReportCandidate>, Vec<CustomRule>), String> {
                let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
                if guard.is_none()
                    && let Some(ref dbp) = db_path
                {
                    *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
                }
                let conn = guard
                    .as_mut()
                    .ok_or_else(|| "sqlite connection unavailable".to_owned())?;
                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| format!("begin promote_global tx failed: {e}"))?;

                let items = query_batch_candidates(&tx, chat_id, batch_id)?;
                let now = now_unix();
                let mut new_rules = Vec::new();

                for cand in &items {
                    if cand.global_rule_id.is_some() {
                        continue;
                    }
                    let existing_id: Option<i64> = tx
                        .query_row(
                            "SELECT id FROM custom_rules WHERE scope_chat_id = 0 AND kind = ?1 AND norm_value = ?2",
                            params![cand.kind.as_str(), cand.norm_value],
                            |r| r.get(0),
                        )
                        .optional()
                        .map_err(|e| format!("query global custom_rule failed: {e}"))?;

                    let gid = if let Some(eid) = existing_id {
                        eid
                    } else {
                        tx.execute(
                            "INSERT INTO custom_rules
                             (scope_chat_id, kind, raw_value, norm_value, source, created_by, created_at)
                             VALUES (0, ?1, ?2, ?3, 'global_spam', ?4, ?5)",
                            params![
                                cand.kind.as_str(),
                                cand.raw_value,
                                cand.norm_value,
                                operator_id,
                                now
                            ],
                        )
                        .map_err(|e| format!("insert global custom_rule failed: {e}"))?;
                        let id = tx.last_insert_rowid();
                        new_rules.push(CustomRule {
                            id,
                            scope_chat_id: GLOBAL_RULE_SCOPE,
                            kind: cand.kind,
                            raw_value: cand.raw_value.clone(),
                            norm_value: cand.norm_value.clone(),
                            source: "global_spam".to_owned(),
                            created_by: operator_id,
                            created_at: now,
                        });
                        id
                    };

                    tx.execute(
                        "UPDATE report_candidates SET global_rule_id = ?1 WHERE id = ?2",
                        params![gid, cand.id],
                    )
                    .map_err(|e| format!("update global_rule_id failed: {e}"))?;
                }

                let updated = query_batch_candidates(&tx, chat_id, batch_id)?;
                tx.commit()
                    .map_err(|e| format!("commit promote_global failed: {e}"))?;
                if let Some(ref dbp) = db_path {
                    sync_db_permissions(dbp);
                }
                Ok((updated, new_rules))
            },
        )
        .await
        .map_err(|e| format!("promote_batch_to_global join failed: {e}"))??;

        if !created_rules.is_empty() {
            let mut guard = self.inner.write().expect("store lock poisoned");
            for r in created_rules {
                if !guard.data.custom_rules.iter().any(|x| x.id == r.id) {
                    guard.data.custom_rules.push(r);
                }
            }
        }
        Ok(batch_list)
    }

    /// Look up the target of a `/spam` batch (`(target_id, target_is_sender_chat)`) before rolling back.
    pub async fn lookup_report_batch_target(
        &self,
        chat_id: i64,
        batch_id: i64,
    ) -> Result<Option<(i64, bool)>, String> {
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        tokio::task::spawn_blocking(move || -> Result<Option<(i64, bool)>, String> {
            let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
            if guard.is_none()
                && let Some(ref dbp) = db_path
            {
                *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
            }
            let conn = guard
                .as_mut()
                .ok_or_else(|| "sqlite connection unavailable".to_owned())?;
            conn.query_row(
                "SELECT target_id, target_is_sender_chat FROM report_candidates
                 WHERE chat_id = ?1 AND batch_id = ?2 LIMIT 1",
                params![chat_id, batch_id],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)? != 0)),
            )
            .optional()
            .map_err(|e| format!("lookup batch target failed: {e}"))
        })
        .await
        .map_err(|e| format!("lookup_report_batch_target join failed: {e}"))?
    }

    /// Roll back all `custom_rules` (`applied_rule_id` and `global_rule_id`) created by `batch_id`
    /// and delete the batch from `report_candidates`.
    pub async fn rollback_report_batch(
        &self,
        chat_id: i64,
        batch_id: i64,
    ) -> Result<Option<UndoBatchOutcome>, String> {
        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();

        let res = tokio::task::spawn_blocking(
            move || -> Result<Option<(UndoBatchOutcome, Vec<i64>)>, String> {
                let mut guard = db_conn.lock().expect("sqlite mutex poisoned");
                if guard.is_none()
                    && let Some(ref dbp) = db_path
                {
                    *guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
                }
                let conn = guard
                    .as_mut()
                    .ok_or_else(|| "sqlite connection unavailable".to_owned())?;
                let tx = conn
                    .unchecked_transaction()
                    .map_err(|e| format!("begin rollback_batch tx failed: {e}"))?;

                let mut stmt = tx
                    .prepare(
                        "SELECT target_id, target_is_sender_chat, applied_rule_id, global_rule_id
                         FROM report_candidates WHERE chat_id = ?1 AND batch_id = ?2",
                    )
                    .map_err(|e| format!("prepare rollback select failed: {e}"))?;

                let mut target_info: Option<(i64, bool)> = None;
                let mut rule_ids: Vec<i64> = Vec::new();
                let rows = stmt
                    .query_map(params![chat_id, batch_id], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)? != 0,
                            r.get::<_, Option<i64>>(2)?,
                            r.get::<_, Option<i64>>(3)?,
                        ))
                    })
                    .map_err(|e| format!("query rollback batch failed: {e}"))?;

                for row in rows {
                    let (tid, is_sc, app_id, glob_id) =
                        row.map_err(|e| format!("read rollback row failed: {e}"))?;
                    target_info = Some((tid, is_sc));
                    if let Some(id) = app_id
                        && !rule_ids.contains(&id)
                    {
                        rule_ids.push(id);
                    }
                    if let Some(id) = glob_id
                        && !rule_ids.contains(&id)
                    {
                        rule_ids.push(id);
                    }
                }
                drop(stmt);

                let Some((target_id, target_is_sender_chat)) = target_info else {
                    return Ok(None);
                };

                let mut removed = 0usize;
                for rid in &rule_ids {
                    removed += tx
                        .execute("DELETE FROM custom_rules WHERE id = ?1", params![rid])
                        .map_err(|e| format!("delete rolled-back rule failed: {e}"))?;
                }
                tx.execute(
                    "DELETE FROM report_candidates WHERE chat_id = ?1 AND batch_id = ?2",
                    params![chat_id, batch_id],
                )
                .map_err(|e| format!("delete rolled-back candidates failed: {e}"))?;

                tx.commit()
                    .map_err(|e| format!("commit rollback_batch failed: {e}"))?;
                if let Some(ref dbp) = db_path {
                    sync_db_permissions(dbp);
                }
                Ok(Some((
                    UndoBatchOutcome {
                        chat_id,
                        target_id,
                        target_is_sender_chat,
                        removed_rules: removed,
                    },
                    rule_ids,
                )))
            },
        )
        .await
        .map_err(|e| format!("rollback_report_batch join failed: {e}"))??;

        let Some((outcome, deleted_ids)) = res else {
            return Ok(None);
        };
        if !deleted_ids.is_empty() {
            let mut guard = self.inner.write().expect("store lock poisoned");
            guard
                .data
                .custom_rules
                .retain(|r| !deleted_ids.contains(&r.id));
        }
        Ok(Some(outcome))
    }

    /// Look up a member's trust record and whether they are promoted/whitelisted.
    pub fn lookup_member(&self, chat_id: i64, user_id: i64) -> (MemberRecord, bool) {
        let guard = self.inner.read().expect("store lock poisoned");
        let threshold = guard
            .data
            .chat_policies
            .get(&chat_id)
            .and_then(|p| p.trust_threshold)
            .unwrap_or(self.default_threshold)
            .max(1);
        let rec = guard
            .data
            .members
            .get(&(chat_id, user_id))
            .cloned()
            .unwrap_or_default();
        let trusted = rec.whitelisted || rec.approved_count >= threshold;
        (rec, trusted)
    }

    /// Increment a member's clean message count in memory (marking the store dirty
    /// for the periodic debounced background flush) and report if they just promoted.
    pub fn record_clean_message(&self, chat_id: i64, user_id: i64) -> bool {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let threshold = guard
            .data
            .chat_policies
            .get(&chat_id)
            .and_then(|p| p.trust_threshold)
            .unwrap_or(self.default_threshold)
            .max(1);
        let key = (chat_id, user_id);
        let rec = guard.data.members.entry(key).or_default();
        let was_trusted = rec.whitelisted || rec.approved_count >= threshold;
        rec.approved_count = rec.approved_count.saturating_add(1);
        rec.updated_at = now_unix();
        let now_trusted = rec.whitelisted || rec.approved_count >= threshold;
        if now_trusted {
            rec.strikes = 0;
        }
        guard.delta.deleted_members.remove(&key);
        guard.delta.upserted_members.insert(key);
        guard.dirty_gen += 1;
        !was_trusted && now_trusted
    }

    /// Explicitly whitelist or unwhitelist a user and flush immediately to SQLite.
    pub async fn set_whitelisted(
        &self,
        chat_id: i64,
        user_id: i64,
        whitelisted: bool,
    ) -> Result<(), String> {
        {
            let mut guard = self.inner.write().expect("store lock poisoned");
            let threshold = guard
                .data
                .chat_policies
                .get(&chat_id)
                .and_then(|p| p.trust_threshold)
                .unwrap_or(self.default_threshold)
                .max(1);
            let key = (chat_id, user_id);
            let rec = guard.data.members.entry(key).or_default();
            rec.whitelisted = whitelisted;
            if whitelisted {
                rec.strikes = 0;
                if rec.approved_count < threshold {
                    rec.approved_count = threshold;
                }
            }
            rec.updated_at = now_unix();
            guard.delta.deleted_members.remove(&key);
            guard.delta.upserted_members.insert(key);
            guard.dirty_gen += 1;
        }
        self.flush().await
    }

    pub fn reset_member(&self, chat_id: i64, user_id: i64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let key = (chat_id, user_id);
        if guard.data.members.remove(&key).is_some() {
            guard.delta.upserted_members.remove(&key);
            guard.delta.deleted_members.insert(key);
            guard.dirty_gen += 1;
        }
    }

    /// Record a deleted-message violation in `delete` mode: resets `approved_count` to `0`,
    /// increments `strikes`, and returns the updated cumulative strike count in the current cycle.
    pub fn record_violation(&self, chat_id: i64, user_id: i64) -> usize {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let key = (chat_id, user_id);
        let rec = guard.data.members.entry(key).or_default();
        rec.approved_count = 0;
        rec.whitelisted = false;
        rec.strikes = rec.strikes.saturating_add(1);
        rec.updated_at = now_unix();
        let current = rec.strikes;
        guard.delta.deleted_members.remove(&key);
        guard.delta.upserted_members.insert(key);
        guard.dirty_gen += 1;
        current
    }

    /// Reset a member's strike counter to `0` after completing a cyclic strike auto-mute.
    pub fn clear_strikes(&self, chat_id: i64, user_id: i64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let key = (chat_id, user_id);
        if let Some(rec) = guard.data.members.get_mut(&key) {
            rec.strikes = 0;
            rec.updated_at = now_unix();
            if rec.approved_count == 0 && !rec.whitelisted {
                guard.data.members.remove(&key);
                guard.delta.upserted_members.remove(&key);
                guard.delta.deleted_members.insert(key);
            } else {
                guard.delta.deleted_members.remove(&key);
                guard.delta.upserted_members.insert(key);
            }
            guard.dirty_gen += 1;
        }
    }

    pub fn is_sender_chat_allowed(&self, chat_id: i64, sender_chat_id: i64) -> bool {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .allowed_sender_chats
            .contains(&(chat_id, sender_chat_id))
    }

    pub async fn allow_sender_chat(&self, chat_id: i64, sender_chat_id: i64) -> Result<(), String> {
        {
            let mut guard = self.inner.write().expect("store lock poisoned");
            let key = (chat_id, sender_chat_id);
            guard.data.allowed_sender_chats.insert(key);
            guard.delta.upserted_sender_chats.insert(key);
            guard.dirty_gen += 1;
        }
        self.flush().await
    }

    pub fn record_block(&self, chat_id: i64, chat_title: Option<&str>, rule: &str) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let cs = guard.data.stats.entry(chat_id).or_default();
        if let Some(title) = chat_title.map(str::trim).filter(|t| !t.is_empty()) {
            cs.chat_title = title.to_owned();
        }
        cs.total = cs.total.saturating_add(1);
        *cs.by_rule.entry(rule.to_owned()).or_insert(0) += 1;
        cs.last_blocked = now_unix();
        guard.delta.upserted_stats.insert(chat_id);
        guard.dirty_gen += 1;
    }

    pub fn record_unban(&self, chat_id: i64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let cs = guard.data.stats.entry(chat_id).or_default();
        cs.unbanned = cs.unbanned.saturating_add(1);
        guard.delta.upserted_stats.insert(chat_id);
        guard.dirty_gen += 1;
    }

    /// Purge all member counts, stats, policies, and group-scoped custom rules belonging
    /// to `chat_id` when the bot is removed from a group in multi-tenant public mode.
    pub fn purge_chat(&self, chat_id: i64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let before = guard.data.members.len()
            + guard.data.allowed_sender_chats.len()
            + guard.data.stats.len()
            + guard.data.chat_policies.len()
            + guard.data.custom_rules.len();

        guard.data.members.retain(|(cid, _), _| *cid != chat_id);
        guard
            .data
            .allowed_sender_chats
            .retain(|(cid, _)| *cid != chat_id);
        guard.data.stats.remove(&chat_id);
        guard.data.chat_policies.remove(&chat_id);
        guard
            .data
            .custom_rules
            .retain(|r| r.scope_chat_id != chat_id);

        guard
            .delta
            .upserted_members
            .retain(|(cid, _)| *cid != chat_id);
        guard
            .delta
            .deleted_members
            .retain(|(cid, _)| *cid != chat_id);
        guard
            .delta
            .upserted_sender_chats
            .retain(|(cid, _)| *cid != chat_id);
        guard.delta.upserted_stats.remove(&chat_id);
        guard.delta.upserted_policies.remove(&chat_id);
        guard.delta.deleted_policies.remove(&chat_id);

        let after = guard.data.members.len()
            + guard.data.allowed_sender_chats.len()
            + guard.data.stats.len()
            + guard.data.chat_policies.len()
            + guard.data.custom_rules.len();
        if after != before {
            guard.delta.purged_chats.insert(chat_id);
            guard.dirty_gen += 1;
        }
    }

    /// Snapshot stats for one group (`Some(chat_id)`) or aggregated across all groups (`None`).
    pub fn snapshot_stats(&self, scope_chat_id: Option<i64>) -> (ChatStats, usize) {
        let guard = self.inner.read().expect("store lock poisoned");
        let mut trusted_count = 0usize;

        for (&(cid, _), rec) in &guard.data.members {
            if let Some(scope) = scope_chat_id
                && cid != scope
            {
                continue;
            }
            let threshold = guard
                .data
                .chat_policies
                .get(&cid)
                .and_then(|p| p.trust_threshold)
                .unwrap_or(self.default_threshold)
                .max(1);
            if rec.whitelisted || rec.approved_count >= threshold {
                trusted_count += 1;
            }
        }

        if let Some(cid) = scope_chat_id {
            let stats = guard.data.stats.get(&cid).cloned().unwrap_or_default();
            return (stats, trusted_count);
        }

        let mut agg = ChatStats::default();
        for cs in guard.data.stats.values() {
            agg.total = agg.total.saturating_add(cs.total);
            agg.unbanned = agg.unbanned.saturating_add(cs.unbanned);
            if cs.last_blocked > agg.last_blocked {
                agg.last_blocked = cs.last_blocked;
            }
            for (rule, count) in &cs.by_rule {
                *agg.by_rule.entry(rule.clone()).or_insert(0) += count;
            }
        }
        (agg, trusted_count)
    }

    /// Build a complete multi-group dashboard snapshot for `vmbot-rs tui`, `status`, and `/settings`.
    pub fn snapshot_dashboard(&self) -> DashboardSnapshot {
        let guard = self.inner.read().expect("store lock poisoned");
        let mut chat_ids: BTreeSet<i64> = BTreeSet::new();

        for &cid in guard.data.stats.keys() {
            chat_ids.insert(cid);
        }
        for &cid in guard.data.chat_policies.keys() {
            chat_ids.insert(cid);
        }
        for r in &guard.data.custom_rules {
            if r.scope_chat_id < 0 {
                chat_ids.insert(r.scope_chat_id);
            }
        }

        let mut member_counts: BTreeMap<i64, (usize, usize)> = BTreeMap::new();
        let mut total_trusted = 0usize;
        let mut total_tracked = 0usize;

        for (&(cid, _), rec) in &guard.data.members {
            chat_ids.insert(cid);
            let threshold = guard
                .data
                .chat_policies
                .get(&cid)
                .and_then(|p| p.trust_threshold)
                .unwrap_or(self.default_threshold)
                .max(1);
            let is_trusted = rec.whitelisted || rec.approved_count >= threshold;
            let entry = member_counts.entry(cid).or_insert((0, 0));
            entry.0 += 1;
            total_tracked += 1;
            if is_trusted {
                entry.1 += 1;
                total_trusted += 1;
            }
        }

        let mut rule_counts: BTreeMap<i64, usize> = BTreeMap::new();
        for r in &guard.data.custom_rules {
            *rule_counts.entry(r.scope_chat_id).or_insert(0) += 1;
        }

        let mut out = DashboardSnapshot {
            total_trusted_members: total_trusted,
            total_tracked_members: total_tracked,
            total_custom_rules: guard.data.custom_rules.len(),
            ..DashboardSnapshot::default()
        };

        for cid in chat_ids {
            let cs = guard.data.stats.get(&cid).cloned().unwrap_or_default();
            let policy = guard
                .data
                .chat_policies
                .get(&cid)
                .cloned()
                .unwrap_or_default();
            let (tracked, trusted) = member_counts.get(&cid).copied().unwrap_or((0, 0));
            let custom_cnt = rule_counts.get(&cid).copied().unwrap_or(0);

            out.total_blocked = out.total_blocked.saturating_add(cs.total);
            out.total_unbanned = out.total_unbanned.saturating_add(cs.unbanned);
            if cs.last_blocked > out.last_blocked {
                out.last_blocked = cs.last_blocked;
            }
            for (rule, cnt) in &cs.by_rule {
                *out.by_rule.entry(rule.clone()).or_insert(0) += cnt;
            }

            out.groups.push(GroupOverviewRow {
                chat_id: cid,
                chat_title: cs.chat_title,
                blocked_total: cs.total,
                unbanned_total: cs.unbanned,
                trusted_members: trusted,
                tracked_members: tracked,
                custom_rules_count: custom_cnt,
                last_blocked: cs.last_blocked,
                by_rule: cs.by_rule,
                policy,
            });
        }

        out.groups.sort_by(|a, b| {
            b.blocked_total
                .cmp(&a.blocked_total)
                .then_with(|| b.last_blocked.cmp(&a.last_blocked))
                .then_with(|| a.chat_id.cmp(&b.chat_id))
        });

        out
    }

    pub fn is_dirty(&self) -> bool {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.dirty_gen > guard.flushed_gen
    }

    /// Serialized delta-batched SQLite WAL flush: commits only mutated rows in a single
    /// `BEGIN IMMEDIATE ... COMMIT` transaction. Failed writes restore `PendingDelta`
    /// and retain `dirty_gen > flushed_gen` so subsequent flushes retry cleanly.
    pub async fn flush(&self) -> Result<(), String> {
        let _publish_guard = self.flush_mu.lock().await;
        let (target_gen, delta_to_apply, snapshot_for_delta) = {
            let mut guard = self.inner.write().expect("store lock poisoned");
            if guard.dirty_gen <= guard.flushed_gen && guard.delta.is_empty() {
                return Ok(());
            }
            let taken_delta = std::mem::take(&mut guard.delta);
            (guard.dirty_gen, taken_delta, guard.data.clone())
        };

        if delta_to_apply.is_empty() {
            let mut guard = self.inner.write().expect("store lock poisoned");
            if target_gen > guard.flushed_gen {
                guard.flushed_gen = target_gen;
            }
            return Ok(());
        }

        let db_conn = self.db_conn.clone();
        let db_path = self.db_path.clone();
        let legacy_path = self.legacy_json_path.clone();
        let delta_clone = delta_to_apply.clone();

        let write_res = tokio::task::spawn_blocking(move || -> Result<i64, String> {
            let mut conn_guard = db_conn.lock().expect("sqlite mutex poisoned");
            if conn_guard.is_none() {
                let Some(ref dbp) = db_path else {
                    return Err("in-memory sqlite connection missing".to_owned());
                };
                *conn_guard = Some(open_and_prepare_file_db(dbp, legacy_path.as_deref())?);
            }
            let conn = conn_guard.as_mut().expect("sqlite connection ready");
            apply_delta_tx(conn, &delta_clone, &snapshot_for_delta)?;
            if let Some(ref dbp) = db_path {
                sync_db_permissions(dbp);
            }
            Ok(query_data_version(conn))
        })
        .await
        .map_err(|e| format!("sqlite flush task join failed: {e}"))
        .and_then(|r| r);

        let mut guard = self.inner.write().expect("store lock poisoned");
        match write_res {
            Ok(ver) => {
                guard.last_data_version = ver;
                if target_gen > guard.flushed_gen {
                    guard.flushed_gen = target_gen;
                }
                Ok(())
            }
            Err(err) => {
                guard.delta.merge_back_failed(delta_to_apply);
                Err(err)
            }
        }
    }
}

fn open_and_prepare_file_db(
    db_path: &Path,
    legacy_json: Option<&Path>,
) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent()
        && !parent.as_os_str().is_empty()
        && parent != Path::new(".")
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create state directory {}: {e}", parent.display()))?;
    }

    let mut conn = Connection::open(db_path)
        .map_err(|e| format!("open sqlite state db {}: {e}", db_path.display()))?;
    init_sqlite_schema(&conn)?;

    if let Some(json_p) = legacy_json
        && json_p.exists()
    {
        maybe_migrate_legacy_json(&mut conn, db_path, json_p)?;
    }

    sync_db_permissions(db_path);
    Ok(conn)
}

fn init_sqlite_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA cache_size = -4000;
         PRAGMA temp_store = MEMORY;

         CREATE TABLE IF NOT EXISTS meta (
             key   TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );

         CREATE TABLE IF NOT EXISTS chat_policies (
             chat_id                   INTEGER PRIMARY KEY,
             chat_title                TEXT NOT NULL DEFAULT '',
             audit_chat_id             INTEGER,
             punish_action             TEXT,
             trust_threshold           INTEGER,
             media_unlock_messages     INTEGER,
             strike_mute_threshold     INTEGER,
             strike_mute_duration_secs INTEGER,
             join_check_enabled        INTEGER,
             clean_service_msg_enabled INTEGER,
             bio_check_enabled         INTEGER,
             sticker_check_enabled     INTEGER,
             cas_enabled               INTEGER,
             lang                      TEXT,
             updated_at                INTEGER NOT NULL DEFAULT 0
         );

         CREATE TABLE IF NOT EXISTS members (
             chat_id        INTEGER NOT NULL,
             user_id        INTEGER NOT NULL,
             approved_count INTEGER NOT NULL DEFAULT 0,
             strikes        INTEGER NOT NULL DEFAULT 0,
             whitelisted    INTEGER NOT NULL DEFAULT 0,
             updated_at     INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (chat_id, user_id)
         );

         CREATE TABLE IF NOT EXISTS allowed_sender_chats (
             chat_id        INTEGER NOT NULL,
             sender_chat_id INTEGER NOT NULL,
             PRIMARY KEY (chat_id, sender_chat_id)
         );

         CREATE TABLE IF NOT EXISTS chat_stats (
             chat_id      INTEGER PRIMARY KEY,
             chat_title   TEXT NOT NULL DEFAULT '',
             total        INTEGER NOT NULL DEFAULT 0,
             unbanned     INTEGER NOT NULL DEFAULT 0,
             last_blocked INTEGER NOT NULL DEFAULT 0
         );

         CREATE TABLE IF NOT EXISTS chat_rule_stats (
             chat_id INTEGER NOT NULL,
             rule    TEXT NOT NULL,
             hits    INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (chat_id, rule)
         );

         CREATE TABLE IF NOT EXISTS custom_rules (
             id            INTEGER PRIMARY KEY AUTOINCREMENT,
             scope_chat_id INTEGER NOT NULL,
             kind          TEXT NOT NULL,
             raw_value     TEXT NOT NULL,
             norm_value    TEXT NOT NULL,
             source        TEXT NOT NULL DEFAULT 'menu',
             created_by    INTEGER NOT NULL DEFAULT 0,
             created_at    INTEGER NOT NULL DEFAULT 0,
             UNIQUE (scope_chat_id, kind, norm_value)
         );
         CREATE INDEX IF NOT EXISTS idx_custom_rules_scope ON custom_rules(scope_chat_id, kind);

         CREATE TABLE IF NOT EXISTS report_candidates (
             id                    INTEGER PRIMARY KEY AUTOINCREMENT,
             batch_id              INTEGER NOT NULL,
             chat_id               INTEGER NOT NULL,
             target_id             INTEGER NOT NULL,
             target_is_sender_chat INTEGER NOT NULL DEFAULT 0,
             kind                  TEXT NOT NULL,
             raw_value             TEXT NOT NULL,
             norm_value            TEXT NOT NULL,
             applied_rule_id       INTEGER,
             global_rule_id        INTEGER,
             created_at            INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_report_candidates_batch
             ON report_candidates(chat_id, batch_id);",
    )
    .map_err(|e| format!("init sqlite schema failed: {e}"))?;

    ensure_chat_policies_clean_service_column(conn)?;
    conn.execute_batch("PRAGMA user_version = 3;")
        .map_err(|e| format!("set sqlite user_version = 3 failed: {e}"))?;
    Ok(())
}

fn ensure_chat_policies_clean_service_column(conn: &Connection) -> Result<(), String> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(chat_policies)")
        .map_err(|e| format!("prepare table_info(chat_policies) failed: {e}"))?;
    let mut has_col = false;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| format!("query table_info(chat_policies) failed: {e}"))?;
    for row in rows {
        let col_name = row.map_err(|e| format!("read table_info row failed: {e}"))?;
        if col_name == "clean_service_msg_enabled" {
            has_col = true;
            break;
        }
    }
    drop(stmt);

    if !has_col {
        conn.execute(
            "ALTER TABLE chat_policies ADD COLUMN clean_service_msg_enabled INTEGER",
            [],
        )
        .map_err(|e| format!("alter chat_policies add clean_service_msg_enabled failed: {e}"))?;
    }
    Ok(())
}

fn maybe_migrate_legacy_json(
    conn: &mut Connection,
    db_path: &Path,
    json_path: &Path,
) -> Result<(), String> {
    let already_migrated: Option<String> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'migrated_from_json'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("check migration meta failed: {e}"))?;

    if already_migrated.is_some() {
        return Ok(());
    }

    let raw = fs::read(json_path)
        .map_err(|e| format!("read legacy state file {}: {e}", json_path.display()))?;
    let snap = if raw.iter().all(u8::is_ascii_whitespace) {
        LegacyPersistedSnapshot::default()
    } else {
        serde_json::from_slice::<LegacyPersistedSnapshot>(&raw)
            .map_err(|e| format!("decode legacy state file {}: {e}", json_path.display()))?
    };

    let now = now_unix();
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("begin json migration tx failed: {e}"))?;

    for (k, rec) in &snap.members {
        if let Some((cid, uid)) = parse_pair_key(k) {
            tx.execute(
                "INSERT INTO members (chat_id, user_id, approved_count, strikes, whitelisted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(chat_id, user_id) DO UPDATE SET
                   approved_count = MAX(members.approved_count, excluded.approved_count),
                   strikes = MAX(members.strikes, excluded.strikes),
                   whitelisted = MAX(members.whitelisted, excluded.whitelisted),
                   updated_at = MAX(members.updated_at, excluded.updated_at)",
                params![
                    cid,
                    uid,
                    rec.approved_count as i64,
                    rec.strikes as i64,
                    i64::from(rec.whitelisted),
                    rec.updated_at
                ],
            )
            .map_err(|e| format!("migrate member {k} failed: {e}"))?;
        }
    }

    for (k, allowed) in &snap.allowed_sender_chats {
        if *allowed && let Some((cid, scid)) = parse_pair_key(k) {
            tx.execute(
                "INSERT OR IGNORE INTO allowed_sender_chats (chat_id, sender_chat_id) VALUES (?1, ?2)",
                params![cid, scid],
            )
            .map_err(|e| format!("migrate allowed_sender_chat {k} failed: {e}"))?;
        }
    }

    for (k, cs) in &snap.stats {
        if let Ok(cid) = k.parse::<i64>() {
            tx.execute(
                "INSERT INTO chat_stats (chat_id, chat_title, total, unbanned, last_blocked)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(chat_id) DO UPDATE SET
                   chat_title = CASE WHEN excluded.chat_title != '' THEN excluded.chat_title ELSE chat_stats.chat_title END,
                   total = excluded.total,
                   unbanned = excluded.unbanned,
                   last_blocked = excluded.last_blocked",
                params![
                    cid,
                    cs.chat_title,
                    cs.total as i64,
                    cs.unbanned as i64,
                    cs.last_blocked
                ],
            )
            .map_err(|e| format!("migrate chat_stats {k} failed: {e}"))?;

            for (rule, hits) in &cs.by_rule {
                tx.execute(
                    "INSERT INTO chat_rule_stats (chat_id, rule, hits)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(chat_id, rule) DO UPDATE SET hits = excluded.hits",
                    params![cid, rule, *hits as i64],
                )
                .map_err(|e| format!("migrate chat_rule_stats {k}:{rule} failed: {e}"))?;
            }
        }
    }

    for (k, pol) in &snap.chat_policies {
        if let Ok(cid) = k.parse::<i64>()
            && !pol.is_empty()
        {
            let title = snap
                .stats
                .get(k)
                .map(|s| s.chat_title.as_str())
                .unwrap_or("");
            upsert_policy_row(&tx, cid, title, pol, now)?;
        }
    }

    tx.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('migrated_from_json', ?1)",
        params![now.to_string()],
    )
    .map_err(|e| format!("record migration meta failed: {e}"))?;

    tx.commit()
        .map_err(|e| format!("commit json migration failed: {e}"))?;

    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
    sync_db_permissions(db_path);

    let file_name = json_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let bak_name = format!("{file_name}.v0.1.bak");
    let bak_path = match json_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(bak_name),
        _ => PathBuf::from(bak_name),
    };
    let _ = fs::rename(json_path, &bak_path);
    Ok(())
}

fn upsert_policy_row(
    conn: &Connection,
    chat_id: i64,
    chat_title: &str,
    pol: &ChatPolicy,
    now: i64,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO chat_policies (
             chat_id, chat_title, audit_chat_id, punish_action, trust_threshold,
             media_unlock_messages, strike_mute_threshold, strike_mute_duration_secs,
             join_check_enabled, clean_service_msg_enabled, bio_check_enabled,
             sticker_check_enabled, cas_enabled, lang, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
         ON CONFLICT(chat_id) DO UPDATE SET
             chat_title = CASE WHEN excluded.chat_title != '' THEN excluded.chat_title ELSE chat_policies.chat_title END,
             audit_chat_id = excluded.audit_chat_id,
             punish_action = excluded.punish_action,
             trust_threshold = excluded.trust_threshold,
             media_unlock_messages = excluded.media_unlock_messages,
             strike_mute_threshold = excluded.strike_mute_threshold,
             strike_mute_duration_secs = excluded.strike_mute_duration_secs,
             join_check_enabled = excluded.join_check_enabled,
             clean_service_msg_enabled = excluded.clean_service_msg_enabled,
             bio_check_enabled = excluded.bio_check_enabled,
             sticker_check_enabled = excluded.sticker_check_enabled,
             cas_enabled = excluded.cas_enabled,
             lang = excluded.lang,
             updated_at = excluded.updated_at",
        params![
            chat_id,
            chat_title,
            pol.audit_chat_id,
            pol.punish_action.map(PunishAction::as_str),
            pol.trust_threshold.map(|v| v as i64),
            pol.media_unlock_messages.map(|v| v as i64),
            pol.strike_mute_threshold.map(|v| v as i64),
            pol.strike_mute_duration_secs.map(|v| v as i64),
            pol.join_check_enabled.map(i64::from),
            pol.clean_service_msg_enabled.map(i64::from),
            pol.bio_check_enabled.map(i64::from),
            pol.sticker_check_enabled.map(i64::from),
            pol.cas_enabled.map(i64::from),
            pol.lang.map(Lang::code),
            now,
        ],
    )
    .map_err(|e| format!("upsert chat_policy {chat_id} failed: {e}"))?;
    Ok(())
}

fn apply_delta_tx(
    conn: &mut Connection,
    delta: &PendingDelta,
    snap: &HotData,
) -> Result<(), String> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("begin delta flush tx failed: {e}"))?;
    let now = now_unix();

    for &cid in &delta.purged_chats {
        tx.execute("DELETE FROM members WHERE chat_id = ?1", params![cid])
            .map_err(|e| format!("purge members {cid} failed: {e}"))?;
        tx.execute(
            "DELETE FROM allowed_sender_chats WHERE chat_id = ?1",
            params![cid],
        )
        .map_err(|e| format!("purge sender_chats {cid} failed: {e}"))?;
        tx.execute("DELETE FROM chat_stats WHERE chat_id = ?1", params![cid])
            .map_err(|e| format!("purge chat_stats {cid} failed: {e}"))?;
        tx.execute(
            "DELETE FROM chat_rule_stats WHERE chat_id = ?1",
            params![cid],
        )
        .map_err(|e| format!("purge chat_rule_stats {cid} failed: {e}"))?;
        tx.execute("DELETE FROM chat_policies WHERE chat_id = ?1", params![cid])
            .map_err(|e| format!("purge chat_policies {cid} failed: {e}"))?;
        tx.execute(
            "DELETE FROM custom_rules WHERE scope_chat_id = ?1",
            params![cid],
        )
        .map_err(|e| format!("purge custom_rules {cid} failed: {e}"))?;
    }

    for &(cid, uid) in &delta.deleted_members {
        tx.execute(
            "DELETE FROM members WHERE chat_id = ?1 AND user_id = ?2",
            params![cid, uid],
        )
        .map_err(|e| format!("delete member {cid}:{uid} failed: {e}"))?;
    }

    for &key in &delta.upserted_members {
        if let Some(rec) = snap.members.get(&key) {
            tx.execute(
                "INSERT INTO members (chat_id, user_id, approved_count, strikes, whitelisted, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(chat_id, user_id) DO UPDATE SET
                   approved_count = excluded.approved_count,
                   strikes = excluded.strikes,
                   whitelisted = excluded.whitelisted,
                   updated_at = excluded.updated_at",
                params![
                    key.0,
                    key.1,
                    rec.approved_count as i64,
                    rec.strikes as i64,
                    i64::from(rec.whitelisted),
                    rec.updated_at
                ],
            )
            .map_err(|e| format!("upsert member {}:{} failed: {e}", key.0, key.1))?;
        }
    }

    for &key in &delta.upserted_sender_chats {
        if snap.allowed_sender_chats.contains(&key) {
            tx.execute(
                "INSERT OR IGNORE INTO allowed_sender_chats (chat_id, sender_chat_id) VALUES (?1, ?2)",
                params![key.0, key.1],
            )
            .map_err(|e| format!("upsert sender_chat {}:{} failed: {e}", key.0, key.1))?;
        }
    }

    for &cid in &delta.upserted_stats {
        if let Some(cs) = snap.stats.get(&cid) {
            tx.execute(
                "INSERT INTO chat_stats (chat_id, chat_title, total, unbanned, last_blocked)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(chat_id) DO UPDATE SET
                   chat_title = CASE WHEN excluded.chat_title != '' THEN excluded.chat_title ELSE chat_stats.chat_title END,
                   total = excluded.total,
                   unbanned = excluded.unbanned,
                   last_blocked = excluded.last_blocked",
                params![
                    cid,
                    cs.chat_title,
                    cs.total as i64,
                    cs.unbanned as i64,
                    cs.last_blocked
                ],
            )
            .map_err(|e| format!("upsert chat_stats {cid} failed: {e}"))?;

            for (rule, hits) in &cs.by_rule {
                tx.execute(
                    "INSERT INTO chat_rule_stats (chat_id, rule, hits)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(chat_id, rule) DO UPDATE SET hits = excluded.hits",
                    params![cid, rule, *hits as i64],
                )
                .map_err(|e| format!("upsert chat_rule_stats {cid}:{rule} failed: {e}"))?;
            }
        }
    }

    for &cid in &delta.deleted_policies {
        tx.execute("DELETE FROM chat_policies WHERE chat_id = ?1", params![cid])
            .map_err(|e| format!("delete chat_policy {cid} failed: {e}"))?;
    }

    for &cid in &delta.upserted_policies {
        if let Some(pol) = snap.chat_policies.get(&cid) {
            let title = snap
                .stats
                .get(&cid)
                .map(|s| s.chat_title.as_str())
                .unwrap_or("");
            upsert_policy_row(&tx, cid, title, pol, now)?;
        }
    }

    tx.commit()
        .map_err(|e| format!("commit delta flush tx failed: {e}"))
}

fn load_all_from_sqlite(conn: &mut Connection) -> Result<HotData, String> {
    let mut out = HotData::default();

    {
        let mut stmt = conn
            .prepare(
                "SELECT chat_id, user_id, approved_count, strikes, whitelisted, updated_at FROM members",
            )
            .map_err(|e| format!("prepare load members failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    (r.get::<_, i64>(0)?, r.get::<_, i64>(1)?),
                    MemberRecord {
                        approved_count: r.get::<_, i64>(2)?.max(0) as usize,
                        strikes: r.get::<_, i64>(3)?.max(0) as usize,
                        whitelisted: r.get::<_, i64>(4)? != 0,
                        updated_at: r.get::<_, i64>(5)?,
                    },
                ))
            })
            .map_err(|e| format!("query members failed: {e}"))?;
        for item in rows {
            let (k, v) = item.map_err(|e| format!("read member row failed: {e}"))?;
            out.members.insert(k, v);
        }
    }

    {
        let mut stmt = conn
            .prepare("SELECT chat_id, sender_chat_id FROM allowed_sender_chats")
            .map_err(|e| format!("prepare load sender_chats failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| format!("query sender_chats failed: {e}"))?;
        for item in rows {
            out.allowed_sender_chats
                .insert(item.map_err(|e| format!("read sender_chat row failed: {e}"))?);
        }
    }

    {
        let mut stmt = conn
            .prepare("SELECT chat_id, chat_title, total, unbanned, last_blocked FROM chat_stats")
            .map_err(|e| format!("prepare load chat_stats failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    ChatStats {
                        chat_title: r.get::<_, String>(1)?,
                        total: r.get::<_, i64>(2)?.max(0) as u64,
                        by_rule: BTreeMap::new(),
                        unbanned: r.get::<_, i64>(3)?.max(0) as u64,
                        last_blocked: r.get::<_, i64>(4)?,
                    },
                ))
            })
            .map_err(|e| format!("query chat_stats failed: {e}"))?;
        for item in rows {
            let (cid, cs) = item.map_err(|e| format!("read chat_stats row failed: {e}"))?;
            out.stats.insert(cid, cs);
        }
    }

    {
        let mut stmt = conn
            .prepare("SELECT chat_id, rule, hits FROM chat_rule_stats")
            .map_err(|e| format!("prepare load chat_rule_stats failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?.max(0) as u64,
                ))
            })
            .map_err(|e| format!("query chat_rule_stats failed: {e}"))?;
        for item in rows {
            let (cid, rule, hits) =
                item.map_err(|e| format!("read chat_rule_stats row failed: {e}"))?;
            out.stats.entry(cid).or_default().by_rule.insert(rule, hits);
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT chat_id, chat_title, audit_chat_id, punish_action, trust_threshold,
                        media_unlock_messages, strike_mute_threshold, strike_mute_duration_secs,
                        join_check_enabled, clean_service_msg_enabled, bio_check_enabled,
                        sticker_check_enabled, cas_enabled, lang
                 FROM chat_policies",
            )
            .map_err(|e| format!("prepare load chat_policies failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                let cid = r.get::<_, i64>(0)?;
                let title = r.get::<_, String>(1)?;
                let punish = r
                    .get::<_, Option<String>>(3)?
                    .and_then(|s| PunishAction::parse(&s).ok());
                let lang = r
                    .get::<_, Option<String>>(13)?
                    .and_then(|s| Lang::parse_tag(&s));
                let pol = ChatPolicy {
                    audit_chat_id: r.get::<_, Option<i64>>(2)?,
                    punish_action: punish,
                    trust_threshold: r.get::<_, Option<i64>>(4)?.map(|v| v.max(1) as usize),
                    media_unlock_messages: r.get::<_, Option<i64>>(5)?.map(|v| v.max(0) as usize),
                    strike_mute_threshold: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as usize),
                    strike_mute_duration_secs: r
                        .get::<_, Option<i64>>(7)?
                        .map(|v| v.max(60) as u64),
                    join_check_enabled: r.get::<_, Option<i64>>(8)?.map(|v| v != 0),
                    clean_service_msg_enabled: r.get::<_, Option<i64>>(9)?.map(|v| v != 0),
                    bio_check_enabled: r.get::<_, Option<i64>>(10)?.map(|v| v != 0),
                    sticker_check_enabled: r.get::<_, Option<i64>>(11)?.map(|v| v != 0),
                    cas_enabled: r.get::<_, Option<i64>>(12)?.map(|v| v != 0),
                    lang,
                };
                Ok((cid, title, pol))
            })
            .map_err(|e| format!("query chat_policies failed: {e}"))?;
        for item in rows {
            let (cid, title, pol) =
                item.map_err(|e| format!("read chat_policy row failed: {e}"))?;
            if !title.is_empty() {
                let cs = out.stats.entry(cid).or_default();
                if cs.chat_title.is_empty() {
                    cs.chat_title = title;
                }
            }
            if !pol.is_empty() {
                out.chat_policies.insert(cid, pol);
            }
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, scope_chat_id, kind, raw_value, norm_value, source, created_by, created_at
                 FROM custom_rules ORDER BY id ASC",
            )
            .map_err(|e| format!("prepare load custom_rules failed: {e}"))?;
        let rows = stmt
            .query_map([], row_to_custom_rule)
            .map_err(|e| format!("query custom_rules failed: {e}"))?;
        for item in rows {
            out.custom_rules
                .push(item.map_err(|e| format!("read custom_rule row failed: {e}"))?);
        }
    }

    Ok(out)
}

fn row_to_custom_rule(r: &rusqlite::Row<'_>) -> rusqlite::Result<CustomRule> {
    let kind_str: String = r.get(2)?;
    let kind = CustomRuleKind::parse(&kind_str).unwrap_or(CustomRuleKind::BlockKeyword);
    Ok(CustomRule {
        id: r.get(0)?,
        scope_chat_id: r.get(1)?,
        kind,
        raw_value: r.get(3)?,
        norm_value: r.get(4)?,
        source: r.get(5)?,
        created_by: r.get(6)?,
        created_at: r.get(7)?,
    })
}

fn row_to_report_candidate(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReportCandidate> {
    let kind_str: String = r.get(5)?;
    let kind = CustomRuleKind::parse(&kind_str).unwrap_or(CustomRuleKind::BlockKeyword);
    Ok(ReportCandidate {
        id: r.get(0)?,
        batch_id: r.get(1)?,
        chat_id: r.get(2)?,
        target_id: r.get(3)?,
        target_is_sender_chat: r.get::<_, i64>(4)? != 0,
        kind,
        raw_value: r.get(6)?,
        norm_value: r.get(7)?,
        applied_rule_id: r.get(8)?,
        global_rule_id: r.get(9)?,
        created_at: r.get(10)?,
    })
}

fn query_batch_candidates(
    conn: &Connection,
    chat_id: i64,
    batch_id: i64,
) -> Result<Vec<ReportCandidate>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, batch_id, chat_id, target_id, target_is_sender_chat, kind, raw_value, norm_value, applied_rule_id, global_rule_id, created_at
             FROM report_candidates
             WHERE chat_id = ?1 AND batch_id = ?2 AND kind != ''
             ORDER BY id ASC",
        )
        .map_err(|e| format!("prepare query_batch_candidates failed: {e}"))?;
    let rows = stmt
        .query_map(params![chat_id, batch_id], row_to_report_candidate)
        .map_err(|e| format!("execute query_batch_candidates failed: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("read report_candidate failed: {e}"))?);
    }
    Ok(out)
}

fn query_data_version(conn: &Connection) -> i64 {
    conn.query_row("PRAGMA data_version", [], |r| r.get(0))
        .unwrap_or(0)
}

fn parse_pair_key(raw: &str) -> Option<(i64, i64)> {
    let (a, b) = raw.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// Preserve `User=vmbot` (`Group=vmbot`) ownership and `0o660` permissions on `state.db`,
/// `state.db-wal`, and `state.db-shm` even when `root` opens or modifies the database
/// via `vmbot-rs tui` or `vmbot-rs status`.
#[cfg(unix)]
fn sync_db_permissions(db_path: &Path) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Ok(dir_meta) = fs::metadata(parent) else {
        return;
    };
    let dir_uid = dir_meta.uid();
    let dir_gid = dir_meta.gid();
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.db");
    let candidates = [
        db_path.to_path_buf(),
        parent.join(format!("{file_name}-wal")),
        parent.join(format!("{file_name}-shm")),
    ];
    let is_root = crate::ops::is_root_user();
    for p in &candidates {
        if p.exists() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o660));
            if is_root && (dir_uid != 0 || dir_gid != 0) {
                let _ = chown(p, Some(dir_uid), Some(dir_gid));
            }
        }
    }
}

#[cfg(not(unix))]
fn sync_db_permissions(_db_path: &Path) {}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("vmbot-rs-store-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn migrates_v0_1_state_json_to_sqlite_archives_backup_and_syncs_cross_process() {
        let dir = unique_temp_dir("sqlite-mig");
        let state_json = dir.join("state.json");
        let expected_db = dir.join("state.db");
        let expected_bak = dir.join("state.json.v0.1.bak");

        let legacy_json = r#"{
  "version": 1,
  "members": {
    "-100123:42": {
      "approved_count": 3,
      "strikes": 2,
      "updated_at": 1765000000
    }
  },
  "allowed_sender_chats": {
    "-100123:-100999": true
  },
  "stats": {
    "-100123": {
      "chat_title": "VPSMarket",
      "total": 4,
      "by_rule": {
        "external_reply": 4
      },
      "unbanned": 1,
      "last_blocked": 1765000100
    }
  },
  "chat_policies": {
    "-100123": {
      "punish_action": "delete",
      "lang": "zh"
    }
  }
}"#;
        fs::write(&state_json, legacy_json).unwrap();

        let store = Store::open(Some(state_json.clone()), 4).unwrap();
        assert!(expected_db.exists());
        assert!(expected_bak.exists());
        assert!(!state_json.exists());

        let (rec, trusted) = store.lookup_member(-100123, 42);
        assert_eq!(rec.approved_count, 3);
        assert_eq!(rec.strikes, 2);
        assert!(!trusted);
        assert!(store.is_sender_chat_allowed(-100123, -100999));
        assert_eq!(
            store.chat_policy(-100123).punish_action,
            Some(PunishAction::Delete)
        );
        assert_eq!(store.chat_policy(-100123).lang, Some(Lang::Zh));

        // 4th clean message promotes user and clears strikes!
        assert!(store.record_clean_message(-100123, 42));
        store.flush().await.unwrap();
        assert!(!store.is_dirty());

        // Second process (`vmbot-rs tui`) opens the exact same `STATE_FILE` (`state.json` -> `state.db`)
        let tui_store = Store::open(Some(state_json.clone()), 4).unwrap();
        let (migrated_rec, now_trusted) = tui_store.lookup_member(-100123, 42);
        assert!(now_trusted);
        assert_eq!(migrated_rec.strikes, 0);
        let (stats, trusted_total) = tui_store.snapshot_stats(Some(-100123));
        assert_eq!(stats.total, 4);
        assert_eq!(stats.chat_title, "VPSMarket");
        assert_eq!(trusted_total, 1);

        // External write via TUI updates SQLite `PRAGMA data_version`, picked up by daemon automatically!
        tui_store
            .update_chat_policy(-100123, |p| {
                p.punish_action = Some(PunishAction::Ban);
                p.media_unlock_messages = Some(4);
            })
            .await
            .unwrap();
        assert!(store.sync_if_external_change().unwrap());
        let synced_pol = store.chat_policy(-100123);
        assert_eq!(synced_pol.punish_action, Some(PunishAction::Ban));
        assert_eq!(synced_pol.media_unlock_messages, Some(4));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn custom_rules_and_report_batch_undo_roundtrip_cleanly() {
        let dir = unique_temp_dir("rules-batch");
        let store = Store::open(Some(dir.join("state.db")), 5).unwrap();
        let gid = -100777;

        let dom = store
            .add_custom_rule(
                gid,
                CustomRuleKind::AllowDomain,
                "https://www.BestCheapVPS.org/offers",
                "menu",
                1000,
            )
            .await
            .unwrap();
        assert_eq!(dom.norm_value, "bestcheapvps.org");

        let (batch_id, cands) = store
            .create_report_batch(
                gid,
                9988,
                false,
                1000,
                vec![
                    NewCandidateItem {
                        kind: CustomRuleKind::BlockKeyword,
                        raw_value: "拿碼來收".into(),
                        norm_value: "拿码来收".into(),
                        auto_apply: true,
                    },
                    NewCandidateItem {
                        kind: CustomRuleKind::BlockStickerSet,
                        raw_value: "FakeMoney_by_bot".into(),
                        norm_value: "fakemoney_by_bot".into(),
                        auto_apply: false,
                    },
                ],
            )
            .await
            .unwrap();
        assert_eq!(cands.len(), 2);
        assert!(cands[0].applied_rule_id.is_some());
        assert!(cands[1].applied_rule_id.is_none());

        // Apply second candidate + promote batch to global
        let after_apply = store
            .apply_report_candidate(gid, cands[1].id, 1000)
            .await
            .unwrap();
        assert!(after_apply[1].applied_rule_id.is_some());

        let after_global = store
            .promote_batch_to_global(gid, batch_id, 1000)
            .await
            .unwrap();
        assert!(after_global.iter().all(|c| c.global_rule_id.is_some()));

        let compiled = store.compiled_rules(gid);
        assert!(compiled.is_domain_allowed("ip.bestcheapvps.org"));
        assert!(!compiled.is_domain_allowed("evilbestcheapvps.org"));
        assert!(compiled.block_keywords.contains(&"拿码来收".to_owned()));
        assert!(compiled.block_sticker_sets.contains("fakemoney_by_bot"));

        // Other group sees global rules too!
        let other_compiled = store.compiled_rules(-100888);
        assert!(
            other_compiled
                .block_sticker_sets
                .contains("fakemoney_by_bot")
        );

        // Undo rolls back ONLY the `/spam` batch rules (both group & global), preserving manual `allow_domain`!
        let undone = store
            .rollback_report_batch(gid, batch_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(undone.target_id, 9988);
        assert_eq!(undone.removed_rules, 4);

        let after_undo = store.compiled_rules(gid);
        assert!(after_undo.is_domain_allowed("bestcheapvps.org"));
        assert!(after_undo.block_keywords.is_empty());
        assert!(after_undo.block_sticker_sets.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn concurrent_flushes_never_lose_latest_writes_and_failed_flush_retains_dirty_flag() {
        let dir = unique_temp_dir("concurrent");
        let blocker_file = dir.join("not_a_dir");
        fs::write(&blocker_file, b"file").unwrap();
        let bad_state_path = blocker_file.join("state.json");

        let failing_store = Store::open(Some(bad_state_path), 3).unwrap();
        failing_store.record_clean_message(-1001, 7);
        assert!(failing_store.is_dirty());
        assert!(failing_store.flush().await.is_err());
        assert!(failing_store.is_dirty());

        let good_path = dir.join("good_state.json");
        let store = Arc::new(Store::open(Some(good_path.clone()), 5).unwrap());
        let mut tasks = Vec::new();
        for uid in 1..=32i64 {
            let st = store.clone();
            tasks.push(tokio::spawn(async move {
                st.record_clean_message(-10088, uid);
                st.record_block(-10088, Some("Concurrent"), "ad_keyword");
                st.flush().await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        store.flush().await.unwrap();

        let reopened = Store::open(Some(good_path), 5).unwrap();
        let (stats, _) = reopened.snapshot_stats(Some(-10088));
        assert_eq!(stats.total, 32);
        for uid in 1..=32i64 {
            let (rec, _) = reopened.lookup_member(-10088, uid);
            assert_eq!(rec.approved_count, 1);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn migrates_v0_2_0_sqlite_schema_adding_clean_service_msg_column_without_data_loss() {
        let dir = unique_temp_dir("v2-to-v3");
        let db_file = dir.join("state.db");
        {
            let conn = Connection::open(&db_file).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA user_version = 2;
                 CREATE TABLE chat_policies (
                     chat_id                   INTEGER PRIMARY KEY,
                     chat_title                TEXT NOT NULL DEFAULT '',
                     audit_chat_id             INTEGER,
                     punish_action             TEXT,
                     trust_threshold           INTEGER,
                     media_unlock_messages     INTEGER,
                     strike_mute_threshold     INTEGER,
                     strike_mute_duration_secs INTEGER,
                     join_check_enabled        INTEGER,
                     bio_check_enabled         INTEGER,
                     sticker_check_enabled     INTEGER,
                     cas_enabled               INTEGER,
                     lang                      TEXT,
                     updated_at                INTEGER NOT NULL DEFAULT 0
                 );
                 INSERT INTO chat_policies (chat_id, chat_title, punish_action, trust_threshold, lang, updated_at)
                 VALUES (-100555, 'VPSMarket', 'delete', 6, 'zh', 1765000000);",
            )
            .unwrap();
        }

        let store = Store::open(Some(db_file.clone()), 5).unwrap();
        let pol = store.chat_policy(-100555);
        assert_eq!(pol.punish_action, Some(PunishAction::Delete));
        assert_eq!(pol.trust_threshold, Some(6));
        assert_eq!(pol.lang, Some(Lang::Zh));
        assert_eq!(pol.clean_service_msg_enabled, None);

        store
            .update_chat_policy(-100555, |p| p.clean_service_msg_enabled = Some(false))
            .await
            .unwrap();

        let reopened = Store::open(Some(db_file), 5).unwrap();
        let pol2 = reopened.chat_policy(-100555);
        assert_eq!(pol2.punish_action, Some(PunishAction::Delete));
        assert_eq!(pol2.clean_service_msg_enabled, Some(false));

        let _ = fs::remove_dir_all(&dir);
    }
}
