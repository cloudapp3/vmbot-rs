//! Crash-safe JSON state store with serialized atomic snapshot writes and
//! full schema compatibility with Go `vmbot`'s `state.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;

use crate::config::PunishAction;
use crate::i18n::Lang;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Per-chat trust progression for one user (wire-compatible with Go `MemberRecord`).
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

/// Per-chat cumulative interception metrics (wire-compatible with Go `ChatStats`).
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

/// Optional per-group policy overrides enabling multi-tenant public-utility hosting.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_chat_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub punish_action: Option<PunishAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_threshold: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<Lang>,
}

/// Read-only per-group overview row rendered by the `ratatui` management dashboard.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupOverviewRow {
    pub chat_id: i64,
    pub chat_title: String,
    pub blocked_total: u64,
    pub unbanned_total: u64,
    pub trusted_members: usize,
    pub tracked_members: usize,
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
    pub last_blocked: i64,
    pub by_rule: BTreeMap<String, u64>,
    pub groups: Vec<GroupOverviewRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSnapshot {
    #[serde(default = "default_version")]
    version: u32,
    #[serde(default)]
    members: BTreeMap<String, MemberRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    allowed_sender_chats: BTreeMap<String, bool>,
    #[serde(default)]
    stats: BTreeMap<String, ChatStats>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    chat_policies: BTreeMap<String, ChatPolicy>,
}

impl Default for PersistedSnapshot {
    fn default() -> Self {
        Self {
            version: 1,
            members: BTreeMap::new(),
            allowed_sender_chats: BTreeMap::new(),
            stats: BTreeMap::new(),
            chat_policies: BTreeMap::new(),
        }
    }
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

fn member_key(chat_id: i64, user_id: i64) -> String {
    format!("{chat_id}:{user_id}")
}

fn chat_key(chat_id: i64) -> String {
    chat_id.to_string()
}

struct StoreInner {
    data: PersistedSnapshot,
    dirty_gen: u64,
    flushed_gen: u64,
}

/// Thread-safe state store serializing disk publishes via an async flush mutex
/// so older snapshots can never overwrite newer mutations and failed writes
/// remain dirty for subsequent retries.
pub struct Store {
    path: Option<PathBuf>,
    default_threshold: usize,
    inner: RwLock<StoreInner>,
    flush_mu: AsyncMutex<()>,
}

impl Store {
    /// Load state from `path` (if it exists and is non-empty) or initialize empty state.
    pub fn open(path: Option<PathBuf>, default_threshold: usize) -> Result<Self, String> {
        let threshold = default_threshold.max(1);
        let mut snap = PersistedSnapshot::default();

        if let Some(ref p) = path
            && !p.as_os_str().is_empty()
            && p.exists()
        {
            snap = read_snapshot_from_disk(p)?;
        }

        Ok(Self {
            path: path.filter(|p| !p.as_os_str().is_empty()),
            default_threshold: threshold,
            inner: RwLock::new(StoreInner {
                data: snap,
                dirty_gen: 0,
                flushed_gen: 0,
            }),
            flush_mu: AsyncMutex::new(()),
        })
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Reload the persisted JSON snapshot from disk (used on `SIGHUP` hot-reload in the
    /// daemon and every `2s` refresh tick inside `vmbot-rs tui`).
    pub fn reload_from_disk(&self) -> Result<bool, String> {
        let Some(ref p) = self.path else {
            return Ok(false);
        };
        if !p.exists() {
            return Ok(false);
        }
        let snap = read_snapshot_from_disk(p)?;
        let mut guard = self.inner.write().expect("store lock poisoned");
        guard.data = snap;
        guard.flushed_gen = guard.dirty_gen;
        Ok(true)
    }

    pub fn effective_threshold(&self, chat_id: i64) -> usize {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .chat_policies
            .get(&chat_key(chat_id))
            .and_then(|p| p.trust_threshold)
            .unwrap_or(self.default_threshold)
            .max(1)
    }

    pub fn chat_policy(&self, chat_id: i64) -> ChatPolicy {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .chat_policies
            .get(&chat_key(chat_id))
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
            let entry = guard
                .data
                .chat_policies
                .entry(chat_key(chat_id))
                .or_default();
            updater(entry);
            let snapshot = entry.clone();
            if entry.audit_chat_id.is_none()
                && entry.punish_action.is_none()
                && entry.trust_threshold.is_none()
                && entry.lang.is_none()
            {
                guard.data.chat_policies.remove(&chat_key(chat_id));
            }
            guard.dirty_gen += 1;
            snapshot
        };
        self.flush().await?;
        Ok(updated)
    }

    /// Look up a member's trust record and whether they are promoted/whitelisted.
    pub fn lookup_member(&self, chat_id: i64, user_id: i64) -> (MemberRecord, bool) {
        let guard = self.inner.read().expect("store lock poisoned");
        let threshold = guard
            .data
            .chat_policies
            .get(&chat_key(chat_id))
            .and_then(|p| p.trust_threshold)
            .unwrap_or(self.default_threshold)
            .max(1);
        let rec = guard
            .data
            .members
            .get(&member_key(chat_id, user_id))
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
            .get(&chat_key(chat_id))
            .and_then(|p| p.trust_threshold)
            .unwrap_or(self.default_threshold)
            .max(1);
        let key = member_key(chat_id, user_id);
        let rec = guard.data.members.entry(key).or_default();
        let was_trusted = rec.whitelisted || rec.approved_count >= threshold;
        rec.approved_count = rec.approved_count.saturating_add(1);
        rec.updated_at = now_unix();
        let now_trusted = rec.whitelisted || rec.approved_count >= threshold;
        if now_trusted {
            rec.strikes = 0;
        }
        guard.dirty_gen += 1;
        !was_trusted && now_trusted
    }

    /// Explicitly whitelist or unwhitelist a user and flush immediately to disk.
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
                .get(&chat_key(chat_id))
                .and_then(|p| p.trust_threshold)
                .unwrap_or(self.default_threshold)
                .max(1);
            let rec = guard
                .data
                .members
                .entry(member_key(chat_id, user_id))
                .or_default();
            rec.whitelisted = whitelisted;
            if whitelisted {
                rec.strikes = 0;
                if rec.approved_count < threshold {
                    rec.approved_count = threshold;
                }
            }
            rec.updated_at = now_unix();
            guard.dirty_gen += 1;
        }
        self.flush().await
    }

    pub fn reset_member(&self, chat_id: i64, user_id: i64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard
            .data
            .members
            .remove(&member_key(chat_id, user_id))
            .is_some()
        {
            guard.dirty_gen += 1;
        }
    }

    /// Record a deleted-message violation in `delete` mode: resets `approved_count` to `0`,
    /// increments `strikes`, and returns the updated cumulative strike count in the current cycle.
    pub fn record_violation(&self, chat_id: i64, user_id: i64) -> usize {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let rec = guard
            .data
            .members
            .entry(member_key(chat_id, user_id))
            .or_default();
        rec.approved_count = 0;
        rec.whitelisted = false;
        rec.strikes = rec.strikes.saturating_add(1);
        rec.updated_at = now_unix();
        let current = rec.strikes;
        guard.dirty_gen += 1;
        current
    }

    /// Reset a member's strike counter to `0` after completing a cyclic strike auto-mute
    /// so the next cycle requires another full `strike_mute_threshold` deletions.
    pub fn clear_strikes(&self, chat_id: i64, user_id: i64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let key = member_key(chat_id, user_id);
        if let Some(rec) = guard.data.members.get_mut(&key) {
            rec.strikes = 0;
            rec.updated_at = now_unix();
            if rec.approved_count == 0 && !rec.whitelisted {
                guard.data.members.remove(&key);
            }
            guard.dirty_gen += 1;
        }
    }

    pub fn is_sender_chat_allowed(&self, chat_id: i64, sender_chat_id: i64) -> bool {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .data
            .allowed_sender_chats
            .get(&member_key(chat_id, sender_chat_id))
            .copied()
            .unwrap_or(false)
    }

    pub async fn allow_sender_chat(&self, chat_id: i64, sender_chat_id: i64) -> Result<(), String> {
        {
            let mut guard = self.inner.write().expect("store lock poisoned");
            guard
                .data
                .allowed_sender_chats
                .insert(member_key(chat_id, sender_chat_id), true);
            guard.dirty_gen += 1;
        }
        self.flush().await
    }

    pub fn record_block(&self, chat_id: i64, chat_title: Option<&str>, rule: &str) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let cs = guard.data.stats.entry(chat_key(chat_id)).or_default();
        if let Some(title) = chat_title.map(str::trim).filter(|t| !t.is_empty()) {
            cs.chat_title = title.to_owned();
        }
        cs.total = cs.total.saturating_add(1);
        *cs.by_rule.entry(rule.to_owned()).or_insert(0) += 1;
        cs.last_blocked = now_unix();
        guard.dirty_gen += 1;
    }

    pub fn record_unban(&self, chat_id: i64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let cs = guard.data.stats.entry(chat_key(chat_id)).or_default();
        cs.unbanned = cs.unbanned.saturating_add(1);
        guard.dirty_gen += 1;
    }

    /// Purge all member counts, stats, and policies belonging to `chat_id`
    /// when the bot is removed from a group in multi-tenant public mode.
    pub fn purge_chat(&self, chat_id: i64) {
        let prefix = format!("{chat_id}:");
        let ckey = chat_key(chat_id);
        let mut guard = self.inner.write().expect("store lock poisoned");
        let before = guard.data.members.len()
            + guard.data.allowed_sender_chats.len()
            + guard.data.stats.len()
            + guard.data.chat_policies.len();
        guard.data.members.retain(|k, _| !k.starts_with(&prefix));
        guard
            .data
            .allowed_sender_chats
            .retain(|k, _| !k.starts_with(&prefix));
        guard.data.stats.remove(&ckey);
        guard.data.chat_policies.remove(&ckey);
        let after = guard.data.members.len()
            + guard.data.allowed_sender_chats.len()
            + guard.data.stats.len()
            + guard.data.chat_policies.len();
        if after != before {
            guard.dirty_gen += 1;
        }
    }

    /// Snapshot stats for one group (`Some(chat_id)`) or aggregated across all groups (`None`).
    pub fn snapshot_stats(&self, scope_chat_id: Option<i64>) -> (ChatStats, usize) {
        let guard = self.inner.read().expect("store lock poisoned");
        let mut trusted_count = 0usize;
        let prefix = scope_chat_id.map(|id| format!("{id}:"));

        for (key, rec) in &guard.data.members {
            if let Some(ref p) = prefix
                && !key.starts_with(p)
            {
                continue;
            }
            let chat_part = key.split(':').next().unwrap_or("");
            let threshold = guard
                .data
                .chat_policies
                .get(chat_part)
                .and_then(|p| p.trust_threshold)
                .unwrap_or(self.default_threshold)
                .max(1);
            if rec.whitelisted || rec.approved_count >= threshold {
                trusted_count += 1;
            }
        }

        if let Some(cid) = scope_chat_id {
            let stats = guard
                .data
                .stats
                .get(&chat_key(cid))
                .cloned()
                .unwrap_or_default();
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

    /// Build a complete multi-group dashboard snapshot for `vmbot-rs tui` and `vmbot-rs status`.
    pub fn snapshot_dashboard(&self) -> DashboardSnapshot {
        let guard = self.inner.read().expect("store lock poisoned");
        let mut chat_ids: BTreeSet<i64> = BTreeSet::new();

        for k in guard.data.stats.keys() {
            if let Ok(cid) = k.parse::<i64>() {
                chat_ids.insert(cid);
            }
        }
        for k in guard.data.chat_policies.keys() {
            if let Ok(cid) = k.parse::<i64>() {
                chat_ids.insert(cid);
            }
        }
        let mut member_counts: BTreeMap<i64, (usize, usize)> = BTreeMap::new();
        let mut total_trusted = 0usize;
        let mut total_tracked = 0usize;

        for (key, rec) in &guard.data.members {
            let Some((chat_part, _)) = key.split_once(':') else {
                continue;
            };
            let Ok(cid) = chat_part.parse::<i64>() else {
                continue;
            };
            chat_ids.insert(cid);
            let threshold = guard
                .data
                .chat_policies
                .get(chat_part)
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

        let mut out = DashboardSnapshot {
            total_trusted_members: total_trusted,
            total_tracked_members: total_tracked,
            ..DashboardSnapshot::default()
        };

        for cid in chat_ids {
            let ckey = chat_key(cid);
            let cs = guard.data.stats.get(&ckey).cloned().unwrap_or_default();
            let policy = guard
                .data
                .chat_policies
                .get(&ckey)
                .cloned()
                .unwrap_or_default();
            let (tracked, trusted) = member_counts.get(&cid).copied().unwrap_or((0, 0));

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

    /// Serialized atomic flush: writes a `0o600` temp file in the target's parent
    /// directory, `sync_all()`s to disk, and atomically `rename`s over the destination.
    /// Failed writes keep `dirty_gen > flushed_gen` so the next flush retries cleanly.
    pub async fn flush(&self) -> Result<(), String> {
        let Some(ref target_path) = self.path else {
            return Ok(());
        };

        let _publish_guard = self.flush_mu.lock().await;
        let (snap, target_gen) = {
            let guard = self.inner.read().expect("store lock poisoned");
            if guard.dirty_gen <= guard.flushed_gen {
                return Ok(());
            }
            (guard.data.clone(), guard.dirty_gen)
        };

        let path_owned = target_path.clone();
        tokio::task::spawn_blocking(move || atomic_write_json(&path_owned, &snap))
            .await
            .map_err(|e| format!("flush task join failed: {e}"))??;

        let mut guard = self.inner.write().expect("store lock poisoned");
        if target_gen > guard.flushed_gen {
            guard.flushed_gen = target_gen;
        }
        Ok(())
    }
}

fn read_snapshot_from_disk(p: &Path) -> Result<PersistedSnapshot, String> {
    let raw = fs::read(p).map_err(|e| format!("read state file {}: {e}", p.display()))?;
    if raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(PersistedSnapshot::default());
    }
    let mut snap: PersistedSnapshot = serde_json::from_slice(&raw)
        .map_err(|e| format!("decode state file {}: {e}", p.display()))?;
    if snap.version == 0 {
        snap.version = 1;
    }
    Ok(snap)
}

fn atomic_write_json(path: &Path, snap: &PersistedSnapshot) -> Result<(), String> {
    let encoded =
        serde_json::to_vec_pretty(snap).map_err(|e| format!("marshal state snapshot: {e}"))?;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && parent != Path::new(".")
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create state directory {}: {e}", parent.display()))?;
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let tmp_name = format!(".{file_name}.{pid}.{seq}.tmp");
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> Result<(), String> {
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("open temp state file {}: {e}", tmp_path.display()))?;
        file.write_all(&encoded)
            .map_err(|e| format!("write temp state file {}: {e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("fsync temp state file {}: {e}", tmp_path.display()))?;
        drop(file);
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("atomic rename to {}: {e}", path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn unique_temp_dir(tag: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("vmbot-rs-store-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn loads_go_vmbot_state_json_and_persists_roundtrip() {
        let dir = unique_temp_dir("compat");
        let state_path = dir.join("state.json");
        let go_json = r#"{
  "version": 1,
  "members": {
    "-100123:42": {
      "approved_count": 3,
      "updated_at": 1765000000
    }
  },
  "allowed_sender_chats": {
    "-100123:-100999": true
  },
  "stats": {
    "-100123": {
      "chat_title": "VPS Group",
      "total": 4,
      "by_rule": {
        "external_reply": 4
      },
      "unbanned": 1,
      "last_blocked": 1765000100
    }
  }
}"#;
        fs::write(&state_path, go_json).unwrap();

        let store = Store::open(Some(state_path.clone()), 4).unwrap();
        let (rec, trusted) = store.lookup_member(-100123, 42);
        assert_eq!(rec.approved_count, 3);
        assert!(!trusted);
        assert!(store.is_sender_chat_allowed(-100123, -100999));

        assert!(store.record_clean_message(-100123, 42));
        store.flush().await.unwrap();
        assert!(!store.is_dirty());

        let reopened = Store::open(Some(state_path.clone()), 4).unwrap();
        let (_, now_trusted) = reopened.lookup_member(-100123, 42);
        assert!(now_trusted);
        let (stats, trusted_total) = reopened.snapshot_stats(Some(-100123));
        assert_eq!(stats.total, 4);
        assert_eq!(trusted_total, 1);

        // Verify cross-process reload_from_disk & snapshot_dashboard
        reopened
            .update_chat_policy(-100123, |p| p.punish_action = Some(PunishAction::Delete))
            .await
            .unwrap();
        assert!(store.reload_from_disk().unwrap());
        let dash = store.snapshot_dashboard();
        assert_eq!(dash.total_blocked, 4);
        assert_eq!(dash.total_trusted_members, 1);
        assert_eq!(dash.groups.len(), 1);
        assert_eq!(
            dash.groups[0].policy.punish_action,
            Some(PunishAction::Delete)
        );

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
}
