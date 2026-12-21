//! Core moderation orchestrator built directly on `cloudapp3/tgbot-rs`:
//! commands, inline audit recovery cards, `my_chat_member` onboarding self-check,
//! per-chat L1 burst limiter, and multi-tenant public privacy routing.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tgbot_rs::Bot;
use tgbot_rs::methods::{
    AnswerCallbackQueryParams, BanChatMemberParams, BanChatSenderChatParams, DeleteMessageParams,
    EditMessageTextParams, GetChatAdministratorsParams, GetChatMemberParams, GetChatParams,
    GetMeParams, GetStickerSetParams, RestrictChatMemberParams, SendMessageParams,
    UnbanChatMemberParams, UnbanChatSenderChatParams,
};
use tgbot_rs::types::{
    CallbackQuery, ChatFullInfo, ChatPermissions, InlineKeyboardButton, InlineKeyboardMarkup,
    LinkPreviewOptions, Message, ReplyMarkup, StickerSet, User,
};
use tokio::sync::OnceCell;
use tracing::warn;

use crate::cas::CasClient;
use crate::config::{Config, PunishAction, format_compact_duration};
use crate::detector::{
    Detector, EvalInput, JoinEvalInput, ProfileInspector, RULE_MANUAL_SPAM, Verdict,
    extract_spam_candidates,
};
use crate::format::escape_html;
use crate::i18n::Lang;
use crate::runtime::{
    ChatMemberJoinMeta, IncomingUpdate, MyChatMemberMeta, RawChatMember, UpdateKind,
    UpdateProcessor, call_stack_safe,
};
use crate::settings::{
    EffectiveGroupPolicy, VmsAction, build_start_settings_keyboard, parse_force_reply_anchor,
    parse_vms_callback, render_force_reply_prompt, render_group_picker, render_group_redirect_hint,
    render_group_rules_panel, render_group_settings_panel, render_spam_report_buttons,
    render_spam_report_card, settings_shortcut_button,
};
use crate::store::Store;

const CHAT_META_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const USER_PROFILE_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const STICKER_SET_CACHE_TTL: Duration = Duration::from_secs(2 * 60 * 60);
const MAX_PROFILE_CACHE_SIZE: usize = 4096;
const MAX_STICKER_CACHE_SIZE: usize = 4096;
const RATE_WINDOW: Duration = Duration::from_secs(10);

#[derive(Clone, Default)]
struct CachedChatMeta {
    linked_chat_id: Option<i64>,
    admins: HashSet<i64>,
    admin_usernames: HashSet<String>,
    /// `true` only when `getChat` succeeded so we know whether a `linked_chat_id` exists.
    complete: bool,
    expires_at: Option<Instant>,
}

#[derive(Clone)]
struct CachedProfile {
    info: Arc<ChatFullInfo>,
    expires_at: Instant,
}

#[derive(Clone)]
struct CachedStickerSet {
    title: String,
    expires_at: Instant,
}

const JOIN_DEDUP_WINDOW: Duration = Duration::from_secs(15);

struct RateBucket {
    window_start: Instant,
    count: usize,
}

/// Shared moderation service built directly on `tgbot_rs::Bot`.
pub struct GuardService {
    cfg: Config,
    bot: Bot,
    store: Arc<Store>,
    cas: Option<Arc<CasClient>>,
    detector: Detector,
    bot_me: OnceCell<User>,
    chat_meta: RwLock<HashMap<i64, CachedChatMeta>>,
    user_profiles: RwLock<HashMap<i64, CachedProfile>>,
    sticker_sets: RwLock<HashMap<String, CachedStickerSet>>,
    rate_buckets: Mutex<HashMap<i64, RateBucket>>,
    recent_joins: Mutex<HashMap<(i64, i64), (Instant, bool)>>,
}

impl GuardService {
    pub fn new(cfg: Config, bot: Bot, store: Arc<Store>, cas: Option<Arc<CasClient>>) -> Arc<Self> {
        let detector = Detector::new(&cfg.extra_keywords);
        Arc::new(Self {
            cfg,
            bot,
            store,
            cas,
            detector,
            bot_me: OnceCell::new(),
            chat_meta: RwLock::new(HashMap::new()),
            user_profiles: RwLock::new(HashMap::new()),
            sticker_sets: RwLock::new(HashMap::new()),
            rate_buckets: Mutex::new(HashMap::new()),
            recent_joins: Mutex::new(HashMap::new()),
        })
    }

    /// Priority-ordered routing entry point:
    /// 1) `-20` Slash commands (`/start`, `/status`, `/stats`, `/trust`, `/bindlog`, `/mode`)
    /// 2) `-10` Inline audit callbacks (`vmb:...`)
    /// 3) `-5`  Bot membership lifecycle (`my_chat_member`)
    /// 4) `0`   Group `message` & `edited_message` moderation cascade
    pub async fn handle_update(&self, upd: IncomingUpdate) -> Result<(), tgbot_rs::Error> {
        // Priority -20: Slash commands
        if let Some(cmd) = upd.command() {
            let bot_uname = self
                .bot_identity()
                .await
                .and_then(|u| u.username.as_deref());
            if let (Some(target), Some(me_uname)) = (cmd.bot_username, bot_uname)
                && !target.eq_ignore_ascii_case(me_uname)
            {
                return Ok(());
            }

            let name_lower = cmd.name.to_ascii_lowercase();
            let args = cmd.args.to_owned();
            match name_lower.as_str() {
                "start" => {
                    if self.handle_start(&upd, &args).await? {
                        return Ok(());
                    }
                }
                "settings" | "config" => {
                    self.handle_settings_command(&upd, &args).await?;
                    return Ok(());
                }
                "spam" => {
                    self.handle_spam_command(&upd, &args).await?;
                    return Ok(());
                }
                "status" => {
                    self.handle_status(&upd).await?;
                    return Ok(());
                }
                "stats" => {
                    self.handle_stats(&upd).await?;
                    return Ok(());
                }
                "trust" => {
                    self.handle_trust_command(&upd, &args).await?;
                    return Ok(());
                }
                "bindlog" => {
                    self.handle_bindlog_command(&upd, &args).await?;
                    return Ok(());
                }
                "mode" => {
                    self.handle_mode_command(&upd, &args).await?;
                    return Ok(());
                }
                "lang" | "language" => {
                    self.handle_lang_command(&upd, &args).await?;
                    return Ok(());
                }
                _ => {}
            }
        }

        // Priority -15: Stateless private `ForceReply` (`#vmcfg:<chat_id>:<kind>`) rule submission
        if upd.kind == UpdateKind::Message
            && let Some(msg) = upd.effective_message()
            && msg.chat.r#type == "private"
            && let Some(ref reply) = msg.reply_to_message
            && let Some(prompt_txt) = reply.text.as_deref().or(reply.caption.as_deref())
            && let Some((target_cid, rule_kind)) = parse_force_reply_anchor(prompt_txt)
        {
            self.handle_force_reply_rule_input(msg, target_cid, rule_kind)
                .await?;
            return Ok(());
        }

        // Priority -10: Audit (`vmb:`) & self-service settings/spam (`vms:`) callback queries
        if upd.kind == UpdateKind::CallbackQuery
            && let Some(ref cb) = upd.update.callback_query
        {
            if cb.data.as_deref().is_some_and(|d| d.starts_with("vmb:")) {
                self.handle_audit_callback(&upd, cb).await?;
                return Ok(());
            }
            if cb.data.as_deref().is_some_and(|d| d.starts_with("vms:")) {
                self.handle_settings_callback(&upd, cb).await?;
                return Ok(());
            }
        }

        // Priority -5: Bot membership lifecycle (`my_chat_member`)
        if let Some(ref meta) = upd.my_chat_member_meta {
            self.handle_my_chat_member(meta).await?;
            return Ok(());
        }

        // Priority -3: User join event (`chat_member`) silent anti-billboard inspection
        if let Some(ref cm) = upd.chat_member_meta {
            self.handle_chat_member_update(cm).await?;
            return Ok(());
        }

        // Priority 0: Group `message` & `edited_message` moderation cascade
        if matches!(upd.kind, UpdateKind::Message | UpdateKind::EditedMessage)
            && let Some(msg) = upd.effective_message()
            && matches!(msg.chat.r#type.as_str(), "group" | "supergroup")
        {
            self.handle_group_message(upd.kind, msg).await?;
        }

        Ok(())
    }

    async fn bot_identity(&self) -> Option<&User> {
        self.bot_me
            .get_or_try_init(|| async { self.bot.get_me(&GetMeParams::new()).await })
            .await
            .ok()
    }

    fn effective_punish_action(&self, chat_id: i64) -> PunishAction {
        self.store
            .chat_policy(chat_id)
            .punish_action
            .unwrap_or(self.cfg.punish_action)
    }

    fn effective_group_policy(
        &self,
        chat_id: i64,
        user_lang: Option<&str>,
    ) -> EffectiveGroupPolicy {
        let pol = self.store.chat_policy(chat_id);
        let fallback_lang = self.resolve_lang(Some(chat_id), user_lang);
        EffectiveGroupPolicy::resolve(&self.cfg, &pol, fallback_lang)
    }

    async fn effective_audit_chat_id(&self, group_chat_id: i64) -> Option<i64> {
        if let Some(bound) = self.store.chat_policy(group_chat_id).audit_chat_id {
            return (bound != 0).then_some(bound);
        }
        if self.cfg.public_mode {
            if self.cfg.audit_chat_id != 0 && !self.cfg.owner_ids.is_empty() {
                let meta = self.resolve_chat_meta(group_chat_id).await;
                if meta
                    .admins
                    .iter()
                    .any(|aid| self.cfg.owner_ids.contains(aid))
                {
                    return Some(self.cfg.audit_chat_id);
                }
            }
            return None;
        }
        (self.cfg.audit_chat_id != 0).then_some(self.cfg.audit_chat_id)
    }

    fn allow_l1_lookup(&self, chat_id: i64) -> bool {
        if self.cfg.per_chat_rate_limit == 0 {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.rate_buckets.lock().expect("rate lock poisoned");
        let entry = guard.entry(chat_id).or_insert(RateBucket {
            window_start: now,
            count: 0,
        });
        if now.duration_since(entry.window_start) >= RATE_WINDOW {
            entry.window_start = now;
            entry.count = 0;
        }
        if entry.count >= self.cfg.per_chat_rate_limit {
            return false;
        }
        entry.count += 1;
        true
    }

    async fn send_html_message(
        &self,
        chat_id: i64,
        thread_id: Option<i64>,
        text: String,
        disable_preview: bool,
        markup: Option<InlineKeyboardMarkup>,
    ) -> Result<(), tgbot_rs::Error> {
        let _ = self
            .send_html_with_reply_markup(
                chat_id,
                thread_id,
                text,
                disable_preview,
                markup.map(ReplyMarkup::InlineKeyboardMarkup),
            )
            .await?;
        Ok(())
    }

    async fn send_html_with_reply_markup(
        &self,
        chat_id: i64,
        thread_id: Option<i64>,
        text: String,
        disable_preview: bool,
        markup: Option<ReplyMarkup>,
    ) -> Result<Box<Message>, tgbot_rs::Error> {
        let mut params = SendMessageParams::new(chat_id, text).parse_mode("HTML");
        if let Some(tid) = thread_id.filter(|id| *id != 0) {
            params = params.message_thread_id(tid);
        }
        if disable_preview {
            params = params.link_preview_options(LinkPreviewOptions {
                is_disabled: Some(true),
                ..Default::default()
            });
        }
        if let Some(rm) = markup {
            params = params.reply_markup(rm);
        }
        call_stack_safe(&self.bot, "sendMessage", &params).await
    }

    /// Resolve reply language: per-group `/lang` override > sender Telegram `language_code` > `DEFAULT_LANG`.
    pub fn resolve_lang(&self, scope_chat_id: Option<i64>, user_lang: Option<&str>) -> Lang {
        if let Some(cid) = scope_chat_id
            && let Some(group_lang) = self.store.chat_policy(cid).lang
        {
            return group_lang;
        }
        if let Some(code) = user_lang
            && let Some(parsed) = Lang::parse_tag(code)
        {
            return parsed;
        }
        self.cfg.default_lang
    }

    async fn handle_start(
        &self,
        upd: &IncomingUpdate,
        args: &str,
    ) -> Result<bool, tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(false);
        };
        if msg.chat.r#type != "private" {
            return Ok(false);
        }
        let user_lang = msg.from.as_ref().and_then(|u| u.language_code.as_deref());
        let lang = self.resolve_lang(None, user_lang);

        // Deep-Link jump from group `/settings`: `/start cfg_-1001987654321`
        if let Some(cid_raw) = args.trim().strip_prefix("cfg_")
            && let Ok(target_cid) = cid_raw.parse::<i64>()
            && target_cid < 0
            && let Some(ref from) = msg.from
        {
            if !self.can_restrict_in_group_live(target_cid, from.id).await {
                self.send_html_message(
                    msg.chat.id,
                    None,
                    lang.bot().cb_no_permission.to_owned(),
                    true,
                    None,
                )
                .await?;
                return Ok(true);
            }
            let (html, kb) = self
                .build_group_settings_view(target_cid, user_lang, msg.chat.id)
                .await;
            self.send_html_message(msg.chat.id, None, html, true, Some(kb))
                .await?;
            return Ok(true);
        }

        let kb = build_start_settings_keyboard(lang);
        self.send_html_message(
            msg.chat.id,
            None,
            lang.bot().start_html.to_owned(),
            true,
            Some(kb),
        )
        .await?;
        Ok(true)
    }

    async fn handle_status(&self, upd: &IncomingUpdate) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        let scope = if msg.chat.r#type != "private" {
            let Some(ref from) = msg.from else {
                return Ok(());
            };
            if !self.is_operator_or_group_admin(msg.chat.id, from.id).await {
                return Ok(());
            }
            self.store
                .register_chat(msg.chat.id, msg.chat.title.as_deref());
            Some(msg.chat.id)
        } else {
            None
        };

        let user_lang = msg.from.as_ref().and_then(|u| u.language_code.as_deref());
        let lang = self.resolve_lang(scope, user_lang);
        let eff = self.effective_group_policy(msg.chat.id, user_lang);
        let strike_dur_label = format_compact_duration(eff.strike_mute_duration);
        let mut text = lang.render_status_html(
            eff.trust_threshold,
            eff.punish_action,
            eff.strike_mute_threshold,
            &strike_dur_label,
            eff.cas_enabled,
            eff.bio_check_enabled,
            eff.join_check_enabled,
            eff.clean_service_msg_enabled,
            eff.sticker_check_enabled,
            eff.media_unlock_messages,
            self.cfg.public_mode,
        );
        if let Some(cid) = scope {
            let (grp_rules, glob_rules) = self.store.count_effective_custom_rules(cid);
            if grp_rules > 0 || glob_rules > 0 {
                let extra_line = if lang == Lang::Zh {
                    format!("\n• 自定义黑白规则: <code>{grp_rules} (全局 +{glob_rules})</code>")
                } else {
                    format!("\n• Custom rules: <code>{grp_rules} (global +{glob_rules})</code>")
                };
                text.push_str(&extra_line);
            }
        }
        self.send_html_message(msg.chat.id, msg.message_thread_id, text, true, None)
            .await
    }

    async fn handle_stats(&self, upd: &IncomingUpdate) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        let scope_chat_id = if msg.chat.r#type != "private" {
            let Some(ref from) = msg.from else {
                return Ok(());
            };
            if !self.is_operator_or_group_admin(msg.chat.id, from.id).await {
                return Ok(());
            }
            Some(msg.chat.id)
        } else {
            if !self.cfg.owner_ids.is_empty()
                && !msg
                    .from
                    .as_ref()
                    .is_some_and(|u| self.cfg.owner_ids.contains(&u.id))
            {
                return Ok(());
            }
            None
        };

        let user_lang = msg.from.as_ref().and_then(|u| u.language_code.as_deref());
        let lang = self.resolve_lang(scope_chat_id, user_lang);
        let (stats, trusted_members) = self.store.snapshot_stats(scope_chat_id);
        let out = lang.render_stats_html(&stats, trusted_members);

        self.send_html_message(msg.chat.id, msg.message_thread_id, out, true, None)
            .await
    }

    async fn handle_trust_command(
        &self,
        upd: &IncomingUpdate,
        args: &str,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        let Some(ref from) = msg.from else {
            return Ok(());
        };
        let scope = (msg.chat.r#type != "private").then_some(msg.chat.id);
        let lang = self.resolve_lang(scope, from.language_code.as_deref());
        let fields: Vec<&str> = args.split_whitespace().collect();

        let (target_chat_id, target_user_id) = if msg.chat.r#type == "private" {
            if fields.len() != 2 {
                let _ = self
                    .send_html_message(
                        msg.chat.id,
                        None,
                        lang.bot().trust_usage.to_owned(),
                        true,
                        None,
                    )
                    .await;
                return Ok(());
            }
            let (Ok(cid), Ok(uid)) = (fields[0].parse::<i64>(), fields[1].parse::<i64>()) else {
                return Ok(());
            };
            (cid, uid)
        } else {
            let uid = if let Some(ref reply) = msg.reply_to_message
                && let Some(ref rfrom) = reply.from
            {
                rfrom.id
            } else if fields.len() == 1 {
                fields[0].parse::<i64>().unwrap_or(0)
            } else {
                0
            };
            (msg.chat.id, uid)
        };

        if target_user_id <= 0
            || !self
                .can_restrict_in_group_live(target_chat_id, from.id)
                .await
        {
            return Ok(());
        }

        if let Err(err) = self
            .store
            .set_whitelisted(target_chat_id, target_user_id, true)
            .await
        {
            warn!(error = %err, "persist whitelist failed");
            return Ok(());
        }

        let eff_lang = self.resolve_lang(Some(target_chat_id), from.language_code.as_deref());
        self.send_html_message(
            msg.chat.id,
            msg.message_thread_id,
            eff_lang.render_trusted_ok(target_user_id),
            true,
            None,
        )
        .await
    }

    async fn handle_bindlog_command(
        &self,
        upd: &IncomingUpdate,
        args: &str,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        let Some(ref from) = msg.from else {
            return Ok(());
        };
        let lang = self.resolve_lang(None, from.language_code.as_deref());
        let fields: Vec<&str> = args.split_whitespace().collect();
        if fields.is_empty() || fields.len() > 2 {
            let _ = self
                .send_html_message(
                    msg.chat.id,
                    msg.message_thread_id,
                    lang.bot().bindlog_usage.to_owned(),
                    true,
                    None,
                )
                .await;
            return Ok(());
        }

        let Ok(target_group_id) = fields[0].parse::<i64>() else {
            return Ok(());
        };
        let grp_lang = self.resolve_lang(Some(target_group_id), from.language_code.as_deref());
        if target_group_id >= 0
            || !self
                .can_restrict_in_group_live(target_group_id, from.id)
                .await
        {
            let _ = self
                .send_html_message(
                    msg.chat.id,
                    msg.message_thread_id,
                    grp_lang.bot().bindlog_denied.to_owned(),
                    true,
                    None,
                )
                .await;
            return Ok(());
        }

        let disable = fields.get(1).is_some_and(|v| v.eq_ignore_ascii_case("off"));
        let new_target = if disable { Some(0) } else { Some(msg.chat.id) };
        if let Err(err) = self
            .store
            .update_chat_policy(target_group_id, |p| {
                p.audit_chat_id = new_target;
            })
            .await
        {
            warn!(error = %err, "persist bindlog policy failed");
            return Ok(());
        }

        let reply = grp_lang.render_bindlog_result(target_group_id, msg.chat.id, disable);
        self.send_html_message(msg.chat.id, msg.message_thread_id, reply, true, None)
            .await
    }

    async fn handle_mode_command(
        &self,
        upd: &IncomingUpdate,
        args: &str,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        let Some(ref from) = msg.from else {
            return Ok(());
        };
        let fields: Vec<&str> = args.split_whitespace().collect();

        let (target_group_id, mode_raw) = if msg.chat.r#type == "private" {
            if fields.len() != 2 {
                return Ok(());
            }
            let Ok(gid) = fields[0].parse::<i64>() else {
                return Ok(());
            };
            (gid, fields[1])
        } else {
            if fields.len() != 1 {
                return Ok(());
            }
            (msg.chat.id, fields[0])
        };

        let Ok(action) = PunishAction::parse(mode_raw) else {
            return Ok(());
        };
        if !self
            .can_restrict_in_group_live(target_group_id, from.id)
            .await
        {
            return Ok(());
        }

        if let Err(err) = self
            .store
            .update_chat_policy(target_group_id, |p| {
                p.punish_action = Some(action);
            })
            .await
        {
            warn!(error = %err, "persist mode policy failed");
            return Ok(());
        }

        let lang = self.resolve_lang(Some(target_group_id), from.language_code.as_deref());
        self.send_html_message(
            msg.chat.id,
            msg.message_thread_id,
            lang.render_mode_updated(target_group_id, action),
            true,
            None,
        )
        .await
    }

    async fn handle_lang_command(
        &self,
        upd: &IncomingUpdate,
        args: &str,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        let Some(ref from) = msg.from else {
            return Ok(());
        };
        let fields: Vec<&str> = args.split_whitespace().collect();
        let cur_scope = (msg.chat.r#type != "private").then_some(msg.chat.id);
        let cur_lang = self.resolve_lang(cur_scope, from.language_code.as_deref());

        let (target_group_id, raw_code) = if msg.chat.r#type == "private" {
            if fields.len() != 2 {
                let _ = self
                    .send_html_message(
                        msg.chat.id,
                        None,
                        cur_lang.bot().lang_usage.to_owned(),
                        true,
                        None,
                    )
                    .await;
                return Ok(());
            }
            let Ok(gid) = fields[0].parse::<i64>() else {
                return Ok(());
            };
            (gid, fields[1])
        } else {
            if fields.len() != 1 {
                let _ = self
                    .send_html_message(
                        msg.chat.id,
                        msg.message_thread_id,
                        cur_lang.bot().lang_usage.to_owned(),
                        true,
                        None,
                    )
                    .await;
                return Ok(());
            }
            (msg.chat.id, fields[0])
        };

        if !self
            .can_restrict_in_group_live(target_group_id, from.id)
            .await
        {
            return Ok(());
        }

        let is_auto = raw_code.eq_ignore_ascii_case("auto");
        let chosen_opt = if is_auto {
            None
        } else {
            let Some(l) = Lang::parse_tag(raw_code) else {
                let _ = self
                    .send_html_message(
                        msg.chat.id,
                        msg.message_thread_id,
                        cur_lang.bot().lang_usage.to_owned(),
                        true,
                        None,
                    )
                    .await;
                return Ok(());
            };
            Some(l)
        };

        if let Err(err) = self
            .store
            .update_chat_policy(target_group_id, |p| p.lang = chosen_opt)
            .await
        {
            warn!(error = %err, "persist lang policy failed");
            return Ok(());
        }

        let reply_lang =
            chosen_opt.unwrap_or_else(|| self.resolve_lang(None, from.language_code.as_deref()));
        self.send_html_message(
            msg.chat.id,
            msg.message_thread_id,
            reply_lang.render_lang_updated(target_group_id, is_auto),
            true,
            None,
        )
        .await
    }

    async fn handle_my_chat_member(&self, meta: &MyChatMemberMeta) -> Result<(), tgbot_rs::Error> {
        if meta.chat.r#type != "group" && meta.chat.r#type != "supergroup" {
            return Ok(());
        }
        let chat_id = meta.chat.id;
        let lang = self.resolve_lang(Some(chat_id), None);

        match meta.new_status.as_str() {
            "left" | "kicked" => {
                if let Ok(mut guard) = self.chat_meta.write() {
                    guard.remove(&chat_id);
                }
                if self.cfg.public_mode {
                    self.store.purge_chat(chat_id);
                }
            }
            "member" | "restricted" => {
                self.store
                    .register_chat(chat_id, meta.chat.title.as_deref());
                if matches!(meta.old_status.as_str(), "left" | "kicked") {
                    let hint = lang.render_join_onboarding_hint(chat_id);
                    let _ = self
                        .send_html_message(chat_id, None, hint, true, None)
                        .await;
                }
            }
            "administrator" => {
                self.store
                    .register_chat(chat_id, meta.chat.title.as_deref());
                if let Ok(mut guard) = self.chat_meta.write() {
                    guard.remove(&chat_id);
                }
                if !meta.can_delete_messages {
                    let hint = lang.bot().missing_delete_perm_hint.to_owned();
                    let _ = self
                        .send_html_message(chat_id, None, hint, true, None)
                        .await;
                }
            }
            _ => {}
        }
        Ok(())
    }

    async fn handle_chat_member_update(
        &self,
        cm: &ChatMemberJoinMeta,
    ) -> Result<(), tgbot_rs::Error> {
        let eff = self.effective_group_policy(cm.chat.id, None);
        if !eff.join_check_enabled {
            return Ok(());
        }
        if !matches!(cm.chat.r#type.as_str(), "group" | "supergroup") || !cm.is_fresh_join() {
            return Ok(());
        }
        self.inspect_joining_users(
            cm.chat.id,
            cm.chat.title.as_deref(),
            Some(cm.actor_id),
            None,
            std::slice::from_ref(&cm.member_user),
        )
        .await;
        Ok(())
    }

    async fn inspect_joining_users(
        &self,
        chat_id: i64,
        chat_title: Option<&str>,
        actor_id: Option<i64>,
        join_service_msg_id: Option<i64>,
        users: &[User],
    ) {
        let non_bots: Vec<&User> = users.iter().filter(|u| !u.is_bot).collect();
        if non_bots.is_empty() {
            return;
        }

        let meta = self.resolve_chat_meta(chat_id).await;
        let mut deleted_banner = false;

        for user in non_bots {
            // Exempt admins, global owners, already-whitelisted users, and members directly invited by an admin.
            if meta.admins.contains(&user.id) || self.cfg.owner_ids.contains(&user.id) {
                continue;
            }
            if let Some(inviter) = actor_id
                && inviter != user.id
                && (meta.admins.contains(&inviter) || self.cfg.owner_ids.contains(&inviter))
            {
                continue;
            }
            if self.store.lookup_member(chat_id, user.id).1 {
                continue;
            }

            // 15s deduplication across paired `chat_member` + `new_chat_members` updates.
            let prev_verdict = {
                let now = Instant::now();
                let mut guard = self.recent_joins.lock().expect("join dedup lock poisoned");
                if guard.len() > 256 {
                    guard.retain(|_, (ts, _)| now.duration_since(*ts) <= JOIN_DEDUP_WINDOW);
                }
                guard.get(&(chat_id, user.id)).and_then(|(ts, was_spam)| {
                    (now.duration_since(*ts) <= JOIN_DEDUP_WINDOW).then_some(*was_spam)
                })
            };

            if let Some(was_spam) = prev_verdict {
                if was_spam
                    && !deleted_banner
                    && let Some(mid) = join_service_msg_id
                {
                    let _ = self
                        .bot
                        .delete_message(&DeleteMessageParams::new(chat_id, mid))
                        .await;
                    deleted_banner = true;
                }
                continue;
            }

            let eff = self.effective_group_policy(chat_id, None);
            let compiled_rules = self.store.compiled_rules(chat_id);
            let allow_remote_l1 = self.allow_l1_lookup(chat_id);
            let verdict = self
                .detector
                .evaluate_joiner_with_rules(
                    JoinEvalInput {
                        user,
                        cas_enabled: eff.cas_enabled,
                        bio_check_enabled: eff.bio_check_enabled,
                        block_personal_channel: self.cfg.block_personal_channel_on_first_msg,
                        allow_remote_l1,
                    },
                    Some(&compiled_rules),
                    Some(self),
                )
                .await;

            {
                let mut guard = self.recent_joins.lock().expect("join dedup lock poisoned");
                guard.insert((chat_id, user.id), (Instant::now(), verdict.spam));
            }

            if !verdict.spam {
                continue;
            }

            let banner_to_delete = if deleted_banner {
                None
            } else {
                deleted_banner = join_service_msg_id.is_some();
                join_service_msg_id
            };
            self.enforce_join_and_audit(chat_id, chat_title, banner_to_delete, user, &verdict)
                .await;
        }
    }

    async fn enforce_join_and_audit(
        &self,
        chat_id: i64,
        chat_title: Option<&str>,
        join_service_msg_id: Option<i64>,
        user: &User,
        verdict: &Verdict,
    ) {
        if let Some(mid) = join_service_msg_id
            && let Err(err) = self
                .bot
                .delete_message(&DeleteMessageParams::new(chat_id, mid))
                .await
        {
            warn!(chat_id, message_id = mid, error = %err, "delete join service banner failed");
        }

        self.store.reset_member(chat_id, user.id);
        let punish = self.effective_punish_action(chat_id);
        let mut action_taken = String::from("join_flagged");
        let reversal: (&'static str, i64) = match punish {
            PunishAction::Ban => {
                let params = BanChatMemberParams::new(chat_id, user.id).revoke_messages(true);
                if self.bot.ban_chat_member(&params).await.is_ok() {
                    action_taken = String::from("join_banned");
                }
                ("unban", user.id)
            }
            PunishAction::Mute => {
                let until = now_unix() + (self.cfg.mute_duration.as_secs() as i64);
                let params =
                    RestrictChatMemberParams::new(chat_id, user.id, ChatPermissions::default())
                        .until_date(until);
                if self.bot.restrict_chat_member(&params).await.is_ok() {
                    action_taken = format!("join_muted({}s)", self.cfg.mute_duration.as_secs());
                }
                ("unmute", user.id)
            }
            PunishAction::Delete => {
                // Soft-kick (`banChatMember` + immediate `unbanChatMember`) ejects silent
                // billboard ad accounts from the group member list without permanent blacklist.
                let ban_p = BanChatMemberParams::new(chat_id, user.id).revoke_messages(true);
                if self.bot.ban_chat_member(&ban_p).await.is_ok() {
                    let unban_p =
                        UnbanChatMemberParams::new(chat_id, user.id).only_if_banned(false);
                    let _ = self.bot.unban_chat_member(&unban_p).await;
                    action_taken = String::from("join_kicked (observe)");
                }
                ("trust", user.id)
            }
        };

        self.store.record_block(chat_id, chat_title, verdict.rule);

        let Some(audit_chat_id) = self.effective_audit_chat_id(chat_id).await else {
            return;
        };

        let lang = self.resolve_lang(Some(chat_id), None);
        let b = lang.bot();
        let chat_label = chat_title
            .filter(|t| !t.is_empty())
            .map(escape_html)
            .unwrap_or_else(|| chat_id.to_string());

        let mut full_name = user.first_name.clone();
        if let Some(ref last) = user.last_name
            && !last.is_empty()
        {
            full_name.push(' ');
            full_name.push_str(last);
        }
        let sender_label = match user.username.as_deref() {
            Some(u) if !u.is_empty() => format!(
                "{} (@{}, <code>{}</code>)",
                escape_html(full_name.trim()),
                escape_html(u),
                user.id
            ),
            _ => format!(
                "{} (<code>{}</code>)",
                escape_html(full_name.trim()),
                user.id
            ),
        };

        let mut html = format!("🛡 <b>{}</b>\n", b.audit_title);
        html.push_str(&format!(
            "• {}: <b>{chat_label}</b> (<code>{chat_id}</code>)\n",
            b.audit_group_label
        ));
        html.push_str(&format!("• {}: {sender_label}\n", b.audit_target_label));
        html.push_str(&format!(
            "• {}: <code>{}</code> ({})\n",
            b.audit_rule_label,
            escape_html(verdict.rule),
            escape_html(&verdict.reason)
        ));
        if !verdict.evidence.is_empty() {
            html.push_str(&format!(
                "• {}: <code>{}</code>\n",
                b.audit_evidence_label,
                escape_html(&verdict.evidence)
            ));
        }
        html.push_str(&format!(
            "• {}: <code>{}</code>\n",
            b.audit_action_label,
            escape_html(&action_taken)
        ));
        html.push_str(&format!(
            "• {}: <pre>[join] {}</pre>",
            b.audit_snapshot_label,
            escape_html(full_name.trim())
        ));

        let unban_cb = format!("vmb:{}:{chat_id}:{}", reversal.0, reversal.1);
        let keep_cb = format!("vmb:keep:{chat_id}:0");
        let kb = InlineKeyboardMarkup {
            inline_keyboard: vec![
                vec![
                    InlineKeyboardButton {
                        text: b.btn_recover.to_owned(),
                        callback_data: Some(unban_cb),
                        ..Default::default()
                    },
                    InlineKeyboardButton {
                        text: b.btn_keep.to_owned(),
                        callback_data: Some(keep_cb),
                        ..Default::default()
                    },
                ],
                vec![settings_shortcut_button(lang, chat_id)],
            ],
            force_reply: None,
        };

        if let Err(err) = self
            .send_html_message(audit_chat_id, None, html, true, Some(kb))
            .await
        {
            warn!(audit_chat_id, error = %err, "send join audit card failed");
        }
    }

    async fn handle_group_message(
        &self,
        kind: UpdateKind,
        msg: &Message,
    ) -> Result<(), tgbot_rs::Error> {
        self.store
            .register_chat(msg.chat.id, msg.chat.title.as_deref());
        let eff = self.effective_group_policy(msg.chat.id, None);
        let should_clean_join_leave = eff.clean_service_msg_enabled
            && kind == UpdateKind::Message
            && is_join_or_leave_service_message(msg);

        if eff.join_check_enabled
            && kind == UpdateKind::Message
            && let Some(ref joined) = msg.new_chat_members
            && !joined.is_empty()
        {
            // When `should_clean_join_leave` is enabled, omit `join_service_msg_id` here so
            // spam-join enforcement won't delete the same service banner a second time.
            let banner_for_spam_only = (!should_clean_join_leave).then_some(msg.message_id);
            self.inspect_joining_users(
                msg.chat.id,
                msg.chat.title.as_deref(),
                msg.from.as_ref().map(|u| u.id),
                banner_for_spam_only,
                joined,
            )
            .await;
        }

        if should_clean_join_leave {
            let bot_self_leaving = match (msg.left_chat_member.as_ref(), self.bot_identity().await)
            {
                (Some(left), Some(me)) => left.id == me.id,
                _ => false,
            };
            if !bot_self_leaving
                && let Err(err) = self
                    .bot
                    .delete_message(&DeleteMessageParams::new(msg.chat.id, msg.message_id))
                    .await
            {
                tracing::debug!(
                    chat_id = msg.chat.id,
                    message_id = msg.message_id,
                    error = %err,
                    "delete join/leave service banner skipped or lacked permission"
                );
            }
            return Ok(());
        }

        if is_pure_service_event(msg) {
            return Ok(());
        }

        if msg.is_automatic_forward == Some(true) {
            return Ok(());
        }
        if let Some(ref sc) = msg.sender_chat
            && sc.id == msg.chat.id
        {
            return Ok(());
        }

        if let Some(ref from) = msg.from
            && let Some(me) = self.bot_identity().await
            && from.id == me.id
        {
            return Ok(());
        }

        let meta = self.resolve_chat_meta(msg.chat.id).await;
        if let Some(ref sc) = msg.sender_chat
            && (meta.linked_chat_id == Some(sc.id)
                || self.store.is_sender_chat_allowed(msg.chat.id, sc.id))
        {
            return Ok(());
        }

        let mut approved_count = 0usize;
        if let Some(ref from) = msg.from {
            if meta.admins.contains(&from.id) || self.cfg.owner_ids.contains(&from.id) {
                return Ok(());
            }
            let (rec, trusted) = self.store.lookup_member(msg.chat.id, from.id);
            if trusted {
                return Ok(());
            }
            approved_count = rec.approved_count;
        }

        let compiled_rules = self.store.compiled_rules(msg.chat.id);
        let allow_remote_l1 = self.allow_l1_lookup(msg.chat.id);
        let verdict = self
            .detector
            .evaluate_with_rules(
                EvalInput {
                    message: msg,
                    linked_chat_id: meta.linked_chat_id,
                    chat_meta_complete: meta.complete,
                    approved_messages: approved_count,
                    cas_enabled: eff.cas_enabled,
                    bio_check_enabled: eff.bio_check_enabled,
                    sticker_check_enabled: eff.sticker_check_enabled,
                    media_unlock_messages: eff.media_unlock_messages,
                    block_personal_channel_first_msg: self.cfg.block_personal_channel_on_first_msg,
                    allow_remote_l1,
                },
                Some(&compiled_rules),
                Some(self),
            )
            .await;

        if !verdict.spam {
            if kind == UpdateKind::Message
                && let Some(ref from) = msg.from
                && !from.is_bot
                && crate::detector::qualifies_for_trust_credit(msg)
            {
                self.store.record_clean_message(msg.chat.id, from.id);
            }
            return Ok(());
        }

        self.enforce_and_audit(msg, &verdict).await;
        Ok(())
    }

    async fn enforce_and_audit(&self, msg: &Message, verdict: &Verdict) {
        let chat_id = msg.chat.id;
        let punish = self.effective_punish_action(chat_id);

        if let Err(err) = self
            .bot
            .delete_message(&DeleteMessageParams::new(chat_id, msg.message_id))
            .await
        {
            warn!(chat_id, message_id = msg.message_id, error = %err, "delete spam message failed");
        }

        let mut action_taken = String::from("deleted");
        let mut reversal_action: Option<(&'static str, i64)> = None;

        if let Some(ref sc) = msg.sender_chat
            && sc.id != chat_id
        {
            reversal_action = Some(("unbanchat", sc.id));
            if punish == PunishAction::Ban
                && self
                    .bot
                    .ban_chat_sender_chat(&BanChatSenderChatParams::new(chat_id, sc.id))
                    .await
                    .is_ok()
            {
                action_taken = String::from("deleted + banned_sender_chat");
            }
        } else if let Some(ref from) = msg.from {
            match punish {
                PunishAction::Ban => {
                    self.store.reset_member(chat_id, from.id);
                    reversal_action = Some(("unban", from.id));
                    let params = BanChatMemberParams::new(chat_id, from.id).revoke_messages(true);
                    if self.bot.ban_chat_member(&params).await.is_ok() {
                        action_taken = String::from("deleted + banned");
                    }
                }
                PunishAction::Mute => {
                    self.store.reset_member(chat_id, from.id);
                    reversal_action = Some(("unmute", from.id));
                    let until = now_unix() + (self.cfg.mute_duration.as_secs() as i64);
                    let params =
                        RestrictChatMemberParams::new(chat_id, from.id, ChatPermissions::default())
                            .until_date(until);
                    if self.bot.restrict_chat_member(&params).await.is_ok() {
                        action_taken =
                            format!("deleted + muted({}s)", self.cfg.mute_duration.as_secs());
                    }
                }
                PunishAction::Delete => {
                    let eff = self.effective_group_policy(chat_id, None);
                    let threshold = eff.strike_mute_threshold;
                    if threshold > 0 {
                        let strikes = self.store.record_violation(chat_id, from.id);
                        if strikes >= threshold {
                            reversal_action = Some(("unmute", from.id));
                            let dur_label = format_compact_duration(eff.strike_mute_duration);
                            let until = now_unix() + (eff.strike_mute_duration.as_secs() as i64);
                            let params = RestrictChatMemberParams::new(
                                chat_id,
                                from.id,
                                ChatPermissions::default(),
                            )
                            .until_date(until);
                            if self.bot.restrict_chat_member(&params).await.is_ok() {
                                // Reset strike count to 0 so the next cycle after the 7-day mute
                                // expires also triggers cleanly on another `threshold` deletions.
                                self.store.clear_strikes(chat_id, from.id);
                                action_taken = format!(
                                    "deleted + strike_muted({strikes}/{threshold}, {dur_label})"
                                );
                            } else {
                                action_taken =
                                    format!("deleted (strike {strikes}/{threshold}, mute_failed)");
                            }
                        } else {
                            reversal_action = Some(("trust", from.id));
                            action_taken = format!("deleted (strike {strikes}/{threshold})");
                        }
                    } else {
                        self.store.reset_member(chat_id, from.id);
                        reversal_action = Some(("trust", from.id));
                    }
                }
            }
        }

        self.store
            .record_block(chat_id, msg.chat.title.as_deref(), verdict.rule);

        let Some(audit_chat_id) = self.effective_audit_chat_id(chat_id).await else {
            return;
        };

        let (card_html, markup) =
            self.build_audit_card(msg, verdict, &action_taken, reversal_action);
        if let Err(err) = self
            .send_html_message(audit_chat_id, None, card_html, true, markup)
            .await
        {
            warn!(audit_chat_id, error = %err, "send audit card failed");
        }
    }

    fn build_audit_card(
        &self,
        msg: &Message,
        verdict: &Verdict,
        action_taken: &str,
        reversal: Option<(&'static str, i64)>,
    ) -> (String, Option<InlineKeyboardMarkup>) {
        let lang = self.resolve_lang(Some(msg.chat.id), None);
        let b = lang.bot();

        let chat_label = msg
            .chat
            .title
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(escape_html)
            .unwrap_or_else(|| msg.chat.id.to_string());

        let sender_label = if let Some(ref sc) = msg.sender_chat
            && sc.id != msg.chat.id
        {
            let title = escape_html(sc.title.as_deref().unwrap_or("channel"));
            format!("Channel {title} (<code>{}</code>)", sc.id)
        } else if let Some(ref from) = msg.from {
            let mut full = from.first_name.clone();
            if let Some(ref last) = from.last_name
                && !last.is_empty()
            {
                full.push(' ');
                full.push_str(last);
            }
            let full_esc = escape_html(full.trim());
            if let Some(ref uname) = from.username
                && !uname.is_empty()
            {
                format!(
                    "{full_esc} (@{}, <code>{}</code>)",
                    escape_html(uname),
                    from.id
                )
            } else {
                format!("{full_esc} (<code>{}</code>)", from.id)
            }
        } else {
            b.unknown_sender.to_owned()
        };

        let snippet = crate::detector::summarize_message_snapshot(msg, b.non_text_placeholder);

        let mut html = format!("🛡 <b>{}</b>\n", b.audit_title);
        html.push_str(&format!(
            "• {}: <b>{chat_label}</b> (<code>{}</code>)\n",
            b.audit_group_label, msg.chat.id
        ));
        html.push_str(&format!("• {}: {sender_label}\n", b.audit_target_label));
        html.push_str(&format!(
            "• {}: <code>{}</code> ({})\n",
            b.audit_rule_label,
            escape_html(verdict.rule),
            escape_html(&verdict.reason)
        ));
        if !verdict.evidence.is_empty() {
            html.push_str(&format!(
                "• {}: <code>{}</code>\n",
                b.audit_evidence_label,
                escape_html(&verdict.evidence)
            ));
        }
        html.push_str(&format!(
            "• {}: <code>{}</code>\n",
            b.audit_action_label,
            escape_html(action_taken)
        ));
        html.push_str(&format!(
            "• {}: <pre>{}</pre>",
            b.audit_snapshot_label,
            escape_html(&snippet)
        ));

        let Some((rev_verb, target_id)) = reversal else {
            return (html, None);
        };

        let unban_cb = format!("vmb:{rev_verb}:{}:{target_id}", msg.chat.id);
        let keep_cb = format!("vmb:keep:{}:0", msg.chat.id);

        let btn_recover = InlineKeyboardButton {
            text: b.btn_recover.to_owned(),
            callback_data: Some(unban_cb),
            ..Default::default()
        };
        let btn_keep = InlineKeyboardButton {
            text: b.btn_keep.to_owned(),
            callback_data: Some(keep_cb),
            ..Default::default()
        };
        let kb = InlineKeyboardMarkup {
            inline_keyboard: vec![
                vec![btn_recover, btn_keep],
                vec![settings_shortcut_button(lang, msg.chat.id)],
            ],
            force_reply: None,
        };
        (html, Some(kb))
    }

    async fn handle_audit_callback(
        &self,
        upd: &IncomingUpdate,
        cb: &CallbackQuery,
    ) -> Result<(), tgbot_rs::Error> {
        let Some((action, target_chat_id, target_id)) = parse_audit_callback(cb) else {
            return Ok(());
        };

        let lang = self.resolve_lang(Some(target_chat_id), cb.from.language_code.as_deref());
        let b = lang.bot();

        let origin_msg = upd.effective_message();
        let expected_audit_chat = self.effective_audit_chat_id(target_chat_id).await;
        if let Some(msg) = origin_msg {
            if expected_audit_chat.is_some_and(|expected| msg.chat.id != expected) {
                self.answer_cb_alert(&cb.id, b.cb_chat_mismatch).await;
                return Ok(());
            }
            if let Some(ref markup) = msg.reply_markup
                && let Some(clicked) = cb.data.as_deref()
                && !markup_contains_callback(markup, clicked)
            {
                self.answer_cb_alert(&cb.id, b.cb_payload_invalid).await;
                return Ok(());
            }
        } else if expected_audit_chat.is_none() {
            self.answer_cb_alert(&cb.id, b.cb_audit_disabled).await;
            return Ok(());
        }

        if !self
            .can_restrict_in_group_live(target_chat_id, cb.from.id)
            .await
        {
            self.answer_cb_alert(&cb.id, b.cb_no_permission).await;
            return Ok(());
        }

        let operator = cb
            .from
            .username
            .as_deref()
            .filter(|u| !u.is_empty())
            .map(|u| format!("@{u}"))
            .unwrap_or_else(|| cb.from.first_name.clone());

        let status_suffix = match action {
            "unban" => {
                let params =
                    UnbanChatMemberParams::new(target_chat_id, target_id).only_if_banned(true);
                if let Err(err) = self.bot.unban_chat_member(&params).await {
                    warn!(chat_id = target_chat_id, user_id = target_id, error = %err, "unbanChatMember failed");
                    self.answer_cb_alert(&cb.id, b.cb_unban_failed).await;
                    return Ok(());
                }
                if let Err(err) = self
                    .store
                    .set_whitelisted(target_chat_id, target_id, true)
                    .await
                {
                    warn!(error = %err, "whitelist flush after unban failed");
                    self.answer_cb_alert(&cb.id, b.cb_flush_failed).await;
                    return Ok(());
                }
                self.store.record_unban(target_chat_id);
                lang.render_audit_resolution_suffix("unban", &escape_html(&operator))
            }
            "unmute" => {
                let params =
                    RestrictChatMemberParams::new(target_chat_id, target_id, unmuted_permissions());
                if let Err(err) = self.bot.restrict_chat_member(&params).await {
                    warn!(chat_id = target_chat_id, user_id = target_id, error = %err, "unmute restrictChatMember failed");
                    self.answer_cb_alert(&cb.id, b.cb_unmute_failed).await;
                    return Ok(());
                }
                if let Err(err) = self
                    .store
                    .set_whitelisted(target_chat_id, target_id, true)
                    .await
                {
                    warn!(error = %err, "whitelist flush after unmute failed");
                    self.answer_cb_alert(&cb.id, b.cb_flush_failed).await;
                    return Ok(());
                }
                self.store.record_unban(target_chat_id);
                lang.render_audit_resolution_suffix("unmute", &escape_html(&operator))
            }
            "trust" => {
                if let Err(err) = self
                    .store
                    .set_whitelisted(target_chat_id, target_id, true)
                    .await
                {
                    warn!(error = %err, "whitelist flush failed");
                    self.answer_cb_alert(&cb.id, b.cb_flush_failed).await;
                    return Ok(());
                }
                self.store.record_unban(target_chat_id);
                lang.render_audit_resolution_suffix("trust", &escape_html(&operator))
            }
            "unbanchat" => {
                let params = UnbanChatSenderChatParams::new(target_chat_id, target_id);
                if let Err(err) = self.bot.unban_chat_sender_chat(&params).await {
                    warn!(chat_id = target_chat_id, sender_chat_id = target_id, error = %err, "unbanChatSenderChat failed");
                    self.answer_cb_alert(&cb.id, b.cb_unbanchat_failed).await;
                    return Ok(());
                }
                if let Err(err) = self
                    .store
                    .allow_sender_chat(target_chat_id, target_id)
                    .await
                {
                    warn!(error = %err, "allow_sender_chat flush failed");
                    self.answer_cb_alert(&cb.id, b.cb_flush_failed).await;
                    return Ok(());
                }
                self.store.record_unban(target_chat_id);
                lang.render_audit_resolution_suffix("unbanchat", &escape_html(&operator))
            }
            "keep" => lang.render_audit_resolution_suffix("keep", &escape_html(&operator)),
            _ => return Ok(()),
        };

        if let Some(msg) = origin_msg {
            let base_text = escape_html(msg.text.as_deref().unwrap_or(""));
            let edit_params = EditMessageTextParams::new()
                .chat_id(msg.chat.id)
                .message_id(msg.message_id)
                .text(format!("{base_text}{status_suffix}"))
                .parse_mode("HTML")
                .link_preview_options(LinkPreviewOptions {
                    is_disabled: Some(true),
                    ..Default::default()
                })
                .reply_markup(InlineKeyboardMarkup {
                    inline_keyboard: Vec::new(),
                    force_reply: None,
                });
            let _: Result<Box<serde_json::Value>, _> =
                call_stack_safe(&self.bot, "editMessageText", &edit_params).await;
        }

        let _ = self
            .bot
            .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id).text(b.cb_applied_toast))
            .await;
        Ok(())
    }

    async fn build_group_settings_view(
        &self,
        chat_id: i64,
        user_lang: Option<&str>,
        viewer_dm_id: i64,
    ) -> (String, InlineKeyboardMarkup) {
        let ui_lang = self.resolve_lang(Some(chat_id), user_lang);
        let eff = self.effective_group_policy(chat_id, user_lang);
        let mut title = self.store.chat_title(chat_id);
        if title.is_none()
            && let Ok(full) = call_stack_safe::<_, ChatFullInfo>(
                &self.bot,
                "getChat",
                &GetChatParams::new(chat_id),
            )
            .await
            && let Some(t) = full.title.as_deref().filter(|s| !s.trim().is_empty())
        {
            self.store.register_chat(chat_id, Some(t));
            title = Some(t.to_owned());
        }
        let rule_counts = self.store.count_effective_custom_rules(chat_id);
        render_group_settings_panel(
            ui_lang,
            chat_id,
            title.as_deref(),
            &eff,
            rule_counts,
            viewer_dm_id,
        )
    }

    async fn list_manageable_groups(&self, user_id: i64) -> Vec<(i64, String)> {
        let all = self.store.known_groups();
        if self.cfg.owner_ids.contains(&user_id) {
            return all;
        }
        let mut out = Vec::new();
        for (cid, title) in all {
            if self.can_restrict_in_group_live(cid, user_id).await {
                out.push((cid, title));
            }
        }
        out
    }

    async fn handle_settings_command(
        &self,
        upd: &IncomingUpdate,
        args: &str,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        let Some(ref from) = msg.from else {
            return Ok(());
        };
        let user_lang = from.language_code.as_deref();

        if msg.chat.r#type != "private" {
            if !self.can_restrict_in_group_live(msg.chat.id, from.id).await {
                return Ok(());
            }
            self.store
                .register_chat(msg.chat.id, msg.chat.title.as_deref());
            let _ = self
                .bot
                .delete_message(&DeleteMessageParams::new(msg.chat.id, msg.message_id))
                .await;

            let lang = self.resolve_lang(Some(msg.chat.id), user_lang);
            let bot_uname = self
                .bot_identity()
                .await
                .and_then(|u| u.username.as_deref());
            let (hint_text, markup) = render_group_redirect_hint(lang, msg.chat.id, bot_uname);
            if markup.is_none() {
                let (dm_html, dm_kb) = self
                    .build_group_settings_view(msg.chat.id, user_lang, from.id)
                    .await;
                let _ = self
                    .send_html_message(from.id, None, dm_html, true, Some(dm_kb))
                    .await;
            }

            if let Ok(sent_msg) = self
                .send_html_with_reply_markup(
                    msg.chat.id,
                    msg.message_thread_id,
                    hint_text,
                    true,
                    markup.map(ReplyMarkup::InlineKeyboardMarkup),
                )
                .await
            {
                let bot_clone = self.bot.clone();
                let cid = msg.chat.id;
                let mid = sent_msg.message_id;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(12)).await;
                    let _ = bot_clone
                        .delete_message(&DeleteMessageParams::new(cid, mid))
                        .await;
                });
            }
            return Ok(());
        }

        let trimmed = args.trim();
        if !trimmed.is_empty()
            && let Ok(target_cid) = trimmed.parse::<i64>()
            && target_cid < 0
        {
            let lang = self.resolve_lang(Some(target_cid), user_lang);
            if !self.can_restrict_in_group_live(target_cid, from.id).await {
                return self
                    .send_html_message(
                        msg.chat.id,
                        None,
                        lang.bot().cb_no_permission.to_owned(),
                        true,
                        None,
                    )
                    .await;
            }
            let (html, kb) = self
                .build_group_settings_view(target_cid, user_lang, msg.chat.id)
                .await;
            return self
                .send_html_message(msg.chat.id, None, html, true, Some(kb))
                .await;
        }

        let lang = self.resolve_lang(None, user_lang);
        let groups = self.list_manageable_groups(from.id).await;
        let (html, kb) = render_group_picker(lang, &groups, 0);
        self.send_html_message(msg.chat.id, None, html, true, Some(kb))
            .await
    }

    async fn handle_force_reply_rule_input(
        &self,
        msg: &Message,
        target_cid: i64,
        kind: crate::store::CustomRuleKind,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(ref from) = msg.from else {
            return Ok(());
        };
        let user_lang = from.language_code.as_deref();
        let lang = self.resolve_lang(Some(target_cid), user_lang);

        if !self.can_restrict_in_group_live(target_cid, from.id).await {
            return self
                .send_html_message(
                    msg.chat.id,
                    None,
                    lang.bot().cb_no_permission.to_owned(),
                    true,
                    None,
                )
                .await;
        }

        let raw_text = msg.text.as_deref().unwrap_or("").trim();
        let mut added = 0usize;
        let mut rejected = 0usize;
        for token in raw_text.split(['\n', ',', '，', ';', '；']) {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            match self
                .store
                .add_custom_rule(target_cid, kind, t, "menu", from.id)
                .await
            {
                Ok(_) => added += 1,
                Err(_) => rejected += 1,
            }
        }

        let rules = self.store.list_custom_rules(target_cid);
        let (_, global_cnt) = self.store.count_effective_custom_rules(target_cid);
        let title = self.store.chat_title(target_cid);
        let (panel_html, kb) =
            render_group_rules_panel(lang, target_cid, title.as_deref(), &rules, global_cnt, 0);
        let banner = if lang == Lang::Zh {
            if rejected == 0 {
                format!("✅ 已成功写入 <b>{added}</b> 条规则。\n\n")
            } else {
                format!("✅ 已写入 <b>{added}</b> 条规则（跳过 {rejected} 条无效过短项）。\n\n")
            }
        } else if rejected == 0 {
            format!("✅ Saved <b>{added}</b> rule(s).\n\n")
        } else {
            format!("✅ Saved <b>{added}</b> rule(s) ({rejected} invalid skipped).\n\n")
        };

        self.send_html_message(
            msg.chat.id,
            None,
            format!("{banner}{panel_html}"),
            true,
            Some(kb),
        )
        .await
    }

    async fn handle_spam_command(
        &self,
        upd: &IncomingUpdate,
        args: &str,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(msg) = upd.effective_message() else {
            return Ok(());
        };
        if !matches!(msg.chat.r#type.as_str(), "group" | "supergroup") {
            return Ok(());
        }
        let Some(ref from) = msg.from else {
            return Ok(());
        };
        let chat_id = msg.chat.id;
        if !self.can_restrict_in_group_live(chat_id, from.id).await {
            return Ok(());
        }

        self.store.register_chat(chat_id, msg.chat.title.as_deref());
        // Always delete the admin's `/spam` command message silently to keep chat clean.
        let _ = self
            .bot
            .delete_message(&DeleteMessageParams::new(chat_id, msg.message_id))
            .await;

        let lang = self.resolve_lang(Some(chat_id), from.language_code.as_deref());
        let Some(ref reply) = msg.reply_to_message else {
            let hint = if lang == Lang::Zh {
                "💡 请在群内直接 <b>Reply（回复）</b> 需要举报的广告消息发送 <code>/spam</code>（可附带自定义违禁词，如 <code>/spam 专车代收</code>）。"
            } else {
                "💡 Reply directly to an offending group message with <code>/spam</code> (optionally <code>/spam keyword</code>)."
            };
            let _ = self
                .send_html_message(from.id, None, hint.to_owned(), true, None)
                .await;
            return Ok(());
        };

        let meta = self.resolve_chat_meta(chat_id).await;
        let bot_me = self.bot_identity().await;
        let bot_id = bot_me.map(|u| u.id);

        // Safety lock: never ban linked channel, group admins, global owners, or self!
        let (target_id, target_is_sc, target_label) = if let Some(ref sc) = reply.sender_chat
            && sc.id != chat_id
        {
            if Some(sc.id) == meta.linked_chat_id {
                return Ok(());
            }
            let t = escape_html(sc.title.as_deref().unwrap_or("channel"));
            (sc.id, true, format!("Channel {t} (<code>{}</code>)", sc.id))
        } else if let Some(ref rfrom) = reply.from {
            if Some(rfrom.id) == bot_id
                || meta.admins.contains(&rfrom.id)
                || self.cfg.owner_ids.contains(&rfrom.id)
                || self.is_operator_or_group_admin(chat_id, rfrom.id).await
            {
                return Ok(());
            }
            let mut full = rfrom.first_name.clone();
            if let Some(ref last) = rfrom.last_name
                && !last.is_empty()
            {
                full.push(' ');
                full.push_str(last);
            }
            let full_esc = escape_html(full.trim());
            let label = match rfrom.username.as_deref() {
                Some(u) if !u.is_empty() => {
                    format!(
                        "{full_esc} (@{}, <code>{}</code>)",
                        escape_html(u),
                        rfrom.id
                    )
                }
                _ => format!("{full_esc} (<code>{}</code>)", rfrom.id),
            };
            (rfrom.id, false, label)
        } else {
            return Ok(());
        };

        // 1) Delete offending message silently
        let _ = self
            .bot
            .delete_message(&DeleteMessageParams::new(chat_id, reply.message_id))
            .await;

        // 2) Permanent ban (`revoke_messages = true`) overriding `delete` observation mode
        let mut action_taken = String::from("deleted");
        if target_is_sc {
            if self
                .bot
                .ban_chat_sender_chat(&BanChatSenderChatParams::new(chat_id, target_id))
                .await
                .is_ok()
            {
                action_taken = String::from("deleted + banned_sender_chat");
            }
        } else {
            self.store.reset_member(chat_id, target_id);
            let ban_p = BanChatMemberParams::new(chat_id, target_id).revoke_messages(true);
            if self.bot.ban_chat_member(&ban_p).await.is_ok() {
                action_taken = String::from("deleted + banned (revoke_messages)");
            }
        }

        self.store
            .record_block(chat_id, msg.chat.title.as_deref(), RULE_MANUAL_SPAM);

        // 3) Extract anti-poisoning candidates & push DM feedback card
        let mut excluded_handles = meta.admin_usernames.clone();
        if let Some(me_uname) = bot_me.and_then(|u| u.username.as_deref()) {
            excluded_handles.insert(me_uname.to_ascii_lowercase());
        }
        let compiled = self.store.compiled_rules(chat_id);
        let items = extract_spam_candidates(reply, args, &excluded_handles, &compiled);

        let (batch_id, saved_cands) = match self
            .store
            .create_report_batch(chat_id, target_id, target_is_sc, from.id, items)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                warn!(error = %err, "persist /spam report batch failed");
                return Ok(());
            }
        };

        let recipient_id = self
            .effective_audit_chat_id(chat_id)
            .await
            .unwrap_or(from.id);
        let show_global =
            self.cfg.owner_ids.contains(&from.id) || self.cfg.owner_ids.contains(&recipient_id);
        let operator_label = from
            .username
            .as_deref()
            .filter(|u| !u.is_empty())
            .map(|u| format!("@{u}"))
            .unwrap_or_else(|| from.first_name.clone());
        let snapshot =
            crate::detector::summarize_message_snapshot(reply, lang.bot().non_text_placeholder);

        let (card_html, kb) = render_spam_report_card(
            lang,
            chat_id,
            msg.chat.title.as_deref(),
            &target_label,
            &operator_label,
            &action_taken,
            &snapshot,
            batch_id,
            &saved_cands,
            show_global,
        );

        if self
            .send_html_message(
                recipient_id,
                None,
                card_html.clone(),
                true,
                Some(kb.clone()),
            )
            .await
            .is_err()
            && recipient_id != from.id
        {
            let _ = self
                .send_html_message(from.id, None, card_html, true, Some(kb))
                .await;
        }
        Ok(())
    }

    async fn handle_settings_callback(
        &self,
        upd: &IncomingUpdate,
        cb: &CallbackQuery,
    ) -> Result<(), tgbot_rs::Error> {
        let Some(data) = cb.data.as_deref() else {
            return Ok(());
        };
        let Some(action) = parse_vms_callback(data) else {
            return Ok(());
        };

        let origin_msg = upd.effective_message();
        let user_lang = cb.from.language_code.as_deref();
        if let Some(msg) = origin_msg
            && let Some(ref markup) = msg.reply_markup
            && !markup_contains_callback(markup, data)
        {
            let lang = self.resolve_lang(None, user_lang);
            self.answer_cb_alert(&cb.id, lang.bot().cb_payload_invalid)
                .await;
            return Ok(());
        }

        let viewer_chat_id = origin_msg.map(|m| m.chat.id).unwrap_or(cb.from.id);

        match action {
            VmsAction::ListGroups { page } => {
                let lang = self.resolve_lang(None, user_lang);
                let groups = self.list_manageable_groups(cb.from.id).await;
                let (html, kb) = render_group_picker(lang, &groups, page);
                self.edit_or_send_panel(origin_msg, viewer_chat_id, html, kb)
                    .await;
                let _ = self
                    .bot
                    .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id))
                    .await;
            }
            VmsAction::OpenGroup { chat_id } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                let (html, kb) = self
                    .build_group_settings_view(chat_id, user_lang, viewer_chat_id)
                    .await;
                let is_audit_card = origin_msg
                    .and_then(|m| m.reply_markup.as_ref())
                    .is_some_and(|mk| {
                        mk.inline_keyboard.iter().flatten().any(|b| {
                            b.callback_data
                                .as_deref()
                                .is_some_and(|d| d.starts_with("vmb:"))
                                || b.callback_data
                                    .as_deref()
                                    .is_some_and(|d| d.starts_with("vms:undo:"))
                        })
                    });
                if is_audit_card {
                    let _ = self
                        .send_html_message(viewer_chat_id, None, html, true, Some(kb))
                        .await;
                } else {
                    self.edit_or_send_panel(origin_msg, viewer_chat_id, html, kb)
                        .await;
                }
                let _ = self
                    .bot
                    .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id))
                    .await;
            }
            VmsAction::ApplyPreset { chat_id, preset } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                if let Err(err) = self
                    .store
                    .update_chat_policy(chat_id, |p| match preset {
                        Some(pr) => p.apply_preset(pr),
                        None => p.reset_moderation_overrides(),
                    })
                    .await
                {
                    warn!(error = %err, "apply preset failed");
                    self.answer_cb_alert(&cb.id, lang.bot().cb_flush_failed)
                        .await;
                    return Ok(());
                }
                let (html, kb) = self
                    .build_group_settings_view(chat_id, user_lang, viewer_chat_id)
                    .await;
                self.edit_or_send_panel(origin_msg, viewer_chat_id, html, kb)
                    .await;
                let _ = self
                    .bot
                    .answer_callback_query(
                        &AnswerCallbackQueryParams::new(&cb.id).text(lang.bot().cb_applied_toast),
                    )
                    .await;
            }
            VmsAction::CycleField { chat_id, field } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                if let Err(err) = self
                    .store
                    .update_chat_policy(chat_id, |p| field.apply(p))
                    .await
                {
                    warn!(error = %err, "cycle policy field failed");
                    self.answer_cb_alert(&cb.id, lang.bot().cb_flush_failed)
                        .await;
                    return Ok(());
                }
                let (html, kb) = self
                    .build_group_settings_view(chat_id, user_lang, viewer_chat_id)
                    .await;
                self.edit_or_send_panel(origin_msg, viewer_chat_id, html, kb)
                    .await;
                let _ = self
                    .bot
                    .answer_callback_query(
                        &AnswerCallbackQueryParams::new(&cb.id).text(lang.bot().cb_applied_toast),
                    )
                    .await;
            }
            VmsAction::ToggleField { chat_id, field } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                let cfg_snap = self.cfg.clone();
                if let Err(err) = self
                    .store
                    .update_chat_policy(chat_id, |p| field.apply(p, &cfg_snap, viewer_chat_id))
                    .await
                {
                    warn!(error = %err, "toggle policy field failed");
                    self.answer_cb_alert(&cb.id, lang.bot().cb_flush_failed)
                        .await;
                    return Ok(());
                }
                let (html, kb) = self
                    .build_group_settings_view(chat_id, user_lang, viewer_chat_id)
                    .await;
                self.edit_or_send_panel(origin_msg, viewer_chat_id, html, kb)
                    .await;
                let _ = self
                    .bot
                    .answer_callback_query(
                        &AnswerCallbackQueryParams::new(&cb.id).text(lang.bot().cb_applied_toast),
                    )
                    .await;
            }
            VmsAction::OpenRules { chat_id, page } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                let rules = self.store.list_custom_rules(chat_id);
                let (_, global_cnt) = self.store.count_effective_custom_rules(chat_id);
                let title = self.store.chat_title(chat_id);
                let (html, kb) = render_group_rules_panel(
                    lang,
                    chat_id,
                    title.as_deref(),
                    &rules,
                    global_cnt,
                    page,
                );
                self.edit_or_send_panel(origin_msg, viewer_chat_id, html, kb)
                    .await;
                let _ = self
                    .bot
                    .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id))
                    .await;
            }
            VmsAction::RemoveRule { chat_id, rule_id } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                let _ = self.store.remove_custom_rule(chat_id, rule_id).await;
                let rules = self.store.list_custom_rules(chat_id);
                let (_, global_cnt) = self.store.count_effective_custom_rules(chat_id);
                let title = self.store.chat_title(chat_id);
                let (html, kb) = render_group_rules_panel(
                    lang,
                    chat_id,
                    title.as_deref(),
                    &rules,
                    global_cnt,
                    0,
                );
                self.edit_or_send_panel(origin_msg, viewer_chat_id, html, kb)
                    .await;
                let _ = self
                    .bot
                    .answer_callback_query(
                        &AnswerCallbackQueryParams::new(&cb.id).text(lang.bot().cb_applied_toast),
                    )
                    .await;
            }
            VmsAction::PromptAddRule { chat_id, kind } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                let title = self.store.chat_title(chat_id);
                let (html, fr) = render_force_reply_prompt(lang, chat_id, title.as_deref(), kind);
                let _ = self
                    .send_html_with_reply_markup(
                        viewer_chat_id,
                        None,
                        html,
                        true,
                        Some(ReplyMarkup::ForceReply(fr)),
                    )
                    .await;
                let _ = self
                    .bot
                    .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id))
                    .await;
            }
            VmsAction::ApplyCandidate {
                chat_id,
                candidate_id,
            } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                let Ok(cands) = self
                    .store
                    .apply_report_candidate(chat_id, candidate_id, cb.from.id)
                    .await
                else {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_flush_failed)
                        .await;
                    return Ok(());
                };
                if let Some(first) = cands.first()
                    && let Some(msg) = origin_msg
                {
                    let show_global = self.cfg.owner_ids.contains(&cb.from.id);
                    let kb = render_spam_report_buttons(
                        lang,
                        chat_id,
                        first.batch_id,
                        &cands,
                        show_global,
                    );
                    let _: Result<serde_json::Value, _> = self
                        .bot
                        .call(
                            "editMessageReplyMarkup",
                            &serde_json::json!({
                                "chat_id": msg.chat.id,
                                "message_id": msg.message_id,
                                "reply_markup": kb
                            }),
                        )
                        .await;
                }
                let toast = if lang == Lang::Zh {
                    "✅ 已加入本群黑名单并实时生效"
                } else {
                    "✅ Added to group blacklist"
                };
                let _ = self
                    .bot
                    .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id).text(toast))
                    .await;
            }
            VmsAction::PromoteGlobal { chat_id, batch_id } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                if !self.cfg.owner_ids.contains(&cb.from.id) {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_no_permission)
                        .await;
                    return Ok(());
                }
                let Ok(cands) = self
                    .store
                    .promote_batch_to_global(chat_id, batch_id, cb.from.id)
                    .await
                else {
                    self.answer_cb_alert(&cb.id, lang.bot().cb_flush_failed)
                        .await;
                    return Ok(());
                };
                if let Some(msg) = origin_msg {
                    let kb = render_spam_report_buttons(lang, chat_id, batch_id, &cands, true);
                    let _: Result<serde_json::Value, _> = self
                        .bot
                        .call(
                            "editMessageReplyMarkup",
                            &serde_json::json!({
                                "chat_id": msg.chat.id,
                                "message_id": msg.message_id,
                                "reply_markup": kb
                            }),
                        )
                        .await;
                }
                let toast = if lang == Lang::Zh {
                    "🌐 已同步至全局跨群联防黑库"
                } else {
                    "🌐 Synced to global cross-group blacklist"
                };
                let _ = self
                    .bot
                    .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id).text(toast))
                    .await;
            }
            VmsAction::UndoSpamBatch { chat_id, batch_id } => {
                let lang = self.resolve_lang(Some(chat_id), user_lang);
                let b = lang.bot();
                if !self.can_restrict_in_group_live(chat_id, cb.from.id).await {
                    self.answer_cb_alert(&cb.id, b.cb_no_permission).await;
                    return Ok(());
                }

                let Ok(Some((target_id, is_sc))) = self
                    .store
                    .lookup_report_batch_target(chat_id, batch_id)
                    .await
                else {
                    self.answer_cb_alert(&cb.id, b.cb_payload_invalid).await;
                    return Ok(());
                };

                if is_sc {
                    let params = UnbanChatSenderChatParams::new(chat_id, target_id);
                    if self.bot.unban_chat_sender_chat(&params).await.is_err() {
                        self.answer_cb_alert(&cb.id, b.cb_unbanchat_failed).await;
                        return Ok(());
                    }
                    let _ = self.store.allow_sender_chat(chat_id, target_id).await;
                } else {
                    let params =
                        UnbanChatMemberParams::new(chat_id, target_id).only_if_banned(true);
                    if self.bot.unban_chat_member(&params).await.is_err() {
                        self.answer_cb_alert(&cb.id, b.cb_unban_failed).await;
                        return Ok(());
                    }
                    let _ = self.store.set_whitelisted(chat_id, target_id, true).await;
                }

                let removed_cnt = self
                    .store
                    .rollback_report_batch(chat_id, batch_id)
                    .await
                    .ok()
                    .flatten()
                    .map(|o| o.removed_rules)
                    .unwrap_or(0);
                self.store.record_unban(chat_id);

                if let Some(msg) = origin_msg {
                    let base_text = escape_html(msg.text.as_deref().unwrap_or(""));
                    let suffix = if lang == Lang::Zh {
                        format!(
                            "\n\n↩️ <b>已撤销封禁并加入白名单</b>（同时回滚 {removed_cnt} 条关联黑名单规则）"
                        )
                    } else {
                        format!(
                            "\n\n↩️ <b>Unbanned & whitelisted</b> (rolled back {removed_cnt} rule(s))"
                        )
                    };
                    let edit_params = EditMessageTextParams::new()
                        .chat_id(msg.chat.id)
                        .message_id(msg.message_id)
                        .text(format!("{base_text}{suffix}"))
                        .parse_mode("HTML")
                        .link_preview_options(LinkPreviewOptions {
                            is_disabled: Some(true),
                            ..Default::default()
                        })
                        .reply_markup(InlineKeyboardMarkup {
                            inline_keyboard: Vec::new(),
                            force_reply: None,
                        });
                    let _: Result<Box<serde_json::Value>, _> =
                        call_stack_safe(&self.bot, "editMessageText", &edit_params).await;
                }

                let _ = self
                    .bot
                    .answer_callback_query(
                        &AnswerCallbackQueryParams::new(&cb.id).text(b.cb_applied_toast),
                    )
                    .await;
            }
        }
        Ok(())
    }

    async fn edit_or_send_panel(
        &self,
        origin_msg: Option<&Message>,
        fallback_chat_id: i64,
        html: String,
        kb: InlineKeyboardMarkup,
    ) {
        if let Some(msg) = origin_msg {
            let edit_params = EditMessageTextParams::new()
                .chat_id(msg.chat.id)
                .message_id(msg.message_id)
                .text(html.clone())
                .parse_mode("HTML")
                .link_preview_options(LinkPreviewOptions {
                    is_disabled: Some(true),
                    ..Default::default()
                })
                .reply_markup(kb.clone());
            let res: Result<Box<serde_json::Value>, _> =
                call_stack_safe(&self.bot, "editMessageText", &edit_params).await;
            if res.is_ok() {
                return;
            }
        }
        let _ = self
            .send_html_message(fallback_chat_id, None, html, true, Some(kb))
            .await;
    }

    async fn answer_cb_alert(&self, callback_id: &str, message: &str) {
        let _ = self
            .bot
            .answer_callback_query(
                &AnswerCallbackQueryParams::new(callback_id)
                    .text(message)
                    .show_alert(true),
            )
            .await;
    }

    async fn is_operator_or_group_admin(&self, chat_id: i64, user_id: i64) -> bool {
        if self.cfg.owner_ids.contains(&user_id) {
            return true;
        }
        let meta = self.resolve_chat_meta(chat_id).await;
        if meta.admins.contains(&user_id) {
            return true;
        }
        self.bot
            .call::<_, RawChatMember>("getChatMember", &GetChatMemberParams::new(chat_id, user_id))
            .await
            .is_ok_and(|m| m.is_admin_or_owner())
    }

    async fn can_restrict_in_group_live(&self, chat_id: i64, user_id: i64) -> bool {
        if self.cfg.owner_ids.contains(&user_id) {
            return true;
        }
        self.bot
            .call::<_, RawChatMember>("getChatMember", &GetChatMemberParams::new(chat_id, user_id))
            .await
            .is_ok_and(|m| m.can_restrict_or_owner())
    }

    async fn resolve_chat_meta(&self, chat_id: i64) -> CachedChatMeta {
        let now = Instant::now();
        if let Ok(guard) = self.chat_meta.read()
            && let Some(cached) = guard.get(&chat_id)
            && cached.expires_at.is_some_and(|exp| now < exp)
        {
            return cached.clone();
        }

        let mut meta = CachedChatMeta::default();
        if let Ok(full) =
            call_stack_safe::<_, ChatFullInfo>(&self.bot, "getChat", &GetChatParams::new(chat_id))
                .await
        {
            meta.linked_chat_id = full.linked_chat_id;
            meta.complete = true;
        }

        if let Ok(admins) = self
            .bot
            .call::<_, Vec<RawChatMember>>(
                "getChatAdministrators",
                &GetChatAdministratorsParams::new(chat_id),
            )
            .await
        {
            for member in admins {
                if member.is_admin_or_owner() {
                    meta.admins.insert(member.user.id);
                    if let Some(ref uname) = member.user.username
                        && !uname.trim().is_empty()
                    {
                        meta.admin_usernames
                            .insert(uname.trim().to_ascii_lowercase());
                    }
                }
            }
        }

        if meta.complete {
            meta.expires_at = Some(now + CHAT_META_CACHE_TTL);
            if let Ok(mut guard) = self.chat_meta.write() {
                guard.insert(chat_id, meta.clone());
            }
        }
        meta
    }
}

impl UpdateProcessor for GuardService {
    fn process_update<'a>(
        &'a self,
        upd: IncomingUpdate,
    ) -> Pin<Box<dyn Future<Output = Result<(), tgbot_rs::Error>> + Send + 'a>> {
        Box::pin(self.handle_update(upd))
    }
}

impl ProfileInspector for GuardService {
    fn check_cas<'a>(
        &'a self,
        user_id: i64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let Some(ref cas) = self.cas else {
                return Ok(false);
            };
            cas.is_banned(user_id).await
        })
    }

    fn fetch_user_profile<'a>(
        &'a self,
        user_id: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Box<ChatFullInfo>, String>> + Send + 'a>> {
        Box::pin(async move {
            let now = Instant::now();
            if let Ok(guard) = self.user_profiles.read()
                && let Some(cached) = guard.get(&user_id)
                && now < cached.expires_at
            {
                return Ok(Box::new((*cached.info).clone()));
            }

            let info: Box<ChatFullInfo> =
                call_stack_safe(&self.bot, "getChat", &GetChatParams::new(user_id))
                    .await
                    .map_err(|e| e.to_string())?;
            let arc_info: Arc<ChatFullInfo> = Arc::from(info);

            if let Ok(mut guard) = self.user_profiles.write() {
                if guard.len() >= MAX_PROFILE_CACHE_SIZE {
                    guard.retain(|_, v| now < v.expires_at);
                    if guard.len() >= MAX_PROFILE_CACHE_SIZE {
                        guard.clear();
                    }
                }
                guard.insert(
                    user_id,
                    CachedProfile {
                        info: arc_info.clone(),
                        expires_at: now + USER_PROFILE_CACHE_TTL,
                    },
                );
            }

            Ok(Box::new((*arc_info).clone()))
        })
    }

    fn fetch_sticker_set_title<'a>(
        &'a self,
        set_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        let key = set_name.trim().to_owned();
        Box::pin(async move {
            if key.is_empty() {
                return Err("empty sticker set name".to_owned());
            }
            let now = Instant::now();
            if let Ok(guard) = self.sticker_sets.read()
                && let Some(cached) = guard.get(&key)
                && now < cached.expires_at
            {
                return Ok(cached.title.clone());
            }

            let set: Box<StickerSet> =
                call_stack_safe(&self.bot, "getStickerSet", &GetStickerSetParams::new(&key))
                    .await
                    .map_err(|e| e.to_string())?;
            let title = set.title.clone();

            if let Ok(mut guard) = self.sticker_sets.write() {
                if guard.len() >= MAX_STICKER_CACHE_SIZE {
                    guard.retain(|_, v| now < v.expires_at);
                    if guard.len() >= MAX_STICKER_CACHE_SIZE {
                        guard.clear();
                    }
                }
                guard.insert(
                    key,
                    CachedStickerSet {
                        title: title.clone(),
                        expires_at: now + STICKER_SET_CACHE_TTL,
                    },
                );
            }

            Ok(title)
        })
    }
}

fn parse_audit_callback(cb: &CallbackQuery) -> Option<(&str, i64, i64)> {
    let data = cb.data.as_deref()?;
    let mut parts = data.split(':');
    if parts.next()? != "vmb" {
        return None;
    }
    let action = parts.next()?;
    if !matches!(action, "unban" | "unmute" | "trust" | "unbanchat" | "keep") {
        return None;
    }
    let chat_id = parts.next()?.parse::<i64>().ok()?;
    let target_id = parts.next()?.parse::<i64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((action, chat_id, target_id))
}

fn markup_contains_callback(markup: &InlineKeyboardMarkup, target: &str) -> bool {
    markup
        .inline_keyboard
        .iter()
        .flatten()
        .any(|btn| btn.callback_data.as_deref() == Some(target))
}

fn unmuted_permissions() -> ChatPermissions {
    ChatPermissions {
        can_send_messages: Some(true),
        can_send_audios: Some(true),
        can_send_documents: Some(true),
        can_send_photos: Some(true),
        can_send_videos: Some(true),
        can_send_video_notes: Some(true),
        can_send_voice_notes: Some(true),
        can_send_polls: Some(true),
        can_send_other_messages: Some(true),
        can_add_web_page_previews: Some(true),
        can_react_to_messages: Some(true),
        ..Default::default()
    }
}

fn is_join_or_leave_service_message(msg: &Message) -> bool {
    is_pure_service_event(msg)
        && (msg.new_chat_members.as_ref().is_some_and(|v| !v.is_empty())
            || msg.left_chat_member.is_some())
}

fn is_pure_service_event(msg: &Message) -> bool {
    let has_content = msg.text.as_deref().is_some_and(|s| !s.is_empty())
        || msg.caption.as_deref().is_some_and(|s| !s.is_empty())
        || msg.external_reply.is_some()
        || msg.story.is_some()
        || msg.reply_to_story.is_some()
        || msg.photo.as_ref().is_some_and(|p| !p.is_empty())
        || msg.video.is_some()
        || msg.document.is_some()
        || msg.animation.is_some()
        || msg.sticker.is_some()
        || msg.audio.is_some()
        || msg.voice.is_some()
        || msg.contact.is_some()
        || msg.poll.is_some()
        || msg.venue.is_some()
        || msg.location.is_some()
        || msg.game.is_some()
        || msg.dice.is_some()
        || msg.via_bot.is_some()
        || msg.reply_markup.is_some()
        || msg.video_note.is_some()
        || msg.live_photo.is_some()
        || msg.paid_media.is_some();

    if has_content {
        return false;
    }

    msg.new_chat_members.as_ref().is_some_and(|v| !v.is_empty())
        || msg.left_chat_member.is_some()
        || msg.new_chat_title.as_deref().is_some_and(|s| !s.is_empty())
        || msg.new_chat_photo.as_ref().is_some_and(|v| !v.is_empty())
        || msg.delete_chat_photo == Some(true)
        || msg.group_chat_created == Some(true)
        || msg.supergroup_chat_created == Some(true)
        || msg.channel_chat_created == Some(true)
        || msg.pinned_message.is_some()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use tgbot_rs::transport::HttpTransport;

    use crate::runtime::decode_update_value;
    use crate::runtime::testkit::FakeTelegramServer;

    use super::*;

    fn minimal_chat_full_info(
        id: i64,
        chat_type: &str,
        linked_chat_id: Option<i64>,
    ) -> serde_json::Value {
        let mut obj = serde_json::json!({
            "id": id,
            "type": chat_type,
            "accent_color_id": 0,
            "max_reaction_count": 1,
            "accepted_gift_types": {
                "unlimited_gifts": false,
                "limited_gifts": false,
                "unique_gifts": false,
                "premium_subscription": false,
                "gifts_from_channels": false
            }
        });
        if let Some(lid) = linked_chat_id {
            obj["linked_chat_id"] = serde_json::json!(lid);
        }
        obj
    }

    async fn setup_test_bot(
        group_id: i64,
        linked_channel_id: Option<i64>,
    ) -> (FakeTelegramServer, Bot) {
        let srv = FakeTelegramServer::start().await;
        srv.on_method("getMe", |_| {
            serde_json::json!({
                "id": 999000,
                "is_bot": true,
                "first_name": "vmbot-rs"
            })
        });
        srv.on_method("getChat", move |body| {
            let cid = body["chat_id"].as_i64().unwrap_or(0);
            if cid == group_id {
                minimal_chat_full_info(group_id, "supergroup", linked_channel_id)
            } else {
                minimal_chat_full_info(cid, "private", None)
            }
        });
        srv.on_method("getChatAdministrators", |_| {
            serde_json::json!([
                {
                    "status": "creator",
                    "user": { "id": 1000, "is_bot": false, "first_name": "GroupOwner" },
                    "is_anonymous": false
                }
            ])
        });
        srv.on_method("deleteMessage", |_| serde_json::json!(true));
        srv.on_method("banChatMember", |_| serde_json::json!(true));
        srv.on_method("banChatSenderChat", |_| serde_json::json!(true));
        srv.on_method("restrictChatMember", |_| serde_json::json!(true));
        srv.on_method("sendMessage", |body| {
            serde_json::json!({
                "message_id": 700,
                "date": 1765000000,
                "chat": { "id": body["chat_id"], "type": "private" },
                "text": body["text"]
            })
        });
        srv.on_method("editMessageText", |_| serde_json::json!(true));
        srv.on_method("answerCallbackQuery", |_| serde_json::json!(true));

        let http = HttpTransport::with_endpoint(srv.base_url(), "123:TEST");
        let bot = Bot::with_transport("123:TEST", Arc::new(http));
        (srv, bot)
    }

    #[tokio::test]
    async fn e2e_exempts_linked_channel_and_fails_open_on_meta_error_while_banning_external_ads() {
        let group_id = -100555;
        let linked_id = -100777;
        let rogue_channel_id = -100888;
        let (srv, bot) = setup_test_bot(group_id, Some(linked_id)).await;

        // First `getChat` fails -> must skip enforcement conservatively!
        srv.enqueue_api_error("getChat", 502, "Bad Gateway");

        let mut cfg = Config {
            bot_token: "123:TEST".into(),
            audit_chat_id: 9001,
            trust_threshold: 2,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, cfg.trust_threshold).unwrap());
        let svc = GuardService::new(cfg, bot, store, None);

        let rogue_post = decode_update_value(serde_json::json!({
            "update_id": 1,
            "message": {
                "message_id": 50,
                "date": 1765000000,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPS Group" },
                "sender_chat": { "id": rogue_channel_id, "type": "channel", "title": "Casino Ads" },
                "text": "hello"
            }
        }))
        .await
        .unwrap();

        svc.handle_update(rogue_post.clone()).await.unwrap();
        assert!(srv.calls_for("deleteMessage").is_empty());

        // Linked channel post is exempted!
        let linked_post = decode_update_value(serde_json::json!({
            "update_id": 2,
            "message": {
                "message_id": 51,
                "date": 1765000001,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPS Group" },
                "sender_chat": { "id": linked_id, "type": "channel", "title": "Official Channel" },
                "text": "Official announcement"
            }
        }))
        .await
        .unwrap();
        svc.handle_update(linked_post).await.unwrap();
        assert!(srv.calls_for("deleteMessage").is_empty());

        // Rogue channel post is now deleted + banned + audited!
        svc.handle_update(rogue_post).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
        assert_eq!(srv.calls_for("banChatSenderChat").len(), 1);
        let audit_msgs = srv.calls_for("sendMessage");
        assert_eq!(audit_msgs.len(), 1);
        assert_eq!(audit_msgs[0]["chat_id"], serde_json::json!(9001));
    }

    #[tokio::test]
    async fn e2e_audit_button_verifies_live_admin_rights_reverses_mute_and_aborts_on_api_failure() {
        let group_id = -100666;
        let audit_id = -100999;
        let victim_id = 333;
        let (srv, bot) = setup_test_bot(group_id, None).await;

        let cfg = Config {
            bot_token: "123:TEST".into(),
            audit_chat_id: audit_id,
            punish_action: PunishAction::Mute,
            trust_threshold: 3,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        let store = Arc::new(Store::open(None, cfg.trust_threshold).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        let expected_cb = format!("vmb:unmute:{group_id}:{victim_id}");
        let make_cb = |uid: i64, clicker_id: i64| {
            let cb_data = expected_cb.clone();
            async move {
                decode_update_value(serde_json::json!({
                    "update_id": uid,
                    "callback_query": {
                        "id": format!("cb_{uid}"),
                        "from": { "id": clicker_id, "is_bot": false, "first_name": "Mod" },
                        "chat_instance": "inst",
                        "data": cb_data,
                        "message": {
                            "message_id": 88,
                            "date": 1765000010,
                            "chat": { "id": audit_id, "type": "supergroup" },
                            "text": "Audit card",
                            "reply_markup": {
                                "inline_keyboard": [[
                                    { "text": "✅ 误杀解封并加白", "callback_data": cb_data }
                                ]]
                            }
                        }
                    }
                }))
                .await
                .unwrap()
            }
        };

        // 1) Admin WITHOUT `can_restrict_members` -> rejected (proves zero ChatMemberOwner shadowing even on GitHub HEAD)!
        srv.enqueue_ok(
            "getChatMember",
            serde_json::json!({
                "status": "administrator",
                "user": { "id": 2001, "is_bot": false, "first_name": "JuniorMod" },
                "can_be_edited": false,
                "is_anonymous": false,
                "can_manage_chat": true,
                "can_delete_messages": true,
                "can_manage_video_chats": false,
                "can_restrict_members": false,
                "can_promote_members": false,
                "can_change_info": false,
                "can_invite_users": true,
                "can_post_stories": false,
                "can_edit_stories": false,
                "can_delete_stories": false
            }),
        );
        svc.handle_update(make_cb(10, 2001).await).await.unwrap();
        assert!(!store.lookup_member(group_id, victim_id).1);
        assert!(srv.calls_for("restrictChatMember").is_empty());

        // 2) Admin WITH `can_restrict_members`, BUT `restrictChatMember` returns 400 -> must NOT whitelist!
        srv.enqueue_ok(
            "getChatMember",
            serde_json::json!({
                "status": "administrator",
                "user": { "id": 2002, "is_bot": false, "first_name": "SeniorMod" },
                "can_restrict_members": true,
                "can_delete_messages": true
            }),
        );
        srv.enqueue_api_error("restrictChatMember", 400, "Bad Request: not enough rights");
        svc.handle_update(make_cb(11, 2002).await).await.unwrap();
        assert!(!store.lookup_member(group_id, victim_id).1);
        assert!(srv.calls_for("editMessageText").is_empty());

        // 3) Admin WITH `can_restrict_members` + API succeeds -> lifts mute, whitelists, edits card!
        srv.enqueue_ok(
            "getChatMember",
            serde_json::json!({
                "status": "administrator",
                "user": { "id": 2002, "is_bot": false, "first_name": "SeniorMod" },
                "can_restrict_members": true,
                "can_delete_messages": true
            }),
        );
        svc.handle_update(make_cb(12, 2002).await).await.unwrap();
        assert!(store.lookup_member(group_id, victim_id).1);
        assert_eq!(srv.calls_for("restrictChatMember").len(), 2);
        assert_eq!(srv.calls_for("editMessageText").len(), 1);
    }

    #[tokio::test]
    async fn e2e_public_mode_isolates_audit_cards_until_group_admin_runs_bindlog() {
        let group_id = -100321;
        let host_owner_chat = 888000;
        let external_admin_dm = 555111;
        let (srv, bot) = setup_test_bot(group_id, None).await;
        srv.on_method("getChatMember", |_| {
            serde_json::json!({
                "status": "creator",
                "user": { "id": 555111, "is_bot": false, "first_name": "ExtOwner" },
                "is_anonymous": false
            })
        });

        let mut cfg = Config {
            bot_token: "123:TEST".into(),
            audit_chat_id: host_owner_chat,
            public_mode: true,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 3).unwrap());
        let svc = GuardService::new(cfg, bot, store, None);

        let spam = decode_update_value(serde_json::json!({
            "update_id": 1,
            "message": {
                "message_id": 9,
                "date": 1765000000,
                "chat": { "id": group_id, "type": "supergroup", "title": "Stranger Group" },
                "from": { "id": 77, "is_bot": false, "first_name": "AdBot" },
                "text": "点我头像看福利"
            }
        }))
        .await
        .unwrap();

        svc.handle_update(spam.clone()).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
        assert!(srv.calls_for("sendMessage").is_empty());

        let bind_cmd = decode_update_value(serde_json::json!({
            "update_id": 2,
            "message": {
                "message_id": 1,
                "date": 1765000005,
                "chat": { "id": external_admin_dm, "type": "private" },
                "from": { "id": external_admin_dm, "is_bot": false, "first_name": "ExtOwner" },
                "text": format!("/bindlog {group_id}")
            }
        }))
        .await
        .unwrap();
        svc.handle_update(bind_cmd).await.unwrap();
        assert_eq!(srv.calls_for("sendMessage").len(), 1);

        svc.handle_update(spam).await.unwrap();
        let sent = srv.calls_for("sendMessage");
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1]["chat_id"], serde_json::json!(external_admin_dm));
    }

    #[tokio::test]
    async fn e2e_trust_ladder_promotion_and_edited_message_anti_swap() {
        let group_id = -100444;
        let user_id = 601;
        let (srv, bot) = setup_test_bot(group_id, None).await;

        let cfg = Config {
            bot_token: "123:TEST".into(),
            trust_threshold: 2,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        let store = Arc::new(Store::open(None, 2).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        let clean1 = decode_update_value(serde_json::json!({
            "update_id": 1,
            "message": {
                "message_id": 101,
                "date": 1765000000,
                "chat": { "id": group_id, "type": "supergroup" },
                "from": { "id": user_id, "is_bot": false, "first_name": "Bob" },
                "text": "hello everyone"
            }
        }))
        .await
        .unwrap();
        svc.handle_update(clean1).await.unwrap();
        assert!(!store.lookup_member(group_id, user_id).1);

        let edited_swap = decode_update_value(serde_json::json!({
            "update_id": 2,
            "edited_message": {
                "message_id": 101,
                "date": 1765000000,
                "edit_date": 1765000005,
                "chat": { "id": group_id, "type": "supergroup" },
                "from": { "id": user_id, "is_bot": false, "first_name": "Bob" },
                "text": "free gift",
                "entities": [{ "type": "text_link", "offset": 0, "length": 9, "url": "https://scam.example" }]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(edited_swap).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
        assert_eq!(srv.calls_for("banChatMember").len(), 1);
        assert_eq!(store.lookup_member(group_id, user_id).0.approved_count, 0);

        let trusted_uid = 602;
        for (uid, mid) in [(3, 201), (4, 202)] {
            let u = decode_update_value(serde_json::json!({
                "update_id": uid,
                "message": {
                    "message_id": mid,
                    "date": 1765000010,
                    "chat": { "id": group_id, "type": "supergroup" },
                    "from": { "id": trusted_uid, "is_bot": false, "first_name": "Alice" },
                    "text": "genuine technical discussion"
                }
            }))
            .await
            .unwrap();
            svc.handle_update(u).await.unwrap();
        }
        assert!(store.lookup_member(group_id, trusted_uid).1);

        let trusted_link = decode_update_value(serde_json::json!({
            "update_id": 5,
            "message": {
                "message_id": 203,
                "date": 1765000020,
                "chat": { "id": group_id, "type": "supergroup" },
                "from": { "id": trusted_uid, "is_bot": false, "first_name": "Alice" },
                "text": "check docs",
                "entities": [{ "type": "text_link", "offset": 0, "length": 10, "url": "https://rust-lang.org" }]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(trusted_link).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
    }

    #[tokio::test]
    async fn e2e_my_chat_member_prompts_missing_delete_perm_and_purges_on_kick() {
        let group_id = -100222;
        let (srv, bot) = setup_test_bot(group_id, None).await;

        let cfg = Config {
            bot_token: "123:TEST".into(),
            public_mode: true,
            ..Config::default()
        };
        let store = Arc::new(Store::open(None, 3).unwrap());
        store.record_clean_message(group_id, 42);
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        let joined = decode_update_value(serde_json::json!({
            "update_id": 1,
            "my_chat_member": {
                "chat": { "id": group_id, "type": "supergroup", "title": "New Group" },
                "from": { "id": 1000, "is_bot": false, "first_name": "Owner" },
                "date": 1765000000,
                "old_chat_member": {
                    "status": "left",
                    "user": { "id": 999000, "is_bot": true, "first_name": "vmbot-rs" }
                },
                "new_chat_member": {
                    "status": "member",
                    "user": { "id": 999000, "is_bot": true, "first_name": "vmbot-rs" }
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(joined).await.unwrap();
        assert_eq!(srv.calls_for("sendMessage").len(), 1);

        let kicked = decode_update_value(serde_json::json!({
            "update_id": 2,
            "my_chat_member": {
                "chat": { "id": group_id, "type": "supergroup", "title": "New Group" },
                "from": { "id": 1000, "is_bot": false, "first_name": "Owner" },
                "date": 1765000100,
                "old_chat_member": {
                    "status": "member",
                    "user": { "id": 999000, "is_bot": true, "first_name": "vmbot-rs" }
                },
                "new_chat_member": {
                    "status": "left",
                    "user": { "id": 999000, "is_bot": true, "first_name": "vmbot-rs" }
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(kicked).await.unwrap();
        assert_eq!(store.lookup_member(group_id, 42).0.approved_count, 0);
    }

    #[tokio::test]
    async fn e2e_multilingual_auto_detection_and_per_group_lang_override() {
        let group_id: i64 = -1007788;
        let admin_id: i64 = 7001;
        let (srv, bot) = setup_test_bot(group_id, None).await;
        srv.on_method("getChatMember", move |_| {
            serde_json::json!({
                "status": "creator",
                "user": { "id": admin_id, "is_bot": false, "first_name": "Ken" }
            })
        });

        let cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            default_lang: Lang::En,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        // 1) Russian user sending /start in DM receives Russian automatically
        let ru_start = decode_update_value(serde_json::json!({
            "update_id": 901,
            "message": {
                "message_id": 1,
                "date": 1765000000,
                "chat": { "id": 8001, "type": "private" },
                "from": { "id": 8001, "is_bot": false, "first_name": "Ivan", "language_code": "ru" },
                "text": "/start"
            }
        }))
        .await
        .unwrap();
        svc.handle_update(ru_start).await.unwrap();

        // 2) Admin sets group language to Japanese (`/lang ja`)
        let set_ja = decode_update_value(serde_json::json!({
            "update_id": 902,
            "message": {
                "message_id": 2,
                "date": 1765000001,
                "chat": { "id": group_id, "type": "supergroup" },
                "from": { "id": admin_id, "is_bot": false, "first_name": "Ken", "language_code": "en" },
                "text": "/lang ja"
            }
        }))
        .await
        .unwrap();
        svc.handle_update(set_ja).await.unwrap();
        assert_eq!(store.chat_policy(group_id).lang, Some(Lang::Ja));

        let msgs = srv.calls_for("sendMessage");
        assert_eq!(msgs.len(), 2);
        assert!(msgs[0]["text"].as_str().unwrap().contains("Антиспам-бот"));
        assert!(msgs[1]["text"].as_str().unwrap().contains("日本語"));
    }

    #[tokio::test]
    async fn e2e_silent_join_check_ejects_vpsmarket_billboard_spammer_and_deletes_join_banner() {
        let group_id: i64 = -1009911;
        let owner_id: i64 = 1000; // GroupOwner returned by setup_test_bot getChatAdministrators
        let spammer_id: i64 = 6359118500;
        let (srv, bot) = setup_test_bot(group_id, None).await;
        srv.on_method("unbanChatMember", |_| serde_json::json!(true));
        srv.on_method("getChat", move |body| {
            let cid = body["chat_id"].as_i64().unwrap_or(0);
            if cid == group_id {
                minimal_chat_full_info(group_id, "supergroup", None)
            } else {
                let mut p = minimal_chat_full_info(cid, "private", None);
                p["username"] = serde_json::json!("A5I1R");
                p["bio"] = serde_json::json!("💰来钱就是筷🔥1天搞2万 来兄弟👉 @puxuu");
                p
            }
        });

        // Simulate user's exact live VPSMarket configuration:
        // `PUNISH_ACTION=delete`, `PUBLIC_MODE=true`, `AUDIT_CHAT_ID=owner_id`
        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Delete,
            public_mode: true,
            default_lang: Lang::Zh,
            cas_enabled: false,
            bio_check_enabled: true,
            join_check_enabled: true,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        // 1) `chat_member` join update arrives first
        let cm_join = decode_update_value(serde_json::json!({
            "update_id": 1001,
            "chat_member": {
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": spammer_id, "is_bot": false, "first_name": "赚麻了🔥跑进来👍日入1萬", "username": "A5I1R" },
                "date": 1765000100,
                "old_chat_member": {
                    "status": "left",
                    "user": { "id": spammer_id, "is_bot": false, "first_name": "赚麻了🔥跑进来👍日入1萬", "username": "A5I1R" }
                },
                "new_chat_member": {
                    "status": "member",
                    "user": { "id": spammer_id, "is_bot": false, "first_name": "赚麻了🔥跑进来👍日入1萬", "username": "A5I1R" }
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(cm_join).await.unwrap();

        // 2) Simultaneous `new_chat_members` service message arrives 50ms later
        let service_msg = decode_update_value(serde_json::json!({
            "update_id": 1002,
            "message": {
                "message_id": 888,
                "date": 1765000100,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": spammer_id, "is_bot": false, "first_name": "赚麻了🔥跑进来👍日入1萬", "username": "A5I1R" },
                "new_chat_members": [
                    { "id": spammer_id, "is_bot": false, "first_name": "赚麻了🔥跑进来👍日入1萬", "username": "A5I1R" }
                ]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(service_msg).await.unwrap();

        // Spammer soft-kicked ONCE (ban + unban), join banner deleted ONCE, and owner received 1 DM audit card!
        assert_eq!(srv.calls_for("banChatMember").len(), 1);
        assert_eq!(srv.calls_for("unbanChatMember").len(), 1);
        let dels = srv.calls_for("deleteMessage");
        assert_eq!(dels.len(), 1);
        assert_eq!(dels[0]["message_id"], serde_json::json!(888));

        let sent = srv.calls_for("sendMessage");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["chat_id"], serde_json::json!(owner_id));
        assert!(
            sent[0]["text"]
                .as_str()
                .unwrap()
                .contains("display_name_ad")
        );
    }

    #[tokio::test]
    async fn e2e_blocks_untrusted_contact_card_audits_snapshot_and_prevents_sticker_trust_farming()
    {
        let group_id: i64 = -1009922;
        let owner_id: i64 = 1000;
        let spammer_id: i64 = 771122;
        let (srv, bot) = setup_test_bot(group_id, None).await;

        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Delete,
            public_mode: true,
            default_lang: Lang::Zh,
            cas_enabled: false,
            bio_check_enabled: false,
            join_check_enabled: true,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 2).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        // 1) Spammer ("Puneet") tries farming 3 single-char noise messages ("1") to bypass `trust_threshold = 2` -> MUST stay at 0!
        for i in 0..3 {
            let noise = decode_update_value(serde_json::json!({
                "update_id": 2000 + i,
                "message": {
                    "message_id": 300 + i,
                    "date": 1765000400 + i,
                    "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                    "from": { "id": spammer_id, "is_bot": false, "first_name": "Puneet" },
                    "text": "1"
                }
            }))
            .await
            .unwrap();
            svc.handle_update(noise).await.unwrap();
        }
        let (rec, trusted) = store.lookup_member(group_id, spammer_id);
        assert!(!trusted);
        assert_eq!(rec.approved_count, 0);

        // 2) Spammer drops the live `假钞🔥可快递面交可过机` (+66 8 2380 3862) Contact card -> deleted + audited!
        let contact_upd = decode_update_value(serde_json::json!({
            "update_id": 2010,
            "message": {
                "message_id": 350,
                "date": 1765000410,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": spammer_id, "is_bot": false, "first_name": "Puneet" },
                "contact": {
                    "phone_number": "+66 8 2380 3862",
                    "first_name": "假钞🔥可快递面交可过机",
                    "user_id": 66998877
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(contact_upd).await.unwrap();

        let dels = srv.calls_for("deleteMessage");
        assert_eq!(dels.len(), 1);
        assert_eq!(dels[0]["message_id"], serde_json::json!(350));

        let sent = srv.calls_for("sendMessage");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["chat_id"], serde_json::json!(owner_id));
        let audit_html = sent[0]["text"].as_str().unwrap();
        assert!(audit_html.contains("contact_card"));
        assert!(audit_html.contains("[contact] 假钞🔥可快递面交可过机 (+66 8 2380 3862)"));
    }

    #[tokio::test]
    async fn e2e_newcomer_media_gate_and_get_sticker_set_funnel_title_inspection() {
        let group_id: i64 = -1009933;
        let owner_id: i64 = 1000;
        let user_id: i64 = 881199;
        let (srv, bot) = setup_test_bot(group_id, None).await;

        srv.on_method("getStickerSet", |body| {
            let name = body["name"].as_str().unwrap_or("");
            let title = if name == "fakemoney_pack" {
                "精仿母板假钞包过市面验钞机 👉 @fakemoney88"
            } else {
                "Cute Cats by @fStikBot"
            };
            serde_json::json!({
                "name": name,
                "title": title,
                "sticker_type": "regular",
                "stickers": []
            })
        });

        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Ban,
            public_mode: true,
            default_lang: Lang::Zh,
            trust_threshold: 5,
            media_unlock_messages: 2,
            sticker_check_enabled: true,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        // 1) 0-message stranger drops an ad Photo/Sticker immediately on entry -> blocked at L0 (`newcomer_media_lock`), zero `getStickerSet` calls!
        let zero_msg_photo = decode_update_value(serde_json::json!({
            "update_id": 3001,
            "message": {
                "message_id": 401,
                "date": 1765000501,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 990011, "is_bot": false, "first_name": "Victor" },
                "photo": [
                    { "file_id": "p1", "file_unique_id": "up1", "width": 600, "height": 600 }
                ]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(zero_msg_photo).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
        assert_eq!(srv.calls_for("banChatMember").len(), 1);
        assert!(srv.calls_for("getStickerSet").is_empty());

        // 2) Normal newcomer chats 2 genuine text messages -> unlocks screenshots & normal stickers!
        for (i, line) in [(1, "大家好，刚来本群"), (2, "想问下美西CN2哪家比较稳")].into_iter()
        {
            let clean = decode_update_value(serde_json::json!({
                "update_id": 3010 + i,
                "message": {
                    "message_id": 410 + i,
                    "date": 1765000510 + i,
                    "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                    "from": { "id": user_id, "is_bot": false, "first_name": "Lin" },
                    "text": line
                }
            }))
            .await
            .unwrap();
            svc.handle_update(clean).await.unwrap();
        }
        assert_eq!(store.lookup_member(group_id, user_id).0.approved_count, 2);

        // 3) Unlocked newcomer (`approved_count == 2 < 5`) posts a benchmark screenshot & a cute sticker -> BOTH allowed!
        let bench_photo = decode_update_value(serde_json::json!({
            "update_id": 3020,
            "message": {
                "message_id": 420,
                "date": 1765000520,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": user_id, "is_bot": false, "first_name": "Lin" },
                "photo": [
                    { "file_id": "bench", "file_unique_id": "ubench", "width": 1200, "height": 800 }
                ]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(bench_photo).await.unwrap();

        let cute_stk = decode_update_value(serde_json::json!({
            "update_id": 3021,
            "message": {
                "message_id": 421,
                "date": 1765000521,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": user_id, "is_bot": false, "first_name": "Lin" },
                "sticker": {
                    "file_id": "cat1",
                    "file_unique_id": "ucat1",
                    "type": "regular",
                    "width": 512,
                    "height": 512,
                    "is_animated": false,
                    "is_video": false,
                    "set_name": "cute_cats_pack"
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(cute_stk).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 1); // still only Victor's block!
        assert_eq!(srv.calls_for("getStickerSet").len(), 1);

        // 4) Sleeper spammer at `approved_count == 2` drops `"直接点此贴纸了解"` (`set_name = "fakemoney_pack"`)
        //    -> `getStickerSet` inspects `StickerSet.title`, deletes + bans + resets member + audits!
        let fake_stk = decode_update_value(serde_json::json!({
            "update_id": 3022,
            "message": {
                "message_id": 422,
                "date": 1765000522,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": user_id, "is_bot": false, "first_name": "Lin" },
                "sticker": {
                    "file_id": "fake1",
                    "file_unique_id": "ufake1",
                    "type": "regular",
                    "width": 512,
                    "height": 512,
                    "is_animated": false,
                    "is_video": false,
                    "set_name": "fakemoney_pack"
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(fake_stk).await.unwrap();

        assert_eq!(srv.calls_for("deleteMessage").len(), 2);
        assert_eq!(srv.calls_for("banChatMember").len(), 2);
        assert_eq!(store.lookup_member(group_id, user_id).0.approved_count, 0);

        let audits = srv.calls_for("sendMessage");
        assert_eq!(audits.len(), 2);
        let last_audit = audits[1]["text"].as_str().unwrap();
        assert!(last_audit.contains("sticker_pack_ad"));
        assert!(last_audit.contains("fakemoney_pack"));
    }

    #[tokio::test]
    async fn e2e_bans_money_mule_ksaao8_spam_in_ban_mode_and_sends_audit_card() {
        let group_id: i64 = -1009944;
        let owner_id: i64 = 1000;
        let spammer_id: i64 = 991100;
        let (srv, bot) = setup_test_bot(group_id, None).await;

        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Ban,
            public_mode: true,
            default_lang: Lang::Zh,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store, None);

        let spam_upd = decode_update_value(serde_json::json!({
            "update_id": 4001,
            "message": {
                "message_id": 501,
                "date": 1765000701,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": {
                    "id": spammer_id,
                    "is_bot": false,
                    "first_name": "Kierra",
                    "last_name": "Kirsten",
                    "is_premium": true
                },
                "text": "干活一天赚八千 拿码来收就行 @Ksaao8",
                "entities": [
                    { "type": "mention", "offset": 16, "length": 7 }
                ]
            }
        }))
        .await
        .unwrap();

        svc.handle_update(spam_upd).await.unwrap();

        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
        let bans = srv.calls_for("banChatMember");
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0]["user_id"], serde_json::json!(spammer_id));

        let audits = srv.calls_for("sendMessage");
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0]["chat_id"], serde_json::json!(owner_id));
        assert!(
            audits[0]["text"]
                .as_str()
                .unwrap()
                .contains("deleted + banned")
        );
    }

    #[tokio::test]
    async fn e2e_delete_mode_three_strikes_mutes_one_week_and_repeats_next_three_strike_cycle() {
        let group_id: i64 = -1009955;
        let owner_id: i64 = 1000;
        let spammer_id: i64 = 776655;
        let (srv, bot) = setup_test_bot(group_id, None).await;

        // Default config in `Delete` mode: `strike_mute_threshold = 3`, `strike_mute_duration = 7d` (604800s)
        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Delete,
            public_mode: true,
            default_lang: Lang::Zh,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        cfg.validate().unwrap();
        assert_eq!(cfg.strike_mute_threshold, 3);
        assert_eq!(cfg.strike_mute_duration, Duration::from_secs(7 * 86_400));

        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        let send_violation = |seq: i64| {
            let svc = svc.clone();
            async move {
                let upd = decode_update_value(serde_json::json!({
                    "update_id": 5000 + seq,
                    "message": {
                        "message_id": 600 + seq,
                        "date": 1765001000 + seq,
                        "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                        "from": { "id": spammer_id, "is_bot": false, "first_name": "RepeatSpammer" },
                        "text": "干活一天赚八千 拿码来收就行 @Ksaao8"
                    }
                }))
                .await
                .unwrap();
                svc.handle_update(upd).await.unwrap();
            }
        };

        // --- Cycle 1 ---
        // Violation 1 -> deleted (strike 1/3), NOT muted yet
        send_violation(1).await;
        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
        assert_eq!(srv.calls_for("restrictChatMember").len(), 0);
        assert_eq!(store.lookup_member(group_id, spammer_id).0.strikes, 1);

        // Spammer sends 1 clean text message in between -> `approved_count` becomes 1, `strikes` remains 1
        let clean_between = decode_update_value(serde_json::json!({
            "update_id": 5099,
            "message": {
                "message_id": 699,
                "date": 1765001002,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": spammer_id, "is_bot": false, "first_name": "RepeatSpammer" },
                "text": "请问这台机器延迟多少"
            }
        }))
        .await
        .unwrap();
        svc.handle_update(clean_between).await.unwrap();
        assert_eq!(
            store.lookup_member(group_id, spammer_id).0.approved_count,
            1
        );
        assert_eq!(store.lookup_member(group_id, spammer_id).0.strikes, 1);

        // Violation 2 -> deleted (strike 2/3), `approved_count` reset to 0, still NOT muted
        send_violation(2).await;
        assert_eq!(srv.calls_for("deleteMessage").len(), 2);
        assert_eq!(srv.calls_for("restrictChatMember").len(), 0);
        assert_eq!(
            store.lookup_member(group_id, spammer_id).0.approved_count,
            0
        );
        assert_eq!(store.lookup_member(group_id, spammer_id).0.strikes, 2);

        // Violation 3 -> deleted + auto-muted for 7 days (604,800s), and `strikes` resets to 0!
        let before_mute = now_unix();
        send_violation(3).await;
        assert_eq!(srv.calls_for("deleteMessage").len(), 3);
        let restricts = srv.calls_for("restrictChatMember");
        assert_eq!(restricts.len(), 1);
        let until_1 = restricts[0]["until_date"].as_i64().unwrap();
        assert!(
            (until_1 - before_mute - 7 * 86_400).abs() <= 5,
            "expected 7-day mute until_date, got delta={}",
            until_1 - before_mute
        );
        assert_eq!(store.lookup_member(group_id, spammer_id).0.strikes, 0);

        // --- Cycle 2 (after 1-week mute expires, another 3 violations mutes for another 1 week!) ---
        send_violation(4).await;
        assert_eq!(store.lookup_member(group_id, spammer_id).0.strikes, 1);
        assert_eq!(srv.calls_for("restrictChatMember").len(), 1);

        send_violation(5).await;
        assert_eq!(store.lookup_member(group_id, spammer_id).0.strikes, 2);
        assert_eq!(srv.calls_for("restrictChatMember").len(), 1);

        let before_mute_2 = now_unix();
        send_violation(6).await;
        assert_eq!(srv.calls_for("deleteMessage").len(), 6);
        let restricts_2 = srv.calls_for("restrictChatMember");
        assert_eq!(restricts_2.len(), 2);
        let until_2 = restricts_2[1]["until_date"].as_i64().unwrap();
        assert!((until_2 - before_mute_2 - 7 * 86_400).abs() <= 5);
        assert_eq!(store.lookup_member(group_id, spammer_id).0.strikes, 0);

        // Verify audit cards show `strike 1/3`, `strike 2/3`, and `strike_muted(3/3, 7d)`!
        let audits = srv.calls_for("sendMessage");
        assert_eq!(audits.len(), 6);
        assert!(audits[0]["text"].as_str().unwrap().contains("strike 1/3"));
        assert!(audits[1]["text"].as_str().unwrap().contains("strike 2/3"));
        assert!(
            audits[2]["text"]
                .as_str()
                .unwrap()
                .contains("strike_muted(3/3, 7d)")
        );
        assert!(
            audits[5]["text"]
                .as_str()
                .unwrap()
                .contains("strike_muted(3/3, 7d)")
        );
    }

    #[tokio::test]
    async fn e2e_v0_2_settings_presets_forcereply_custom_rules_and_per_group_strike_override() {
        let group_id: i64 = -1009966;
        let owner_id: i64 = 1000;
        let (srv, bot) = setup_test_bot(group_id, None).await;
        srv.on_method("getChatMember", move |body| {
            let uid = body["user_id"].as_i64().unwrap_or(0);
            if uid == owner_id {
                serde_json::json!({
                    "status": "creator",
                    "user": { "id": owner_id, "is_bot": false, "first_name": "Owner" }
                })
            } else {
                serde_json::json!({
                    "status": "member",
                    "user": { "id": uid, "is_bot": false, "first_name": "Member" }
                })
            }
        });

        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Delete,
            public_mode: true,
            default_lang: Lang::Zh,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        // 1) Admin runs `/start cfg_-1009966` deep-link in private chat -> opens group settings panel
        let dl_start = decode_update_value(serde_json::json!({
            "update_id": 6001,
            "message": {
                "message_id": 10,
                "date": 1765002001,
                "chat": { "id": owner_id, "type": "private" },
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "language_code": "zh" },
                "text": format!("/start cfg_{group_id}")
            }
        }))
        .await
        .unwrap();
        svc.handle_update(dl_start).await.unwrap();
        let sent_panel = &srv.calls_for("sendMessage")[0];
        assert!(
            sent_panel["text"]
                .as_str()
                .unwrap()
                .contains("群组独立策略")
        );

        // 2) Admin taps `[⚡ 严格交易]` preset (`vms:pre:-1009966:strict` -> 2 strikes = 7d mute!)
        let preset_cb = format!("vms:pre:{group_id}:strict");
        let apply_strict = decode_update_value(serde_json::json!({
            "update_id": 6002,
            "callback_query": {
                "id": "cb_strict",
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "language_code": "zh" },
                "chat_instance": "inst",
                "data": preset_cb,
                "message": {
                    "message_id": 700,
                    "date": 1765002002,
                    "chat": { "id": owner_id, "type": "private" },
                    "text": "panel",
                    "reply_markup": sent_panel["reply_markup"].clone()
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(apply_strict).await.unwrap();
        let pol = store.chat_policy(group_id);
        assert_eq!(pol.strike_mute_threshold, Some(2));
        assert_eq!(pol.media_unlock_messages, Some(3));
        assert_eq!(pol.trust_threshold, Some(6));

        // 3) Admin submits `#vmcfg:-1009966:dom` ForceReply adding `bestcheapvps.org` & `#vmcfg:-1009966:kw` adding `专车接码`
        let add_dom = decode_update_value(serde_json::json!({
            "update_id": 6003,
            "message": {
                "message_id": 12,
                "date": 1765002003,
                "chat": { "id": owner_id, "type": "private" },
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "language_code": "zh" },
                "text": "bestcheapvps.org, kktt.net",
                "reply_to_message": {
                    "message_id": 11,
                    "date": 1765002002,
                    "chat": { "id": owner_id, "type": "private" },
                    "text": format!("📝 添加本群白名单放行域名 [#vmcfg:{group_id}:dom]")
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(add_dom).await.unwrap();

        let add_kw = decode_update_value(serde_json::json!({
            "update_id": 6004,
            "message": {
                "message_id": 14,
                "date": 1765002004,
                "chat": { "id": owner_id, "type": "private" },
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "language_code": "zh" },
                "text": "专车接码",
                "reply_to_message": {
                    "message_id": 13,
                    "date": 1765002003,
                    "chat": { "id": owner_id, "type": "private" },
                    "text": format!("📝 添加本群自定义违禁词 [#vmcfg:{group_id}:kw]")
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(add_kw).await.unwrap();

        // 4) Newcomer posting `text_link` to `ip.bestcheapvps.org` passes cleanly!
        let clean_link = decode_update_value(serde_json::json!({
            "update_id": 6005,
            "message": {
                "message_id": 801,
                "date": 1765002005,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 445566, "is_bot": false, "first_name": "RealBuyer" },
                "text": "点击看路由测试",
                "entities": [{ "type": "text_link", "offset": 0, "length": 7, "url": "https://ip.bestcheapvps.org/ping" }]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(clean_link).await.unwrap();
        assert!(srv.calls_for("deleteMessage").is_empty());

        // 5) Spammer hits custom keyword `"专·车·接·码"` TWICE -> muted on 2nd strike per `strict` preset!
        for seq in 1..=2i64 {
            let hit = decode_update_value(serde_json::json!({
                "update_id": 6010 + seq,
                "message": {
                    "message_id": 810 + seq,
                    "date": 1765002010 + seq,
                    "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                    "from": { "id": 998811, "is_bot": false, "first_name": "Mule" },
                    "text": "长期收 专·车·接·码 合作"
                }
            }))
            .await
            .unwrap();
            svc.handle_update(hit).await.unwrap();
        }
        assert_eq!(srv.calls_for("deleteMessage").len(), 2);
        assert_eq!(srv.calls_for("restrictChatMember").len(), 1);
    }

    #[tokio::test]
    async fn e2e_v0_2_spam_command_safety_lock_feature_extraction_global_sync_and_undo_rollback() {
        let group_a: i64 = -1009977;
        let group_b: i64 = -1009988;
        let owner_id: i64 = 1000;
        let co_admin_id: i64 = 1002;
        let spammer_id: i64 = 554433;

        let (srv, bot) = setup_test_bot(group_a, Some(-1007777)).await;
        srv.on_method("editMessageReplyMarkup", |_| serde_json::json!(true));
        srv.on_method("unbanChatMember", |_| serde_json::json!(true));
        srv.on_method("getChatAdministrators", move |_| {
            serde_json::json!([
                {
                    "status": "creator",
                    "user": { "id": owner_id, "is_bot": false, "first_name": "Owner", "username": "vps_owner" },
                    "is_anonymous": false
                },
                {
                    "status": "administrator",
                    "user": { "id": co_admin_id, "is_bot": false, "first_name": "Mod", "username": "vps_mod" },
                    "is_anonymous": false,
                    "can_restrict_members": true,
                    "can_delete_messages": true
                }
            ])
        });
        srv.on_method("getChatMember", move |body| {
            let uid = body["user_id"].as_i64().unwrap_or(0);
            if uid == owner_id || uid == co_admin_id {
                serde_json::json!({
                    "status": "administrator",
                    "user": { "id": uid, "is_bot": false, "first_name": "Admin" },
                    "can_restrict_members": true,
                    "can_delete_messages": true
                })
            } else {
                serde_json::json!({
                    "status": "member",
                    "user": { "id": uid, "is_bot": false, "first_name": "User" }
                })
            }
        });

        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Delete,
            public_mode: true,
            default_lang: Lang::Zh,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        // 1) Safety Lock: Admin accidentally replies `/spam` to fellow co-admin -> NEVER bans co-admin!
        let friendly_fire = decode_update_value(serde_json::json!({
            "update_id": 7001,
            "message": {
                "message_id": 901,
                "date": 1765003001,
                "chat": { "id": group_a, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner" },
                "text": "/spam",
                "reply_to_message": {
                    "message_id": 900,
                    "date": 1765003000,
                    "chat": { "id": group_a, "type": "supergroup", "title": "VPSMarket" },
                    "from": { "id": co_admin_id, "is_bot": false, "first_name": "Mod" },
                    "text": "群规公告"
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(friendly_fire).await.unwrap();
        assert!(srv.calls_for("banChatMember").is_empty());
        assert_eq!(srv.calls_for("deleteMessage").len(), 1); // only `/spam` command itself removed

        // 2) Admin replies `/spam 暗语代收` to a sleeper spammer message mentioning `@BossSyndicate` + `@vps_mod`
        let real_spam_report = decode_update_value(serde_json::json!({
            "update_id": 7002,
            "message": {
                "message_id": 905,
                "date": 1765003005,
                "chat": { "id": group_a, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "username": "vps_owner" },
                "text": "/spam 暗语代收",
                "reply_to_message": {
                    "message_id": 904,
                    "date": 1765003004,
                    "chat": { "id": group_a, "type": "supergroup", "title": "VPSMarket" },
                    "from": { "id": spammer_id, "is_bot": false, "first_name": "Sleeper" },
                    "caption": "稳妥合作找 @BossSyndicate @vps_mod",
                    "sticker": {
                        "file_id": "s1",
                        "file_unique_id": "us1",
                        "type": "regular",
                        "width": 512,
                        "height": 512,
                        "is_animated": false,
                        "is_video": false,
                        "set_name": "MulePack99_by_bot"
                    }
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(real_spam_report).await.unwrap();

        // Both `/spam` (905) and spam post (904) deleted, and spammer immediately banned with `revoke_messages: true`!
        assert_eq!(srv.calls_for("deleteMessage").len(), 3);
        let bans = srv.calls_for("banChatMember");
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0]["user_id"], serde_json::json!(spammer_id));
        assert_eq!(bans[0]["revoke_messages"], serde_json::json!(true));

        // Inline keyword `"暗语代收"` auto-applied immediately, while `@vps_mod` admin handle was excluded!
        let compiled_a = store.compiled_rules(group_a);
        assert!(compiled_a.block_keywords.contains(&"暗语代收".to_owned()));
        assert!(!compiled_a.block_handles.contains("vps_mod"));

        let dm_cards = srv.calls_for("sendMessage");
        assert_eq!(dm_cards.len(), 1);
        let card_markup = dm_cards[0]["reply_markup"].clone();
        let buttons_json = card_markup.to_string();
        assert!(buttons_json.contains("MulePack99_by_bot"));
        assert!(buttons_json.contains("@bosssyndicate"));
        assert!(!buttons_json.contains("vps_mod"));

        // 3) Owner taps `[🌐 同步封杀至全局跨群黑库]` (`vms:gadd:-1009977:1`) -> Group B now blocks `@BossSyndicate` at L0!
        let gadd_cb = format!("vms:gadd:{group_a}:1");
        let click_gadd = decode_update_value(serde_json::json!({
            "update_id": 7003,
            "callback_query": {
                "id": "cb_gadd",
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "language_code": "zh" },
                "chat_instance": "inst",
                "data": gadd_cb,
                "message": {
                    "message_id": 700,
                    "date": 1765003006,
                    "chat": { "id": owner_id, "type": "private" },
                    "text": "spam card",
                    "reply_markup": card_markup.clone()
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(click_gadd).await.unwrap();
        assert!(
            store
                .compiled_rules(group_b)
                .block_handles
                .contains("bosssyndicate")
        );
        assert!(
            store
                .compiled_rules(group_b)
                .block_sticker_sets
                .contains("mulepack99_by_bot")
        );

        // 4) Owner taps `[↩️ 误操作解封并回滚]` (`vms:undo:-1009977:1`) -> unbans + whitelists user & removes all batch rules!
        let undo_cb = format!("vms:undo:{group_a}:1");
        let click_undo = decode_update_value(serde_json::json!({
            "update_id": 7004,
            "callback_query": {
                "id": "cb_undo",
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "language_code": "zh" },
                "chat_instance": "inst",
                "data": undo_cb,
                "message": {
                    "message_id": 700,
                    "date": 1765003007,
                    "chat": { "id": owner_id, "type": "private" },
                    "text": "spam card",
                    "reply_markup": card_markup
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(click_undo).await.unwrap();

        assert_eq!(srv.calls_for("unbanChatMember").len(), 1);
        assert!(store.lookup_member(group_a, spammer_id).1);
        assert!(store.compiled_rules(group_a).is_empty());
        assert!(store.compiled_rules(group_b).is_empty());
    }

    #[tokio::test]
    async fn e2e_v0_2_1_cleans_join_and_leave_banners_preserves_pins_deduplicates_spam_join_and_toggles_per_group()
     {
        let group_id: i64 = -1009991;
        let owner_id: i64 = 1000;
        let (srv, bot) = setup_test_bot(group_id, None).await;
        srv.on_method("unbanChatMember", |_| serde_json::json!(true));
        srv.on_method("getChatMember", move |body| {
            let uid = body["user_id"].as_i64().unwrap_or(0);
            if uid == owner_id {
                serde_json::json!({
                    "status": "creator",
                    "user": { "id": owner_id, "is_bot": false, "first_name": "Owner" }
                })
            } else {
                serde_json::json!({
                    "status": "member",
                    "user": { "id": uid, "is_bot": false, "first_name": "Member" }
                })
            }
        });

        let mut cfg = Config {
            bot_token: "123:TEST".to_owned(),
            api_url: Some(srv.base_url().to_owned()),
            audit_chat_id: owner_id,
            punish_action: PunishAction::Delete,
            public_mode: true,
            default_lang: Lang::Zh,
            cas_enabled: false,
            bio_check_enabled: false,
            join_check_enabled: true,
            ..Config::default()
        };
        assert!(cfg.clean_service_messages);
        cfg.validate().unwrap();

        let store = Arc::new(Store::open(None, 5).unwrap());
        let svc = GuardService::new(cfg, bot, store.clone(), None);

        // 1) Clean newcomer joins -> join banner deleted silently (zero block stats, zero DM audit)
        let normal_join = decode_update_value(serde_json::json!({
            "update_id": 8001,
            "message": {
                "message_id": 1001,
                "date": 1765004001,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 200101, "is_bot": false, "first_name": "Alice" },
                "new_chat_members": [
                    { "id": 200101, "is_bot": false, "first_name": "Alice" }
                ]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(normal_join).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 1);
        assert_eq!(
            srv.calls_for("deleteMessage")[0]["message_id"],
            serde_json::json!(1001)
        );
        assert_eq!(store.snapshot_stats(Some(group_id)).0.total, 0);
        assert!(srv.calls_for("sendMessage").is_empty());

        // 2) Member leaves (`left_chat_member`) -> leave banner deleted silently (zero block stats)
        let member_left = decode_update_value(serde_json::json!({
            "update_id": 8002,
            "message": {
                "message_id": 1002,
                "date": 1765004002,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 200101, "is_bot": false, "first_name": "Alice" },
                "left_chat_member": { "id": 200101, "is_bot": false, "first_name": "Alice" }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(member_left).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 2);
        assert_eq!(
            srv.calls_for("deleteMessage")[1]["message_id"],
            serde_json::json!(1002)
        );
        assert_eq!(store.snapshot_stats(Some(group_id)).0.total, 0);

        // 3) Bot itself is removed (`left_chat_member.id == 999000`) -> NEVER calls deleteMessage
        let bot_self_left = decode_update_value(serde_json::json!({
            "update_id": 8003,
            "message": {
                "message_id": 1003,
                "date": 1765004003,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner" },
                "left_chat_member": { "id": 999000, "is_bot": true, "first_name": "vmbot-rs" }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(bot_self_left).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 2);

        // 4) Admin pins an announcement (`pinned_message`) -> preserved (NOT deleted)
        let pin_notice = decode_update_value(serde_json::json!({
            "update_id": 8004,
            "message": {
                "message_id": 1004,
                "date": 1765004004,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner" },
                "pinned_message": {
                    "message_id": 999,
                    "date": 1765003999,
                    "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                    "text": "Official group rules"
                }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(pin_notice).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 2);

        // 5) Billboard spammer joins directly via `new_chat_members` -> kicked + audited, AND banner deleted ONCE (not twice!)
        let spam_join = decode_update_value(serde_json::json!({
            "update_id": 8005,
            "message": {
                "message_id": 1005,
                "date": 1765004005,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 300303, "is_bot": false, "first_name": "赚麻了🔥日入1万" },
                "new_chat_members": [
                    { "id": 300303, "is_bot": false, "first_name": "赚麻了🔥日入1万" }
                ]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(spam_join).await.unwrap();
        assert_eq!(srv.calls_for("banChatMember").len(), 1);
        assert_eq!(srv.calls_for("deleteMessage").len(), 3);
        assert_eq!(
            srv.calls_for("deleteMessage")[2]["message_id"],
            serde_json::json!(1005)
        );
        assert_eq!(store.snapshot_stats(Some(group_id)).0.total, 1);

        // 6) Admin toggles off join/leave cleanup for this group via `/settings` (`vms:tog:<cid>:svc`)
        let toggle_off = decode_update_value(serde_json::json!({
            "update_id": 8006,
            "callback_query": {
                "id": "cb_svc_off",
                "from": { "id": owner_id, "is_bot": false, "first_name": "Owner", "language_code": "zh" },
                "chat_instance": "inst",
                "data": format!("vms:tog:{group_id}:svc")
            }
        }))
        .await
        .unwrap();
        svc.handle_update(toggle_off).await.unwrap();
        assert_eq!(
            store.chat_policy(group_id).clean_service_msg_enabled,
            Some(false)
        );

        // Clean joiner & leave message are now preserved in this group!
        let normal_join_2 = decode_update_value(serde_json::json!({
            "update_id": 8007,
            "message": {
                "message_id": 1007,
                "date": 1765004007,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 200202, "is_bot": false, "first_name": "Bob" },
                "new_chat_members": [
                    { "id": 200202, "is_bot": false, "first_name": "Bob" }
                ]
            }
        }))
        .await
        .unwrap();
        svc.handle_update(normal_join_2).await.unwrap();

        let member_left_2 = decode_update_value(serde_json::json!({
            "update_id": 8008,
            "message": {
                "message_id": 1008,
                "date": 1765004008,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 200202, "is_bot": false, "first_name": "Bob" },
                "left_chat_member": { "id": 200202, "is_bot": false, "first_name": "Bob" }
            }
        }))
        .await
        .unwrap();
        svc.handle_update(member_left_2).await.unwrap();
        assert_eq!(srv.calls_for("deleteMessage").len(), 3);
    }
}
