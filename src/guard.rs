//! Core moderation orchestrator built on `tgbot-rs` + `tgbot-ext`:
//! commands, inline audit recovery cards, `my_chat_member` onboarding self-check,
//! per-chat L1 burst limiter, and multi-tenant public privacy routing.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tgbot_ext::{Application, Context, Outcome, UpdateKind, call_stack_safe, filters};
use tgbot_rs::Bot;
use tgbot_rs::methods::{
    AnswerCallbackQueryParams, BanChatMemberParams, BanChatSenderChatParams, DeleteMessageParams,
    EditMessageTextParams, GetChatAdministratorsParams, GetChatMemberParams, GetChatParams,
    GetMeParams, RestrictChatMemberParams, SendMessageParams, UnbanChatMemberParams,
    UnbanChatSenderChatParams,
};
use tgbot_rs::types::{
    CallbackQuery, ChatFullInfo, ChatMember, ChatPermissions, InlineKeyboardButton,
    InlineKeyboardMarkup, LinkPreviewOptions, MaybeInaccessibleMessage, Message, ReplyMarkup, User,
};
use tokio::sync::{Mutex as AsyncMutex, OnceCell};
use tracing::warn;

use crate::cas::CasClient;
use crate::config::{Config, PunishAction};
use crate::detector::{Detector, EvalInput, ProfileInspector, Verdict};
use crate::format::escape_html;
use crate::store::Store;

const CHAT_META_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const USER_PROFILE_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
const MAX_PROFILE_CACHE_SIZE: usize = 4096;
const RATE_WINDOW: Duration = Duration::from_secs(10);

#[derive(Clone, Default)]
struct CachedChatMeta {
    linked_chat_id: Option<i64>,
    admins: HashSet<i64>,
    /// `true` only when `getChat` succeeded so we know whether a `linked_chat_id` exists.
    complete: bool,
    expires_at: Option<Instant>,
}

#[derive(Clone)]
struct CachedProfile {
    info: Arc<ChatFullInfo>,
    expires_at: Instant,
}

#[derive(Default)]
struct MembershipState {
    last_event: Option<(i64, i64)>,
    departed: bool,
    prompted: bool,
}

fn outside_group(member: &ChatMember) -> bool {
    match member {
        ChatMember::ChatMemberLeft(_) | ChatMember::ChatMemberBanned(_) => true,
        ChatMember::ChatMemberRestricted(member) => !member.is_member,
        _ => false,
    }
}

struct RateBucket {
    window_start: Instant,
    count: usize,
}

/// Shared moderation service wired into a [`tgbot_ext::Application`].
pub struct GuardService {
    cfg: Config,
    bot: Bot,
    store: Arc<Store>,
    cas: Option<Arc<CasClient>>,
    detector: Detector,
    bot_me: OnceCell<User>,
    chat_meta: RwLock<HashMap<i64, CachedChatMeta>>,
    user_profiles: RwLock<HashMap<i64, CachedProfile>>,
    rate_buckets: Mutex<HashMap<i64, RateBucket>>,
    membership: Mutex<HashMap<i64, MembershipState>>,
    chat_locks: [AsyncMutex<()>; 64],
}

impl GuardService {
    /// Build a [`GuardService`] and register all priority handler groups onto a
    /// [`tgbot_ext::Application`].
    pub fn build(
        cfg: Config,
        bot: Bot,
        store: Arc<Store>,
        cas: Option<Arc<CasClient>>,
    ) -> (Arc<Self>, Arc<Application>) {
        let detector = Detector::new(&cfg.extra_keywords);
        let workers = cfg.workers;
        let queue_size = cfg.queue_size;
        let handler_timeout = cfg.handler_timeout;

        let svc = Arc::new(Self {
            cfg,
            bot: bot.clone(),
            store,
            cas,
            detector,
            bot_me: OnceCell::new(),
            chat_meta: RwLock::new(HashMap::new()),
            user_profiles: RwLock::new(HashMap::new()),
            rate_buckets: Mutex::new(HashMap::new()),
            membership: Mutex::new(HashMap::new()),
            chat_locks: std::array::from_fn(|_| AsyncMutex::new(())),
        });

        let app = Application::builder(bot)
            .max_concurrent_updates(workers)
            .queue_size(queue_size)
            .handler_timeout(handler_timeout)
            .on_error({
                let svc = svc.clone();
                move |ctx, err_msg| {
                    let uid = ctx.map(Context::update_id).unwrap_or(0);
                    warn!(update_id = uid, error = %svc.cfg.redact(err_msg), "update handler error");
                }
            })
            // Priority -20: Admin & operator slash commands.
            .group(-20, filters::any_command(), {
                let svc = svc.clone();
                move |g| {
                    let s1 = svc.clone();
                    g.add_handler(filters::command("start"), move |ctx| {
                        let s = s1.clone();
                        async move { s.handle_start(ctx).await }
                    });
                    let s2 = svc.clone();
                    g.add_handler(filters::command("status"), move |ctx| {
                        let s = s2.clone();
                        async move { s.handle_status(ctx).await }
                    });
                    let s3 = svc.clone();
                    g.add_handler(filters::command("stats"), move |ctx| {
                        let s = s3.clone();
                        async move { s.handle_stats(ctx).await }
                    });
                    let s4 = svc.clone();
                    g.add_handler(filters::command("trust"), move |ctx| {
                        let s = s4.clone();
                        async move { s.handle_trust_command(ctx).await }
                    });
                    let s5 = svc.clone();
                    g.add_handler(filters::command("bindlog"), move |ctx| {
                        let s = s5.clone();
                        async move { s.handle_bindlog_command(ctx).await }
                    });
                    let s6 = svc.clone();
                    g.add_handler(filters::command("mode"), move |ctx| {
                        let s = s6.clone();
                        async move { s.handle_mode_command(ctx).await }
                    });
                }
            })
            // Priority -10: Private/audit inline callback buttons (`vmb:...`).
            .group(-10, filters::callback_prefix("vmb:"), {
                let svc = svc.clone();
                move |g| {
                    g.add_handler(filters::all(), move |ctx| {
                        let s = svc.clone();
                        async move { s.handle_audit_callback(ctx).await }
                    });
                }
            })
            // Priority -5: Bot membership lifecycle (`my_chat_member`) for onboarding & cleanup.
            .group(-5, filters::kind(UpdateKind::MyChatMember), {
                let svc = svc.clone();
                move |g| {
                    g.add_handler(filters::all(), move |ctx| {
                        let s = svc.clone();
                        async move { s.handle_my_chat_member(ctx).await }
                    });
                }
            })
            // Priority 0: Group `message` & `edited_message` moderation cascade.
            .group(0, filters::messages().and(filters::group_chat()), {
                let svc = svc.clone();
                move |g| {
                    g.add_handler(filters::all(), move |ctx| {
                        let s = svc.clone();
                        async move { s.handle_group_message(ctx).await }
                    });
                }
            })
            .build();

        (svc, Arc::new(app))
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

    /// Resolve which audit chat receives interception cards for `group_chat_id`.
    /// In `public_mode`, third-party groups WITHOUT an explicit `/bindlog` policy
    /// default to `None` (pure silent enforcement, zero message forwarding to the host!).
    fn effective_audit_chat_id(&self, group_chat_id: i64) -> Option<i64> {
        if let Some(bound) = self.store.chat_policy(group_chat_id).audit_chat_id {
            return (bound != 0).then_some(bound);
        }
        if self.cfg.public_mode {
            return None;
        }
        (self.cfg.audit_chat_id != 0).then_some(self.cfg.audit_chat_id)
    }

    fn chat_lock(&self, chat_id: i64) -> &AsyncMutex<()> {
        &self.chat_locks[chat_id.unsigned_abs() as usize % self.chat_locks.len()]
    }

    fn has_departed(&self, chat_id: i64) -> bool {
        self.membership
            .lock()
            .expect("membership lock poisoned")
            .get(&chat_id)
            .is_some_and(|state| state.departed)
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
        if let Some(kb) = markup {
            params = params.reply_markup(ReplyMarkup::InlineKeyboardMarkup(kb));
        }
        let _: Box<Message> = call_stack_safe(&self.bot, "sendMessage", &params).await?;
        Ok(())
    }

    async fn handle_start(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(msg) = ctx.effective_message() else {
            return Ok(Outcome::Continue);
        };
        if msg.chat.r#type != "private" {
            return Ok(Outcome::Continue);
        }
        let text = concat!(
            "<b>vmbot-rs v0.1</b> — 零验证码 Telegram 群组反灰产/反广告机器人\n\n",
            "• 专治 2026 跨频道引用挂件 (<code>external_reply</code>)、主页简介/绑定频道引流、频道马甲与快拍广告\n",
            "• 群内静默秒删零刷屏，私聊推送审计卡片支持一键误杀解封加白\n\n",
            "<b>使用方式：</b>将本机器人拉入群组并授予 <i>删除消息</i> 与 <i>封禁用户</i> 管理员权限即可生效。\n",
            "常用指令：/status 检查配置 · /stats 查看拦截统计 · /bindlog &lt;群ID&gt; 绑定本群私聊审计卡\n\n",
            "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
            "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
        )
        .to_owned();
        self.send_html_message(msg.chat.id, None, text, true, None)
            .await?;
        Ok(Outcome::Stop)
    }

    async fn handle_status(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(msg) = ctx.effective_message() else {
            return Ok(Outcome::Continue);
        };
        if msg.chat.r#type != "private" {
            let Some(ref from) = msg.from else {
                return Ok(Outcome::Stop);
            };
            if !self.is_operator_or_group_admin(msg.chat.id, from.id).await {
                return Ok(Outcome::Stop);
            }
        }

        let threshold = self.store.effective_threshold(msg.chat.id);
        let punish = self.effective_punish_action(msg.chat.id);
        let text = format!(
            "<b>vmbot-rs 运行正常</b>\n\
             • 信任晋升阈值：<code>{}</code> 条正常消息\n\
             • 处置动作：<code>{}</code>\n\
             • CAS 云黑名单：<code>{}</code>\n\
             • 新人主页 Bio/频道核验：<code>{}</code>\n\
             • 公益多租户隐私模式：<code>{}</code>",
            threshold,
            punish,
            self.cfg.cas_enabled,
            self.cfg.bio_check_enabled,
            self.cfg.public_mode,
        );
        self.send_html_message(msg.chat.id, msg.message_thread_id, text, true, None)
            .await?;
        Ok(Outcome::Stop)
    }

    async fn handle_stats(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(msg) = ctx.effective_message() else {
            return Ok(Outcome::Continue);
        };
        let scope_chat_id = if msg.chat.r#type != "private" {
            let Some(ref from) = msg.from else {
                return Ok(Outcome::Stop);
            };
            if !self.is_operator_or_group_admin(msg.chat.id, from.id).await {
                return Ok(Outcome::Stop);
            }
            Some(msg.chat.id)
        } else {
            if (self.cfg.public_mode || !self.cfg.owner_ids.is_empty())
                && !msg
                    .from
                    .as_ref()
                    .is_some_and(|u| self.cfg.owner_ids.contains(&u.id))
            {
                return Ok(Outcome::Stop);
            }
            None
        };

        let (stats, trusted_members) = self.store.snapshot_stats(scope_chat_id);
        let mut out = String::from("<b>vmbot-rs 拦截统计简报</b>\n");
        out.push_str(&format!("• 累计静默拦截：<b>{}</b> 条\n", stats.total));
        out.push_str(&format!("• 已晋升信任成员：<b>{trusted_members}</b> 人\n"));
        if stats.unbanned > 0 {
            out.push_str(&format!("• 管理员误杀恢复：<b>{}</b> 次\n", stats.unbanned));
        }
        if !stats.by_rule.is_empty() {
            out.push_str("\n<b>按规则分布：</b>\n");
            for (rule, count) in &stats.by_rule {
                out.push_str(&format!("• <code>{}</code>: {count}\n", escape_html(rule)));
            }
        }
        out.push_str(
            "\n<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · \
             Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>",
        );

        self.send_html_message(msg.chat.id, msg.message_thread_id, out, true, None)
            .await?;
        Ok(Outcome::Stop)
    }

    async fn handle_trust_command(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(msg) = ctx.effective_message() else {
            return Ok(Outcome::Continue);
        };
        let Some(ref from) = msg.from else {
            return Ok(Outcome::Stop);
        };
        let args = ctx.command().map(|c| c.args).unwrap_or("");
        let fields: Vec<&str> = args.split_whitespace().collect();

        let (target_chat_id, target_user_id) = if msg.chat.r#type == "private" {
            if fields.len() != 2 {
                let _ = self
                    .send_html_message(
                        msg.chat.id,
                        None,
                        "用法：<code>/trust &lt;group_chat_id&gt; &lt;user_id&gt;</code>"
                            .to_owned(),
                        true,
                        None,
                    )
                    .await;
                return Ok(Outcome::Stop);
            }
            let (Ok(cid), Ok(uid)) = (fields[0].parse::<i64>(), fields[1].parse::<i64>()) else {
                return Ok(Outcome::Stop);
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

        let _chat_guard = self.chat_lock(target_chat_id).lock().await;
        if target_chat_id >= 0
            || target_user_id <= 0
            || self.has_departed(target_chat_id)
            || !self
                .can_restrict_in_group_live(target_chat_id, from.id)
                .await
        {
            return Ok(Outcome::Stop);
        }

        if let Err(err) = self
            .store
            .set_whitelisted(target_chat_id, target_user_id, true)
            .await
        {
            warn!(error = %self.cfg.redact(&err), "persist whitelist failed");
            return Ok(Outcome::Stop);
        }

        self.send_html_message(
            msg.chat.id,
            msg.message_thread_id,
            format!("已将用户 <code>{target_user_id}</code> 加入群组信任白名单。"),
            true,
            None,
        )
        .await?;
        Ok(Outcome::Stop)
    }

    /// `/bindlog <group_chat_id> [off]` in private DM (or admin log group): binds the
    /// current chat to receive interception audit cards for `<group_chat_id>`.
    async fn handle_bindlog_command(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(msg) = ctx.effective_message() else {
            return Ok(Outcome::Continue);
        };
        let Some(ref from) = msg.from else {
            return Ok(Outcome::Stop);
        };
        let args = ctx.command().map(|c| c.args).unwrap_or("");
        let fields: Vec<&str> = args.split_whitespace().collect();
        if fields.is_empty() || fields.len() > 2 {
            let _ = self
                .send_html_message(
                    msg.chat.id,
                    msg.message_thread_id,
                    "用法：在私聊或管理小群发送 <code>/bindlog &lt;目标群ID&gt;</code>（解绑加 <code>off</code>）".to_owned(),
                    true,
                    None,
                )
                .await;
            return Ok(Outcome::Stop);
        }

        let Ok(target_group_id) = fields[0].parse::<i64>() else {
            return Ok(Outcome::Stop);
        };
        let _chat_guard = self.chat_lock(target_group_id).lock().await;
        let may_bind = target_group_id < 0
            && !self.has_departed(target_group_id)
            && (if self.cfg.public_mode {
                // Hosting the bot grants no right to redirect another group's messages.
                self.member_can_restrict(target_group_id, from.id).await
            } else {
                self.can_restrict_in_group_live(target_group_id, from.id)
                    .await
            });
        if !may_bind {
            let _ = self
                .send_html_message(
                    msg.chat.id,
                    msg.message_thread_id,
                    "权限不足：只有该目标群具备封禁/限制成员权限的管理员才能绑定审计日志。"
                        .to_owned(),
                    true,
                    None,
                )
                .await;
            return Ok(Outcome::Stop);
        }

        let disable = match fields.get(1) {
            None => false,
            Some(value) if value.eq_ignore_ascii_case("off") => true,
            Some(_) => return Ok(Outcome::Stop),
        };
        let new_target = if disable { Some(0) } else { Some(msg.chat.id) };
        if let Err(err) = self
            .store
            .update_chat_policy(target_group_id, |p| {
                p.audit_chat_id = new_target;
            })
            .await
        {
            warn!(error = %self.cfg.redact(&err), "persist bindlog policy failed");
            return Ok(Outcome::Stop);
        }

        let reply = if disable {
            format!("已关闭群组 <code>{target_group_id}</code> 的审计卡推送（恢复纯静默处置）。")
        } else {
            format!(
                "已将群组 <code>{target_group_id}</code> 的拦截审计卡绑定到当前会话 (<code>{}</code>)。",
                msg.chat.id
            )
        };
        self.send_html_message(msg.chat.id, msg.message_thread_id, reply, true, None)
            .await?;
        Ok(Outcome::Stop)
    }

    /// `/mode <ban|mute|delete>` inside a group (or `/mode <group_id> <ban|mute|delete>` in DM).
    async fn handle_mode_command(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(msg) = ctx.effective_message() else {
            return Ok(Outcome::Continue);
        };
        let Some(ref from) = msg.from else {
            return Ok(Outcome::Stop);
        };
        let args = ctx.command().map(|c| c.args).unwrap_or("");
        let fields: Vec<&str> = args.split_whitespace().collect();

        let (target_group_id, mode_raw) = if msg.chat.r#type == "private" {
            if fields.len() != 2 {
                return Ok(Outcome::Stop);
            }
            let Ok(gid) = fields[0].parse::<i64>() else {
                return Ok(Outcome::Stop);
            };
            (gid, fields[1])
        } else {
            if fields.len() != 1 {
                return Ok(Outcome::Stop);
            }
            (msg.chat.id, fields[0])
        };

        let Ok(action) = PunishAction::parse(mode_raw) else {
            return Ok(Outcome::Stop);
        };
        let _chat_guard = self.chat_lock(target_group_id).lock().await;
        if target_group_id >= 0
            || self.has_departed(target_group_id)
            || !self
                .can_restrict_in_group_live(target_group_id, from.id)
                .await
        {
            return Ok(Outcome::Stop);
        }

        if let Err(err) = self
            .store
            .update_chat_policy(target_group_id, |p| {
                p.punish_action = Some(action);
            })
            .await
        {
            warn!(error = %self.cfg.redact(&err), "persist mode policy failed");
            return Ok(Outcome::Stop);
        }

        self.send_html_message(
            msg.chat.id,
            msg.message_thread_id,
            format!("已将群组 <code>{target_group_id}</code> 的反广告处置模式设为 <code>{action}</code>。"),
            true,
            None,
        )
        .await?;
        Ok(Outcome::Stop)
    }

    /// Lifecycle handler (`my_chat_member`): checks required permissions on join and cleans
    /// cached/stored group data on kick/leave.
    async fn handle_my_chat_member(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(ref upd) = ctx.update().my_chat_member else {
            return Ok(Outcome::Continue);
        };
        if upd.chat.r#type != "group" && upd.chat.r#type != "supergroup" {
            return Ok(Outcome::Stop);
        }
        let chat_id = upd.chat.id;

        let _chat_guard = self.chat_lock(chat_id).lock().await;
        let departed = outside_group(&upd.new_chat_member);
        let can_delete = match &upd.new_chat_member {
            ChatMember::ChatMemberOwner(_) => true,
            ChatMember::ChatMemberAdministrator(admin) => admin.can_delete_messages,
            _ => false,
        };
        let should_prompt = {
            let mut groups = self.membership.lock().expect("membership lock poisoned");
            let state = groups.entry(chat_id).or_default();
            let event = (upd.date, ctx.update_id());
            if state.last_event.is_some_and(|last| event <= last) {
                return Ok(Outcome::Stop);
            }
            if departed || state.departed {
                state.prompted = false;
            }
            state.last_event = Some(event);
            state.departed = departed;
            if !departed && !can_delete && !state.prompted {
                state.prompted = true;
                true
            } else {
                false
            }
        };
        self.chat_meta
            .write()
            .expect("metadata lock poisoned")
            .remove(&chat_id);
        if departed {
            self.rate_buckets
                .lock()
                .expect("rate lock poisoned")
                .remove(&chat_id);
            if self.cfg.public_mode {
                self.store.purge_chat(chat_id);
                if let Err(err) = self.store.flush().await {
                    warn!(chat_id, error = %self.cfg.redact(&err), "persist departed group cleanup failed");
                }
            }
        } else if should_prompt {
            let hint = format!(
                "👋 感谢拉入 <b>vmbot-rs</b>（群ID：<code>{chat_id}</code>）。请授予 <b>删除消息</b> 权限，使用封禁或禁言模式时也请授予 <b>封禁用户</b> 权限。"
            );
            let _ = self
                .send_html_message(chat_id, None, hint, true, None)
                .await;
        }

        Ok(Outcome::Stop)
    }

    async fn handle_group_message(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(msg) = ctx.effective_message() else {
            return Ok(Outcome::Continue);
        };
        if is_pure_service_event(msg) {
            return Ok(Outcome::Stop);
        }

        // Exempt automatic forwards from the group's own linked broadcast channel & anonymous group admins.
        if msg.is_automatic_forward == Some(true) {
            return Ok(Outcome::Stop);
        }
        if let Some(ref sc) = msg.sender_chat
            && sc.id == msg.chat.id
        {
            return Ok(Outcome::Stop);
        }

        if let Some(ref from) = msg.from
            && let Some(me) = self.bot_identity().await
            && from.id == me.id
        {
            return Ok(Outcome::Stop);
        }

        let _chat_guard = self.chat_lock(msg.chat.id).lock().await;
        if self.has_departed(msg.chat.id) {
            return Ok(Outcome::Stop);
        }
        let meta = self.resolve_chat_meta(msg.chat.id).await;
        if !meta.complete {
            // Without linked-chat and admin metadata, moderation can misclassify
            // official announcements. Also skip trust progression on these updates.
            return Ok(Outcome::Stop);
        }
        if let Some(ref sc) = msg.sender_chat
            && (meta.linked_chat_id == Some(sc.id)
                || self.store.is_sender_chat_allowed(msg.chat.id, sc.id))
        {
            return Ok(Outcome::Stop);
        }

        let mut approved_count = 0usize;
        if let Some(ref from) = msg.from {
            if meta.admins.contains(&from.id) || self.cfg.owner_ids.contains(&from.id) {
                return Ok(Outcome::Stop);
            }
            let (rec, trusted) = self.store.lookup_member(msg.chat.id, from.id);
            if trusted {
                return Ok(Outcome::Stop);
            }
            approved_count = rec.approved_count;
        }

        let allow_remote_l1 = self.allow_l1_lookup(msg.chat.id);
        let verdict = self
            .detector
            .evaluate(
                EvalInput {
                    message: msg,
                    linked_chat_id: meta.linked_chat_id,
                    chat_meta_complete: meta.complete,
                    approved_messages: approved_count,
                    cas_enabled: self.cfg.cas_enabled,
                    bio_check_enabled: self.cfg.bio_check_enabled,
                    block_personal_channel_first_msg: self.cfg.block_personal_channel_on_first_msg,
                    allow_remote_l1,
                },
                Some(self),
            )
            .await;

        if !verdict.spam {
            // Only advance trust ladder on fresh (non-edited) messages from human members.
            if ctx.kind() == UpdateKind::Message
                && let Some(ref from) = msg.from
                && !from.is_bot
            {
                self.store.record_clean_message(msg.chat.id, from.id);
            }
            return Ok(Outcome::Stop);
        }

        self.enforce_and_audit(msg, &verdict).await;
        Ok(Outcome::Stop)
    }

    async fn enforce_and_audit(&self, msg: &Message, verdict: &Verdict) {
        let chat_id = msg.chat.id;
        let punish = self.effective_punish_action(chat_id);

        let deleted = confirmed(
            self.bot
                .delete_message(&DeleteMessageParams::new(chat_id, msg.message_id))
                .await,
            "deleteMessage",
        );
        let mut action_taken = String::from(if deleted { "deleted" } else { "delete failed" });
        let mut reversal_action = None;

        if let Some(ref sender) = msg.sender_chat {
            if punish == PunishAction::Ban {
                let params = BanChatSenderChatParams::new(chat_id, sender.id);
                if confirmed(
                    self.bot.ban_chat_sender_chat(&params).await,
                    "banChatSenderChat",
                ) {
                    action_taken.push_str(" + banned_sender_chat");
                    reversal_action = Some(("unbanchat", sender.id));
                }
            }
        } else if let Some(ref from) = msg.from {
            self.store.reset_member(chat_id, from.id);
            match punish {
                PunishAction::Ban => {
                    let params = BanChatMemberParams::new(chat_id, from.id).revoke_messages(true);
                    if confirmed(self.bot.ban_chat_member(&params).await, "banChatMember") {
                        action_taken.push_str(" + banned");
                        reversal_action = Some(("unban", from.id));
                    }
                }
                PunishAction::Mute => {
                    let secs = self.cfg.mute_duration.as_secs() as i64;
                    let params =
                        RestrictChatMemberParams::new(chat_id, from.id, muted_permissions())
                            .use_independent_chat_permissions(true)
                            .until_date(now_unix() + secs);
                    if confirmed(
                        self.bot.restrict_chat_member(&params).await,
                        "restrictChatMember",
                    ) {
                        action_taken.push_str(&format!(" + muted({secs}s)"));
                        reversal_action = Some(("unmute", from.id));
                    }
                }
                PunishAction::Delete if deleted => {
                    reversal_action = Some(("trust", from.id));
                }
                PunishAction::Delete => {}
            }
        }

        self.store
            .record_block(chat_id, msg.chat.title.as_deref(), verdict.rule);

        let Some(audit_chat_id) = self.effective_audit_chat_id(chat_id) else {
            return;
        };

        let (card_html, markup) =
            self.build_audit_card(msg, verdict, &action_taken, reversal_action);
        if let Err(err) = self
            .send_html_message(audit_chat_id, None, card_html, true, markup)
            .await
        {
            warn!(audit_chat_id, error = %self.cfg.redact(&err.to_string()), "send audit card failed");
        }
    }

    fn build_audit_card(
        &self,
        msg: &Message,
        verdict: &Verdict,
        action_taken: &str,
        reversal: Option<(&'static str, i64)>,
    ) -> (String, Option<InlineKeyboardMarkup>) {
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
            format!("频道马甲 {title} (<code>{}</code>)", sc.id)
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
            "未知发送者".to_owned()
        };

        let raw_snippet = msg
            .text
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| msg.caption.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or("[非文本消息]");
        let snippet = crate::detector::truncate_chars(raw_snippet, 160);

        let mut html = String::from("🛡 <b>vmbot-rs 静默拦截审计</b>\n");
        html.push_str(&format!(
            "• 群组：<b>{chat_label}</b> (<code>{}</code>)\n",
            msg.chat.id
        ));
        html.push_str(&format!("• 对象：{sender_label}\n"));
        html.push_str(&format!(
            "• 命中规则：<code>{}</code> ({})\n",
            escape_html(verdict.rule),
            escape_html(&verdict.reason)
        ));
        if !verdict.evidence.is_empty() {
            html.push_str(&format!(
                "• 证据摘要：<code>{}</code>\n",
                escape_html(&verdict.evidence)
            ));
        }
        html.push_str(&format!(
            "• 处置状态：<code>{}</code>\n",
            escape_html(action_taken)
        ));
        html.push_str(&format!("• 内容快照：<pre>{}</pre>", escape_html(&snippet)));

        let Some((rev_verb, target_id)) = reversal else {
            return (html, None);
        };

        let unban_cb = format!("vmb:{rev_verb}:{}:{target_id}", msg.chat.id);
        let keep_cb = format!("vmb:keep:{}:0", msg.chat.id);

        let btn_recover = InlineKeyboardButton {
            text: "✅ 误杀解封并加白".to_owned(),
            callback_data: Some(unban_cb),
            ..Default::default()
        };
        let btn_keep = InlineKeyboardButton {
            text: "🔒 维持处置".to_owned(),
            callback_data: Some(keep_cb),
            ..Default::default()
        };
        let kb = InlineKeyboardMarkup {
            inline_keyboard: vec![vec![btn_recover, btn_keep]],
            force_reply: None,
        };
        (html, Some(kb))
    }

    async fn handle_audit_callback(&self, ctx: Arc<Context>) -> Result<Outcome, tgbot_rs::Error> {
        let Some(ref cb) = ctx.update().callback_query else {
            return Ok(Outcome::Continue);
        };
        let Some((action, target_chat_id, target_id)) = parse_audit_callback(cb) else {
            return Ok(Outcome::Continue);
        };

        let _chat_guard = self.chat_lock(target_chat_id).lock().await;
        let origin_msg = match cb.message.as_ref() {
            Some(MaybeInaccessibleMessage::Message(msg))
                if !self.has_departed(target_chat_id)
                    && self.effective_audit_chat_id(target_chat_id) == Some(msg.chat.id)
                    && msg.reply_markup.as_ref().is_some_and(|markup| {
                        cb.data
                            .as_deref()
                            .is_some_and(|data| markup_contains_callback(markup, data))
                    }) =>
            {
                msg
            }
            _ => {
                self.answer_cb_alert(&cb.id, "审计会话或按钮校验未通过")
                    .await;
                return Ok(Outcome::Stop);
            }
        };

        // 2. Real-time privilege verification: non-Owner must be an active admin with `can_restrict_members`.
        if !self
            .can_restrict_in_group_live(target_chat_id, cb.from.id)
            .await
        {
            self.answer_cb_alert(&cb.id, "无权限：需具备该群封禁/限制成员管理员权限")
                .await;
            return Ok(Outcome::Stop);
        }

        let operator = cb
            .from
            .username
            .as_deref()
            .filter(|u| !u.is_empty())
            .map(|u| format!("@{u}"))
            .unwrap_or_else(|| cb.from.first_name.clone());

        // 3. Execute exact reversal first; NEVER whitelist or report success if reversal fails!
        let status_suffix = match action {
            "unban" => {
                let params =
                    UnbanChatMemberParams::new(target_chat_id, target_id).only_if_banned(true);
                if !confirmed(self.bot.unban_chat_member(&params).await, "unbanChatMember") {
                    self.answer_cb_alert(&cb.id, "解封 API 调用失败，请检查机器人管理员权限")
                        .await;
                    return Ok(Outcome::Stop);
                }
                if let Err(err) = self
                    .store
                    .set_whitelisted(target_chat_id, target_id, true)
                    .await
                {
                    warn!(error = %self.cfg.redact(&err), "whitelist flush after unban failed");
                    self.answer_cb_alert(&cb.id, "状态落盘失败，请重试").await;
                    return Ok(Outcome::Stop);
                }
                self.store.record_unban(target_chat_id);
                format!(
                    "\n\n✅ <b>已解封并加入信任白名单</b>（操作人：{}）",
                    escape_html(&operator)
                )
            }
            "unmute" => {
                let params =
                    RestrictChatMemberParams::new(target_chat_id, target_id, unmuted_permissions())
                        .use_independent_chat_permissions(true);
                if !confirmed(
                    self.bot.restrict_chat_member(&params).await,
                    "restrictChatMember",
                ) {
                    self.answer_cb_alert(&cb.id, "解除禁言 API 调用失败，请检查机器人管理员权限")
                        .await;
                    return Ok(Outcome::Stop);
                }
                if let Err(err) = self
                    .store
                    .set_whitelisted(target_chat_id, target_id, true)
                    .await
                {
                    warn!(error = %self.cfg.redact(&err), "whitelist flush after unmute failed");
                    self.answer_cb_alert(&cb.id, "状态落盘失败，请重试").await;
                    return Ok(Outcome::Stop);
                }
                self.store.record_unban(target_chat_id);
                format!(
                    "\n\n✅ <b>已解除禁言并加入信任白名单</b>（操作人：{}）",
                    escape_html(&operator)
                )
            }
            "trust" => {
                if let Err(err) = self
                    .store
                    .set_whitelisted(target_chat_id, target_id, true)
                    .await
                {
                    warn!(error = %self.cfg.redact(&err), "whitelist flush failed");
                    self.answer_cb_alert(&cb.id, "状态落盘失败，请重试").await;
                    return Ok(Outcome::Stop);
                }
                self.store.record_unban(target_chat_id);
                format!(
                    "\n\n✅ <b>已加入信任白名单</b>（操作人：{}）",
                    escape_html(&operator)
                )
            }
            "unbanchat" => {
                let params = UnbanChatSenderChatParams::new(target_chat_id, target_id);
                if !confirmed(
                    self.bot.unban_chat_sender_chat(&params).await,
                    "unbanChatSenderChat",
                ) {
                    self.answer_cb_alert(&cb.id, "解封频道身份失败，请检查机器人管理员权限")
                        .await;
                    return Ok(Outcome::Stop);
                }
                if let Err(err) = self
                    .store
                    .allow_sender_chat(target_chat_id, target_id)
                    .await
                {
                    warn!(error = %self.cfg.redact(&err), "allow_sender_chat flush failed");
                    self.answer_cb_alert(&cb.id, "状态落盘失败，请重试").await;
                    return Ok(Outcome::Stop);
                }
                self.store.record_unban(target_chat_id);
                format!(
                    "\n\n✅ <b>已解封该频道身份并加白</b>（操作人：{}）",
                    escape_html(&operator)
                )
            }
            "keep" => format!(
                "\n\n🔒 <b>已确认维持拦截</b>（复核人：{}）",
                escape_html(&operator)
            ),
            _ => return Ok(Outcome::Continue),
        };

        {
            let msg = origin_msg;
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
            .answer_callback_query(&AnswerCallbackQueryParams::new(&cb.id).text("操作已生效"))
            .await;
        Ok(Outcome::Stop)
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
        matches!(
            self.bot
                .get_chat_member(&GetChatMemberParams::new(chat_id, user_id))
                .await,
            Ok(ChatMember::ChatMemberOwner(_) | ChatMember::ChatMemberAdministrator(_))
        )
    }

    /// Strict live check required for sensitive actions (audit unban/unmute, `/trust`, `/bindlog`, `/mode`):
    /// global `owner_ids` pass immediately; everyone else MUST pass an immediate `getChatMember`
    /// check showing `ChatMemberOwner` or `ChatMemberAdministrator` with `can_restrict_members == true`.
    async fn can_restrict_in_group_live(&self, chat_id: i64, user_id: i64) -> bool {
        if self.cfg.owner_ids.contains(&user_id) {
            return true;
        }
        self.member_can_restrict(chat_id, user_id).await
    }

    async fn member_can_restrict(&self, chat_id: i64, user_id: i64) -> bool {
        match self
            .bot
            .get_chat_member(&GetChatMemberParams::new(chat_id, user_id))
            .await
        {
            Ok(ChatMember::ChatMemberOwner(_)) => true,
            Ok(ChatMember::ChatMemberAdministrator(admin)) => admin.can_restrict_members,
            _ => false,
        }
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
            .get_chat_administrators(&GetChatAdministratorsParams::new(chat_id))
            .await
        {
            for member in admins {
                match member {
                    ChatMember::ChatMemberOwner(owner) => {
                        meta.admins.insert(owner.user.id);
                    }
                    ChatMember::ChatMemberAdministrator(admin) => {
                        meta.admins.insert(admin.user.id);
                    }
                    _ => {}
                }
            }
        }

        // Only cache for the full 10m TTL when `getChat` succeeded; otherwise retry on next message.
        if meta.complete {
            meta.expires_at = Some(now + CHAT_META_CACHE_TTL);
            if let Ok(mut guard) = self.chat_meta.write() {
                guard.insert(chat_id, meta.clone());
            }
        }
        meta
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
    let valid_target = match action {
        "keep" => target_id == 0,
        "unbanchat" => target_id < 0,
        _ => target_id > 0,
    };
    if chat_id >= 0 || !valid_target || parts.next().is_some() {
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

fn confirmed(result: Result<bool, tgbot_rs::Error>, method: &str) -> bool {
    if matches!(result, Ok(true)) {
        return true;
    }
    warn!(method, "Telegram did not confirm moderation action");
    false
}

fn muted_permissions() -> ChatPermissions {
    all_chat_permissions(false)
}

fn unmuted_permissions() -> ChatPermissions {
    all_chat_permissions(true)
}

fn all_chat_permissions(value: bool) -> ChatPermissions {
    let value = Some(value);
    ChatPermissions {
        can_send_messages: value,
        can_send_audios: value,
        can_send_documents: value,
        can_send_photos: value,
        can_send_videos: value,
        can_send_video_notes: value,
        can_send_voice_notes: value,
        can_send_polls: value,
        can_send_other_messages: value,
        can_add_web_page_previews: value,
        can_react_to_messages: value,
        can_edit_tag: value,
        can_change_info: value,
        can_invite_users: value,
        can_pin_messages: value,
        can_manage_topics: value,
    }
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
        || msg.poll.is_some();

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
    use tgbot_ext::{MockTransport, decode_update_value};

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

    fn setup_common_mocks(mock: &MockTransport, group_id: i64, linked_channel_id: Option<i64>) {
        mock.on_method("getMe", |_| {
            Ok(serde_json::json!({
                "id": 999000,
                "is_bot": true,
                "first_name": "vmbot-rs"
            }))
        });
        mock.on_method("getChat", move |body| {
            let cid = body["chat_id"].as_i64().unwrap_or(0);
            if cid == group_id {
                Ok(minimal_chat_full_info(
                    group_id,
                    "supergroup",
                    linked_channel_id,
                ))
            } else {
                Ok(minimal_chat_full_info(cid, "private", None))
            }
        });
        mock.on_method("getChatAdministrators", |_| {
            Ok(serde_json::json!([
                {
                    "status": "creator",
                    "user": { "id": 1000, "is_bot": false, "first_name": "GroupOwner" },
                    "is_anonymous": false
                }
            ]))
        });
        mock.on_method("deleteMessage", |_| Ok(serde_json::json!(true)));
        mock.on_method("banChatMember", |_| Ok(serde_json::json!(true)));
        mock.on_method("banChatSenderChat", |_| Ok(serde_json::json!(true)));
        mock.on_method("restrictChatMember", |_| Ok(serde_json::json!(true)));
        mock.on_method("sendMessage", |body| {
            Ok(serde_json::json!({
                "message_id": 700,
                "date": 1765000000,
                "chat": { "id": body["chat_id"], "type": "private" },
                "text": body["text"]
            }))
        });
        mock.on_method("editMessageText", |_| Ok(serde_json::json!(true)));
        mock.on_method("answerCallbackQuery", |_| Ok(serde_json::json!(true)));
    }

    #[tokio::test]
    async fn e2e_exempts_linked_channel_and_fails_open_on_meta_error_while_banning_external_ads() {
        let group_id = -100555;
        let linked_id = -100777;
        let rogue_channel_id = -100888;
        let mock = MockTransport::new();
        setup_common_mocks(&mock, group_id, Some(linked_id));

        // 1) Simulate transient `getChat` error on very first message -> must skip enforcement (fail-open)!
        mock.enqueue_transport_error("getChat", "temporary network hiccup");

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
        let bot = Bot::with_transport("123:TEST", Arc::new(mock.clone()));
        let (_svc, app) = GuardService::build(cfg, bot, store, None);

        let rogue_post = decode_update_value(&serde_json::json!({
            "update_id": 1,
            "message": {
                "message_id": 50,
                "date": 1765000000,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPS Group" },
                "sender_chat": { "id": rogue_channel_id, "type": "channel", "title": "Casino Ads" },
                "text": "hello"
            }
        }))
        .unwrap();

        // First attempt hits queued `getChat` error -> conservatively skipped (0 deletions)!
        app.process_update(rogue_post.clone()).await.unwrap();
        assert!(mock.calls_for("deleteMessage").is_empty());

        // 2) Next message from the group's official `linked_chat_id` -> `getChat` succeeds and exempts it!
        let linked_post = decode_update_value(&serde_json::json!({
            "update_id": 2,
            "message": {
                "message_id": 51,
                "date": 1765000001,
                "chat": { "id": group_id, "type": "supergroup", "title": "VPS Group" },
                "sender_chat": { "id": linked_id, "type": "channel", "title": "Official Channel" },
                "text": "Official announcement"
            }
        }))
        .unwrap();
        app.process_update(linked_post).await.unwrap();
        assert!(mock.calls_for("deleteMessage").is_empty());

        // 3) Rogue unapproved channel post now gets deleted + `banChatSenderChat` + audit card sent!
        app.process_update(rogue_post).await.unwrap();
        assert_eq!(mock.calls_for("deleteMessage").len(), 1);
        assert_eq!(mock.calls_for("banChatSenderChat").len(), 1);
        let audit_msgs = mock.calls_for("sendMessage");
        assert_eq!(audit_msgs.len(), 1);
        assert_eq!(audit_msgs[0]["chat_id"], serde_json::json!(9001));
    }

    #[tokio::test]
    async fn e2e_audit_button_verifies_live_admin_rights_reverses_mute_and_aborts_on_api_failure() {
        let group_id = -100666;
        let audit_id = -100999;
        let victim_id = 333;
        let mock = MockTransport::new();
        setup_common_mocks(&mock, group_id, None);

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
        let bot = Bot::with_transport("123:TEST", Arc::new(mock.clone()));
        let (_svc, app) = GuardService::build(cfg, bot, store.clone(), None);

        let expected_cb = format!("vmb:unmute:{group_id}:{victim_id}");
        let callback_json = |uid: i64, clicker_id: i64| {
            serde_json::json!({
                "update_id": uid,
                "callback_query": {
                    "id": format!("cb_{uid}"),
                    "from": { "id": clicker_id, "is_bot": false, "first_name": "Mod" },
                    "chat_instance": "inst",
                    "data": expected_cb,
                    "message": {
                        "message_id": 88,
                        "date": 1765000010,
                        "chat": { "id": audit_id, "type": "supergroup" },
                        "text": "Audit card",
                        "reply_markup": {
                            "inline_keyboard": [[
                                { "text": "✅ 误杀解封并加白", "callback_data": expected_cb }
                            ]]
                        }
                    }
                }
            })
        };
        let make_cb_update =
            |uid, clicker_id| decode_update_value(&callback_json(uid, clicker_id)).unwrap();

        for case in [
            "wrong_chat",
            "missing_message",
            "missing_markup",
            "mismatched_button",
        ] {
            let mut update = callback_json(9, 1000);
            let callback = &mut update["callback_query"];
            match case {
                "wrong_chat" => callback["message"]["chat"]["id"] = serde_json::json!(-123),
                "missing_message" => {
                    callback.as_object_mut().unwrap().remove("message");
                }
                "missing_markup" => {
                    callback["message"]
                        .as_object_mut()
                        .unwrap()
                        .remove("reply_markup");
                }
                "mismatched_button" => {
                    callback["message"]["reply_markup"]["inline_keyboard"][0][0]["callback_data"] =
                        serde_json::json!("other")
                }
                _ => unreachable!(),
            }
            app.process_update(decode_update_value(&update).unwrap())
                .await
                .unwrap();
        }
        assert!(mock.calls_for("getChatMember").is_empty());
        assert!(mock.calls_for("restrictChatMember").is_empty());
        assert!(!store.lookup_member(group_id, victim_id).1);

        // 1) Non-admin or admin WITHOUT `can_restrict_members` -> rejected!
        mock.enqueue_ok(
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
                "can_delete_stories": false,
                "can_send_welcome_messages": false
            }),
        );
        app.process_update(make_cb_update(10, 2001)).await.unwrap();
        assert!(!store.lookup_member(group_id, victim_id).1);
        assert!(mock.calls_for("restrictChatMember").is_empty());

        // 2) Real admin with `can_restrict_members: true`, BUT Telegram `restrictChatMember` fails -> must NOT whitelist!
        mock.enqueue_ok(
            "getChatMember",
            serde_json::json!({
                "status": "administrator",
                "user": { "id": 2002, "is_bot": false, "first_name": "SeniorMod" },
                "can_be_edited": false,
                "is_anonymous": false,
                "can_manage_chat": true,
                "can_delete_messages": true,
                "can_manage_video_chats": false,
                "can_restrict_members": true,
                "can_promote_members": false,
                "can_change_info": false,
                "can_invite_users": true,
                "can_post_stories": false,
                "can_edit_stories": false,
                "can_delete_stories": false,
                "can_send_welcome_messages": false
            }),
        );
        mock.enqueue_api_error("restrictChatMember", 400, "Bad Request: not enough rights");
        app.process_update(make_cb_update(11, 2002)).await.unwrap();
        assert!(!store.lookup_member(group_id, victim_id).1);
        assert!(mock.calls_for("editMessageText").is_empty());

        let creator = serde_json::json!({
            "status": "creator",
            "user": { "id": 1000, "is_bot": false, "first_name": "Owner" },
            "is_anonymous": false
        });
        mock.enqueue_ok("getChatMember", creator.clone());
        mock.enqueue_ok("restrictChatMember", false);
        app.process_update(make_cb_update(12, 1000)).await.unwrap();
        assert!(!store.lookup_member(group_id, victim_id).1);
        assert!(mock.calls_for("editMessageText").is_empty());
        assert_eq!(
            mock.calls_for("answerCallbackQuery").last().unwrap()["show_alert"],
            true
        );

        // 3) Real admin + `restrictChatMember` succeeds -> lifts mute, whitelists user, edits card!
        mock.enqueue_ok(
            "getChatMember",
            serde_json::json!({
                "status": "creator",
                "user": { "id": 1000, "is_bot": false, "first_name": "Owner" },
                "is_anonymous": false
            }),
        );
        app.process_update(make_cb_update(13, 1000)).await.unwrap();
        assert!(store.lookup_member(group_id, victim_id).1);
        let actions = mock.calls_for("restrictChatMember");
        assert_eq!(actions.len(), 3);
        assert_eq!(actions[2]["use_independent_chat_permissions"], true);
        let granted = actions[2]["permissions"].as_object().unwrap();
        assert_eq!(granted.len(), 16);
        assert!(granted.values().all(|permission| *permission == true));
        assert_eq!(mock.calls_for("editMessageText").len(), 1);
    }

    #[tokio::test]
    async fn e2e_public_mode_isolates_audit_cards_until_group_admin_runs_bindlog() {
        let group_id = -100321;
        let host_owner_chat = 888000;
        let external_admin_dm = 555111;
        let mock = MockTransport::new();
        setup_common_mocks(&mock, group_id, None);
        mock.on_method("getChatMember", move |body| {
            let user_id = body["user_id"].as_i64().unwrap();
            Ok(serde_json::json!({
                "status": if user_id == external_admin_dm { "creator" } else { "member" },
                "user": { "id": user_id, "is_bot": false, "first_name": "User" },
                "is_anonymous": false
            }))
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
        let bot = Bot::with_transport("123:TEST", Arc::new(mock.clone()));
        let (_svc, app) = GuardService::build(cfg, bot, store.clone(), None);

        let spam = decode_update_value(&serde_json::json!({
            "update_id": 1,
            "message": {
                "message_id": 9,
                "date": 1765000000,
                "chat": { "id": group_id, "type": "supergroup", "title": "Stranger Group" },
                "from": { "id": 77, "is_bot": false, "first_name": "AdBot" },
                "text": "点我头像看福利"
            }
        }))
        .unwrap();

        // In PUBLIC_MODE, unbound third-party group spam is silently deleted+banned WITHOUT leaking an audit card to `host_owner_chat`!
        app.process_update(spam.clone()).await.unwrap();
        assert_eq!(mock.calls_for("deleteMessage").len(), 1);
        assert!(mock.calls_for("sendMessage").is_empty());

        let host_bind = decode_update_value(&serde_json::json!({
            "update_id": 2,
            "message": {
                "message_id": 1, "date": 1765000005,
                "chat": { "id": host_owner_chat, "type": "private" },
                "from": { "id": host_owner_chat, "is_bot": false, "first_name": "Host" },
                "text": format!("/bindlog {group_id}")
            }
        }))
        .unwrap();
        app.process_update(host_bind).await.unwrap();
        assert!(store.chat_policy(group_id).audit_chat_id.is_none());
        assert_eq!(mock.calls_for("sendMessage").len(), 1); // Permission denial only.
        app.process_update(spam.clone()).await.unwrap();
        assert_eq!(mock.calls_for("sendMessage").len(), 1);

        // Now external group owner binds their own DM via `/bindlog -100321`!
        let bind_cmd = decode_update_value(&serde_json::json!({
            "update_id": 2,
            "message": {
                "message_id": 1,
                "date": 1765000005,
                "chat": { "id": external_admin_dm, "type": "private" },
                "from": { "id": external_admin_dm, "is_bot": false, "first_name": "ExtOwner" },
                "text": format!("/bindlog {group_id}")
            }
        }))
        .unwrap();
        app.process_update(bind_cmd).await.unwrap();
        assert_eq!(mock.calls_for("sendMessage").len(), 2);

        // Subsequent spam in `group_id` sends the audit card exclusively to `external_admin_dm`!
        app.process_update(spam).await.unwrap();
        let sent = mock.calls_for("sendMessage");
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[2]["chat_id"], serde_json::json!(external_admin_dm));
    }

    #[tokio::test]
    async fn e2e_trust_ladder_promotion_and_edited_message_anti_swap() {
        let group_id = -100444;
        let user_id = 601;
        let mock = MockTransport::new();
        setup_common_mocks(&mock, group_id, None);

        let cfg = Config {
            bot_token: "123:TEST".into(),
            trust_threshold: 2,
            cas_enabled: false,
            bio_check_enabled: false,
            ..Config::default()
        };
        let store = Arc::new(Store::open(None, 2).unwrap());
        let bot = Bot::with_transport("123:TEST", Arc::new(mock.clone()));
        let (_svc, app) = GuardService::build(cfg, bot, store.clone(), None);

        // 1st clean message -> approved_count = 1 (not yet trusted).
        let clean1 = decode_update_value(&serde_json::json!({
            "update_id": 1,
            "message": {
                "message_id": 101,
                "date": 1765000000,
                "chat": { "id": group_id, "type": "supergroup" },
                "from": { "id": user_id, "is_bot": false, "first_name": "Bob" },
                "text": "hello everyone"
            }
        }))
        .unwrap();
        app.process_update(clean1).await.unwrap();
        assert!(!store.lookup_member(group_id, user_id).1);

        // User tries editing message 101 into a disguised text_link BEFORE reaching threshold -> caught!
        let edited_swap = decode_update_value(&serde_json::json!({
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
        .unwrap();
        app.process_update(edited_swap).await.unwrap();
        assert_eq!(mock.calls_for("deleteMessage").len(), 1);
        assert_eq!(mock.calls_for("banChatMember").len(), 1);
        // Trust progress was reset on spam hit!
        assert_eq!(store.lookup_member(group_id, user_id).0.approved_count, 0);

        // Another user sends 2 clean messages -> promotes to trusted -> subsequent link is exempted!
        let trusted_uid = 602;
        for (uid, mid) in [(3, 201), (4, 202)] {
            let u = decode_update_value(&serde_json::json!({
                "update_id": uid,
                "message": {
                    "message_id": mid,
                    "date": 1765000010,
                    "chat": { "id": group_id, "type": "supergroup" },
                    "from": { "id": trusted_uid, "is_bot": false, "first_name": "Alice" },
                    "text": "genuine technical discussion"
                }
            }))
            .unwrap();
            app.process_update(u).await.unwrap();
        }
        assert!(store.lookup_member(group_id, trusted_uid).1);

        let trusted_link = decode_update_value(&serde_json::json!({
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
        .unwrap();
        app.process_update(trusted_link).await.unwrap();
        // Still only 1 deleteMessage call (from user 601 earlier)!
        assert_eq!(mock.calls_for("deleteMessage").len(), 1);
    }

    #[tokio::test]
    async fn e2e_my_chat_member_prompts_missing_delete_perm_and_purges_on_kick() {
        let group_id = -100222;
        let mock = MockTransport::new();
        setup_common_mocks(&mock, group_id, None);

        let cfg = Config {
            bot_token: "123:TEST".into(),
            public_mode: true,
            ..Config::default()
        };
        let store = Arc::new(Store::open(None, 3).unwrap());
        store.record_clean_message(group_id, 42);
        let bot = Bot::with_transport("123:TEST", Arc::new(mock.clone()));
        let (_svc, app) = GuardService::build(cfg, bot, store.clone(), None);

        // Added as regular member (left -> member) -> sends 1 onboarding permission reminder!
        let joined = decode_update_value(&serde_json::json!({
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
        .unwrap();
        app.process_update(joined.clone()).await.unwrap();
        app.process_update(joined.clone()).await.unwrap();
        assert_eq!(mock.calls_for("sendMessage").len(), 1);

        // Removed from group -> purges stored member data in public_mode!
        let kicked = decode_update_value(&serde_json::json!({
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
        .unwrap();
        app.process_update(kicked).await.unwrap();
        app.process_update(joined).await.unwrap();
        assert_eq!(mock.calls_for("sendMessage").len(), 1);
        assert_eq!(store.lookup_member(group_id, 42).0.approved_count, 0);
    }
}
