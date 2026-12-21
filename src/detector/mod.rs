//! L0 structural protocol checks (`external_reply`, `sender_chat`, `story`,
//! disguised `text_link`, display-name ad billboards, profit-template & obfuscated
//! funnel keywords) and L1 newcomer/joiner profile (`GetChat` `bio` / `personal_chat`
//! + `@handle` CTA funnels + CAS cloud blacklist) cascade.

pub mod normalize;

use std::borrow::Borrow;
use std::future::Future;
use std::pin::Pin;

use tgbot_rs::types::{
    Chat, ChatFullInfo, Contact, ExternalReplyInfo, InlineKeyboardMarkup, Message, MessageEntity,
    MessageOrigin, MessageOriginChannel, MessageOriginChat, MessageOriginUser, User,
};

use std::collections::HashSet;

use crate::store::{
    CompiledChatRules, CustomRuleKind, NewCandidateItem, normalize_custom_rule_value,
};
pub use normalize::{compact_text, normalize_text};

pub const RULE_EXTERNAL_REPLY: &str = "external_reply";
pub const RULE_SENDER_CHAT: &str = "sender_chat";
pub const RULE_FORWARDED_STORY: &str = "story_forward";
pub const RULE_HIDDEN_LINK: &str = "hidden_text_link";
pub const RULE_NEWCOMER_LINK: &str = "newcomer_invite_link";
pub const RULE_AD_KEYWORD: &str = "ad_keyword";
pub const RULE_DISPLAY_NAME_AD: &str = "display_name_ad";
pub const RULE_CONTACT_CARD: &str = "contact_card";
pub const RULE_INLINE_BOT_CARD: &str = "inline_bot_card";
pub const RULE_NEWCOMER_MEDIA: &str = "newcomer_media_lock";
pub const RULE_STICKER_PACK_AD: &str = "sticker_pack_ad";
pub const RULE_HANDLE_FUNNEL: &str = "handle_funnel";
pub const RULE_CAS_BAN: &str = "cas_blacklist";
pub const RULE_PROFILE_BIO_FUNNEL: &str = "profile_bio_channel";
pub const RULE_CUSTOM_KEYWORD: &str = "custom_keyword";
pub const RULE_CUSTOM_STICKER: &str = "custom_sticker_blacklist";
pub const RULE_CUSTOM_HANDLE: &str = "custom_handle_blacklist";
pub const RULE_MANUAL_SPAM: &str = "manual_spam";

const DEFAULT_MESSAGE_KEYWORDS: &[&str] = &[
    "看我简介",
    "看主页置顶",
    "点我头像看",
    "点击头像看",
    "看我头像简介",
    "个人简介有惊喜",
    "免费带单",
    "稳赚不赔",
    "日赚千元",
    "跑分",
    "跑分兼职",
    "跑分车队",
    "拿码来",
    "拿码收",
    "供码",
    "码商",
    "收款码兼职",
    "出租收款码",
    "租收款码",
    "卡商收卡",
    "银行卡代收",
    "代收代付",
    "洗u",
    "u商收u",
    "高价收u",
    "黑u白资",
    "博彩",
    "百家乐",
    "合约带单",
    "福利群",
    "吃瓜群",
    "私信领",
    "代实名",
    "裸聊",
    "约炮同城",
    "同城上门",
    "迷药",
    "赚麻了",
    "来钱就是快",
    "来钱就是筷",
    "来钱贼快",
    "无脑躺赚",
    // Black-market contraband & card/fraud terms
    "假钞",
    "假币",
    "一手假钞",
    "精仿母板",
    "可过机",
    "过验钞机",
    "包过市面",
    "验钞机",
    "点此贴纸",
    "真假难辨",
    "快递面交",
    "克隆卡",
    "复制卡",
    "盗刷",
    "cvv料",
    "轨道料",
    "查档",
    "开盒",
    "社工库",
    "迷奸",
    "听话水",
    "乖乖水",
    "checkmybio",
    "linkinbio",
    "clickmyprofile",
    "guaranteedprofit",
    "pumpchannel",
    // Russian / CIS
    "ссылкавпрофиле",
    "смотрипрофиль",
    "вшапкепрофиля",
    "заработокбезвложений",
    // Spanish / Portuguese / German
    "enlaceenbio",
    "miramibio",
    "linknabio",
    "olhameuperfil",
    "linkinmeinerbio",
    // Japanese / Korean
    "プロフ見て",
    "プロフィール見て",
    "프로필확인",
    "프로필링크",
];

const DEFAULT_BIO_KEYWORDS: &[&str] = &[
    "福利群",
    "资源群",
    "吃瓜群",
    "同城约",
    "十八禁",
    "博彩",
    "百家乐",
    "合约带单",
    "返佣",
    "跑分",
    "拿码来",
    "供码",
    "码商",
    "洗u",
    "代付",
    "代实名",
    "双向联系",
    "私信领",
    "赚麻了",
    "来钱就是快",
    "来钱就是筷",
    "搞钱路子",
    "暴利项目",
    "假钞",
    "假币",
    "精仿母板",
    "可过机",
    "验钞机",
    "克隆卡",
    "盗刷",
    "查档",
    "开盒",
    "社工库",
    "onlyfans",
    "vipchannel",
    "cryptosignal",
    "18plus",
    "приватканал",
    "сигналыкрипта",
    "canalvip",
    "rendaextra",
    "裏垢女子",
    "조건만남",
];

/// Call-to-action / inducement tokens that, when combined with an external `@handle`
/// or `t.me/<slug>` in a newcomer's Bio or Display Name, distinguish grey-industry
/// funnel accounts (`💰来钱就是筷🔥1天搞2万 来兄弟👉 @puxuu`) from legitimate developer
/// bios (`Backend engineer @cloudflare`).
const FUNNEL_CTA_EMOJIS: &[char] = &[
    '👉', '👆', '👇', '👈', '↘', '⬇', '💰', '💵', '💴', '💎', '🧧', '🔞', '💋', '🎲', '🎰', '🔥',
];

const FUNNEL_CTA_WORDS: &[&str] = &[
    "来钱",
    "搞钱",
    "赚钱",
    "发财",
    "日入",
    "日赚",
    "月入",
    "躺赚",
    "带单",
    "上岸",
    "回血",
    "吃肉",
    "跑分",
    "收u",
    "出u",
    "车队",
    "同城",
    "约炮",
    "福利",
    "资源",
    "吃瓜",
    "看片",
    "裸聊",
    "客服",
    "咨询",
    "私聊",
    "私信",
    "联系",
    "进群",
    "加群",
    "频道",
    "置顶",
    "点击",
    "点我",
    "点此",
    "了解",
    "直营",
    "唯一",
    "认准",
    "一手",
    "精仿",
    "母板",
    "验钞",
    "面交",
    "货到",
    "担保",
    "供货",
    "招代理",
    "来兄弟",
    "跑进来",
    "老哥",
    "老板",
    "兼职",
    "项目",
    "合作",
    "双向",
    "dmme",
    "contactme",
    "joinchannel",
    "vip",
    "signals",
    "profit",
    "18+",
    "nsfw",
    "канал",
    "пиши",
    "заработок",
];

/// High-precision inducement signals for untrusted group message bodies containing an
/// external `@handle` (deliberately excludes everyday polite tech-group words like
/// `"老板"`, `"了解"`, `"项目"`, `"客服"` so tagging `@admin` in a normal VPS question
/// never false-positives).
const MESSAGE_HANDLE_FUNNEL_EMOJIS: &[char] = &[
    '👉', '👆', '👇', '👈', '↘', '⬇', '💰', '💵', '💴', '🧧', '🔞', '💋', '🎲', '🎰',
];

const MESSAGE_HANDLE_FUNNEL_WORDS: &[&str] = &[
    "干活",
    "兼职",
    "日结",
    "一单一结",
    "单结",
    "拿码",
    "收码",
    "供码",
    "收款码",
    "代收",
    "代付",
    "跑分",
    "车队",
    "来钱",
    "搞钱",
    "赚钱",
    "躺赚",
    "发财",
    "日入",
    "日赚",
    "月入",
    "带单",
    "上岸",
    "回血",
    "吃肉",
    "收u",
    "出u",
    "换u",
    "同城",
    "约炮",
    "裸聊",
    "看片",
    "福利",
    "吃瓜",
    "私聊",
    "私信",
    "双向",
    "点我",
    "加我",
    "来兄弟",
    "跑进来",
    "招代理",
    "招人",
    "直营",
    "认准",
    "精仿",
    "母板",
    "验钞",
    "面交",
];

/// Async lookup boundary for L1 CAS and cached `getChat` user profile checks.
pub trait ProfileInspector: Send + Sync {
    fn check_cas<'a>(
        &'a self,
        user_id: i64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

    fn fetch_user_profile<'a>(
        &'a self,
        user_id: i64,
    ) -> Pin<Box<dyn Future<Output = Result<Box<ChatFullInfo>, String>> + Send + 'a>>;

    fn fetch_sticker_set_title<'a>(
        &'a self,
        _set_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async { Err("sticker lookup disabled".to_owned()) })
    }
}

/// Evaluation parameters for one untrusted group message.
pub struct EvalInput<'a> {
    pub message: &'a Message,
    pub linked_chat_id: Option<i64>,
    pub chat_meta_complete: bool,
    pub approved_messages: usize,
    pub cas_enabled: bool,
    pub bio_check_enabled: bool,
    pub sticker_check_enabled: bool,
    pub media_unlock_messages: usize,
    pub block_personal_channel_first_msg: bool,
    pub allow_remote_l1: bool,
}

/// Evaluation parameters for a newly joining user (`new_chat_members` / `chat_member`).
pub struct JoinEvalInput<'a> {
    pub user: &'a User,
    pub cas_enabled: bool,
    pub bio_check_enabled: bool,
    pub block_personal_channel: bool,
    pub allow_remote_l1: bool,
}

/// Detection outcome returned by [`Detector::evaluate`] and [`Detector::evaluate_joiner`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Verdict {
    pub spam: bool,
    pub rule: &'static str,
    pub reason: String,
    pub evidence: String,
}

impl Verdict {
    pub fn clean() -> Self {
        Self::default()
    }

    fn hit(rule: &'static str, reason: impl Into<String>, evidence: impl Into<String>) -> Self {
        Self {
            spam: true,
            rule,
            reason: reason.into(),
            evidence: evidence.into(),
        }
    }
}

/// Stateless, thread-safe L0 + L1 anti-ad detector.
#[derive(Debug, Clone)]
pub struct Detector {
    compact_message_keywords: Vec<String>,
    compact_bio_keywords: Vec<String>,
}

impl Detector {
    pub fn new(extra_keywords: &[String]) -> Self {
        let mut msg_kw: Vec<String> = DEFAULT_MESSAGE_KEYWORDS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut bio_kw: Vec<String> = DEFAULT_BIO_KEYWORDS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();

        for raw in extra_keywords {
            let compacted = compact_text(&normalize_text(raw));
            if !compacted.is_empty() {
                if !msg_kw.contains(&compacted) {
                    msg_kw.push(compacted.clone());
                }
                if !bio_kw.contains(&compacted) {
                    bio_kw.push(compacted);
                }
            }
        }

        Self {
            compact_message_keywords: msg_kw,
            compact_bio_keywords: bio_kw,
        }
    }

    /// Evaluate a newly joined member silently (zero captcha) using their Display Name,
    /// CAS cloud blacklist, and `getChat` Bio / PersonalChat funnel inspection.
    pub async fn evaluate_joiner<I: ProfileInspector>(
        &self,
        input: JoinEvalInput<'_>,
        inspector: Option<&I>,
    ) -> Verdict {
        self.evaluate_joiner_with_rules(input, None, inspector)
            .await
    }

    pub async fn evaluate_joiner_with_rules<I: ProfileInspector>(
        &self,
        input: JoinEvalInput<'_>,
        custom_rules: Option<&CompiledChatRules>,
        inspector: Option<&I>,
    ) -> Verdict {
        let name_verdict = self.evaluate_display_name_with_rules(input.user, custom_rules);
        if name_verdict.spam {
            return name_verdict;
        }

        if !input.allow_remote_l1 {
            return Verdict::clean();
        }
        let Some(insp) = inspector else {
            return Verdict::clean();
        };

        if input.cas_enabled
            && let Ok(true) = insp.check_cas(input.user.id).await
        {
            return Verdict::hit(
                RULE_CAS_BAN,
                "joining user ID listed in Combot Anti-Spam (CAS)",
                format!("user_id={}", input.user.id),
            );
        }

        if input.bio_check_enabled
            && let Ok(profile) = insp.fetch_user_profile(input.user.id).await
        {
            let verdict = self.evaluate_profile_with_rules(
                &profile,
                input.user.username.as_deref(),
                0,
                input.block_personal_channel,
                custom_rules,
            );
            if verdict.spam {
                return verdict;
            }
        }

        Verdict::clean()
    }

    /// Inspect a user's `first_name` + `last_name` for ad billboards (`赚麻了🔥跑进来👍日入1萬`).
    pub fn evaluate_display_name(&self, user: &User) -> Verdict {
        self.evaluate_display_name_with_rules(user, None)
    }

    pub fn evaluate_display_name_with_rules(
        &self,
        user: &User,
        custom_rules: Option<&CompiledChatRules>,
    ) -> Verdict {
        let full_name = match user.last_name.as_deref() {
            Some(last) if !last.trim().is_empty() => {
                format!("{} {}", user.first_name.trim(), last.trim())
            }
            _ => user.first_name.trim().to_owned(),
        };
        if full_name.is_empty() {
            return Verdict::clean();
        }

        let norm = normalize_text(&full_name);
        let compact = compact_text(&norm);

        if contains_telegram_invite(&norm) {
            return Verdict::hit(
                RULE_DISPLAY_NAME_AD,
                "display name contains Telegram invite link",
                truncate_chars(&full_name, 100),
            );
        }

        if let Some(pat) = matches_profit_scam_pattern(&compact) {
            return Verdict::hit(
                RULE_DISPLAY_NAME_AD,
                format!("display name matched money-funnel pattern ({pat})"),
                truncate_chars(&full_name, 100),
            );
        }

        for kw in self
            .compact_message_keywords
            .iter()
            .chain(self.compact_bio_keywords.iter())
        {
            if !kw.is_empty() && compact.contains(kw.as_str()) {
                return Verdict::hit(
                    RULE_DISPLAY_NAME_AD,
                    format!("display name matched spam keyword {kw:?}"),
                    truncate_chars(&full_name, 100),
                );
            }
        }

        if let Some(cr) = custom_rules {
            for kw in &cr.block_keywords {
                if !kw.is_empty() && compact.contains(kw.as_str()) {
                    return Verdict::hit(
                        RULE_CUSTOM_KEYWORD,
                        format!("display name matched custom blocked keyword {kw:?}"),
                        truncate_chars(&full_name, 100),
                    );
                }
            }
            for h in extract_external_tg_handles(&full_name, None) {
                if cr.block_handles.contains(&h) {
                    return Verdict::hit(
                        RULE_CUSTOM_HANDLE,
                        format!("display name matched blacklisted handle @{h}"),
                        truncate_chars(&full_name, 100),
                    );
                }
            }
        }

        let ext_handles = extract_external_tg_handles(&full_name, user.username.as_deref());
        if !ext_handles.is_empty()
            && (contains_public_tme_link(&norm)
                || has_funnel_inducement_signal(&full_name, &compact))
        {
            return Verdict::hit(
                RULE_DISPLAY_NAME_AD,
                format!(
                    "display name advertises external handle @{}",
                    ext_handles[0]
                ),
                truncate_chars(&full_name, 100),
            );
        }

        Verdict::clean()
    }

    pub async fn evaluate<I: ProfileInspector>(
        &self,
        in_msg: EvalInput<'_>,
        inspector: Option<&I>,
    ) -> Verdict {
        self.evaluate_with_rules(in_msg, None, inspector).await
    }

    pub async fn evaluate_with_rules<I: ProfileInspector>(
        &self,
        in_msg: EvalInput<'_>,
        custom_rules: Option<&CompiledChatRules>,
        inspector: Option<&I>,
    ) -> Verdict {
        let msg = in_msg.message;
        let chat_id = msg.chat.id;
        let linked = in_msg.linked_chat_id.filter(|id| *id != 0);

        if in_msg.chat_meta_complete {
            // L0-1: Unapproved channel persona (`sender_chat` spoofing).
            if let Some(ref sender_chat) = msg.sender_chat
                && sender_chat.id != chat_id
                && Some(sender_chat.id) != linked
            {
                return Verdict::hit(
                    RULE_SENDER_CHAT,
                    "unapproved channel identity posting in group",
                    format_chat_label(sender_chat),
                );
            }

            // L0-2: Cross-channel external reply quote widget (`external_reply`).
            if let Some(ref ext) = msg.external_reply
                && !is_same_or_linked_external_reply(Borrow::borrow(ext), chat_id, linked)
            {
                return Verdict::hit(
                    RULE_EXTERNAL_REPLY,
                    "untrusted member attached cross-channel external_reply widget",
                    describe_external_origin(Borrow::borrow(ext)),
                );
            }

            // L0-3: Forwarded or quoted external Story card.
            if let Some(ref story) = msg.story
                && story.chat.id != chat_id
                && Some(story.chat.id) != linked
            {
                return Verdict::hit(
                    RULE_FORWARDED_STORY,
                    "untrusted member forwarded external story",
                    format_chat_label(&story.chat),
                );
            }
            if let Some(ref reply_story) = msg.reply_to_story
                && reply_story.chat.id != chat_id
                && Some(reply_story.chat.id) != linked
            {
                return Verdict::hit(
                    RULE_FORWARDED_STORY,
                    "untrusted member replied to external story",
                    format_chat_label(&reply_story.chat),
                );
            }
        }

        // L0-3b: Untrusted speaker's own Display Name (`first_name` + `last_name`) billboard check.
        if let Some(ref from) = msg.from
            && !from.is_bot
        {
            let name_verdict = self.evaluate_display_name_with_rules(from, custom_rules);
            if name_verdict.spam {
                return name_verdict;
            }
        }

        // L0-3c: Untrusted native `Contact` card (`message.contact`) block.
        // Spammers use clean burner accounts (`Puneet`) to drop Contact cards whose purple
        // native `MESSAGE | ADD` UI embeds black-market text (`假钞🔥可快递面交可过机`) or avatar ads.
        if let Some(ref contact) = msg.contact {
            return Verdict::hit(
                RULE_CONTACT_CARD,
                "untrusted member shared native Contact card",
                format_contact_summary(contact),
            );
        }

        // L0-3d: Untrusted `via_bot` inline ad card or button invite funnel (`reply_markup`).
        if let Some(ref markup) = msg.reply_markup {
            if let Some(ref via) = msg.via_bot
                && markup_has_external_action_button(markup)
            {
                let bot_label = via
                    .username
                    .as_deref()
                    .map(|u| format!("@{u}"))
                    .unwrap_or_else(|| via.first_name.clone());
                return Verdict::hit(
                    RULE_INLINE_BOT_CARD,
                    "untrusted member posted inline-bot action card",
                    format!(
                        "via {bot_label}: {}",
                        truncate_chars(&collect_markup_summary(markup), 90)
                    ),
                );
            }
            if let Some(invite_url) =
                find_markup_telegram_funnel_url(markup, in_msg.approved_messages == 0)
            {
                return Verdict::hit(
                    RULE_INLINE_BOT_CARD,
                    "untrusted member posted inline button linking to Telegram funnel",
                    truncate_chars(invite_url, 120),
                );
            }
        }

        // L0-3e: Instant L0 sticker-pack blacklist check (`custom_rules.block_sticker_sets`),
        // zero Bot API call required even after `media_unlock_messages` is unlocked.
        if let Some(cr) = custom_rules
            && let Some(ref sticker) = msg.sticker
            && let Some(set_name) = sticker
                .set_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        {
            let lower_set = set_name.to_ascii_lowercase();
            if cr.block_sticker_sets.contains(&lower_set) {
                return Verdict::hit(
                    RULE_CUSTOM_STICKER,
                    format!("sticker pack {set_name:?} is blacklisted"),
                    format!("set={set_name}"),
                );
            }
        }

        let (raw_content, all_entities) = collect_message_text_and_entities(msg, chat_id, linked);

        // L0-4: Disguised `text_link` entities or first-message Telegram invite funnels
        // (exempting domains explicitly whitelisted via `allow_domain`).
        for ent in &all_entities {
            match ent.r#type.as_str() {
                "text_link" => {
                    if let Some(url) = ent.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                        let domain_exempt = custom_rules.is_some_and(|cr| {
                            extract_url_host(url).is_some_and(|h| cr.is_domain_allowed(&h))
                        });
                        if !domain_exempt {
                            return Verdict::hit(
                                RULE_HIDDEN_LINK,
                                "untrusted member used disguised text_link entity",
                                url,
                            );
                        }
                    }
                }
                "url"
                    if in_msg.approved_messages == 0 && contains_telegram_invite(&raw_content) =>
                {
                    return Verdict::hit(
                        RULE_NEWCOMER_LINK,
                        "first-time speaker posted Telegram invite link",
                        truncate_chars(&raw_content, 120),
                    );
                }
                _ => {}
            }
        }

        let normalized = normalize_text(&raw_content);
        let compacted = compact_text(&normalized);

        if in_msg.approved_messages == 0
            && (contains_telegram_invite(&normalized) || contains_public_tme_link(&normalized))
        {
            return Verdict::hit(
                RULE_NEWCOMER_LINK,
                "first-time speaker posted Telegram channel/invite link",
                truncate_chars(&raw_content, 120),
            );
        }

        // L0-4b: Custom group/global handle & keyword blacklists (`/settings` & `/spam`).
        if let Some(cr) = custom_rules {
            if !cr.block_handles.is_empty() {
                let mut handle_pool = extract_external_tg_handles(&raw_content, None);
                for ent in &all_entities {
                    if let Some(u) = ent.url.as_deref() {
                        for h in extract_external_tg_handles(u, None) {
                            if !handle_pool.contains(&h) {
                                handle_pool.push(h);
                            }
                        }
                    }
                }
                for h in handle_pool {
                    if cr.block_handles.contains(&h) {
                        return Verdict::hit(
                            RULE_CUSTOM_HANDLE,
                            format!("message references blacklisted handle @{h}"),
                            truncate_chars(&raw_content, 120),
                        );
                    }
                }
            }
            for kw in &cr.block_keywords {
                if !kw.is_empty() && compacted.contains(kw.as_str()) {
                    return Verdict::hit(
                        RULE_CUSTOM_KEYWORD,
                        format!("matched custom blocked keyword {kw:?}"),
                        truncate_chars(&raw_content, 120),
                    );
                }
            }
        }

        // L0-5: Obfuscation-resistant ad keywords & dynamic profit scam templates.
        for kw in &self.compact_message_keywords {
            if !kw.is_empty() && compacted.contains(kw.as_str()) {
                return Verdict::hit(
                    RULE_AD_KEYWORD,
                    format!("matched ad/funnel keyword {kw:?}"),
                    truncate_chars(&raw_content, 120),
                );
            }
        }
        if let Some(pat) = matches_profit_scam_pattern(&compacted) {
            return Verdict::hit(
                RULE_AD_KEYWORD,
                format!("matched money-funnel pattern ({pat})"),
                truncate_chars(&raw_content, 120),
            );
        }

        // L0-5b: Untrusted message body advertising an external `@handle` alongside
        // recruitment / money-mule / funnel signals (`"干活一天赚八千 拿码来收就行 @Ksaao8"`).
        if msg.reply_to_message.is_none() {
            let own_uname = msg.from.as_ref().and_then(|u| u.username.as_deref());
            let ext_handles = extract_external_tg_handles(&raw_content, own_uname);
            if !ext_handles.is_empty() && has_message_handle_funnel_signal(&raw_content, &compacted)
            {
                return Verdict::hit(
                    RULE_HANDLE_FUNNEL,
                    format!(
                        "untrusted message directs traffic to external @{}",
                        ext_handles[0]
                    ),
                    truncate_chars(&raw_content, 120),
                );
            }
        }

        // L0-6: Newcomer rich-media unlock gate (`MEDIA_UNLOCK_MESSAGES`, default 2).
        // Blocks 0-CPU photo/QR/sticker/video/GIF/file spam from brand-new accounts before
        // they participate with `media_unlock_messages` genuine human text messages.
        if in_msg.approved_messages < in_msg.media_unlock_messages
            && let Some((media_kind, detail)) = detect_locked_media_kind(msg)
        {
            return Verdict::hit(
                RULE_NEWCOMER_MEDIA,
                format!(
                    "newcomer must send {} clean text messages before posting {media_kind} (current: {})",
                    in_msg.media_unlock_messages, in_msg.approved_messages
                ),
                detail,
            );
        }

        if !in_msg.allow_remote_l1 {
            return Verdict::clean();
        }
        let Some(insp) = inspector else {
            return Verdict::clean();
        };

        // L1-0: Sticker-pack title funnel inspection (`getStickerSet`, cached in memory).
        // Catches `"直接点此贴纸了解"` black-market sticker packs whose `StickerSet.title`
        // embeds `@handle`, `t.me/` invite links, or contraband keywords.
        if in_msg.sticker_check_enabled
            && let Some(ref sticker) = msg.sticker
            && let Some(set_name) = sticker
                .set_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && let Ok(pack_title) = insp.fetch_sticker_set_title(set_name).await
        {
            let sv = self.evaluate_sticker_pack_with_rules(set_name, &pack_title, custom_rules);
            if sv.spam {
                return sv;
            }
        }

        let Some(from) = msg.from.as_ref() else {
            return Verdict::clean();
        };

        // L1-1: Combot Anti-Spam (CAS) cloud blacklist check (fail-open on Err).
        if in_msg.cas_enabled
            && let Ok(true) = insp.check_cas(from.id).await
        {
            return Verdict::hit(
                RULE_CAS_BAN,
                "user ID listed in Combot Anti-Spam (CAS)",
                format!("user_id={}", from.id),
            );
        }

        // L1-2: Newcomer profile `bio` & `personal_chat` channel inspection via `getChat`.
        if in_msg.bio_check_enabled
            && let Ok(profile) = insp.fetch_user_profile(from.id).await
        {
            let verdict = self.evaluate_profile_with_rules(
                &profile,
                from.username.as_deref(),
                in_msg.approved_messages,
                in_msg.block_personal_channel_first_msg,
                custom_rules,
            );
            if verdict.spam {
                return verdict;
            }
        }

        Verdict::clean()
    }

    fn evaluate_profile_with_rules(
        &self,
        profile: &ChatFullInfo,
        own_username: Option<&str>,
        approved_messages: usize,
        block_personal_channel_first_msg: bool,
        custom_rules: Option<&CompiledChatRules>,
    ) -> Verdict {
        let bio_raw = profile.bio.as_deref().unwrap_or("").trim();
        let bio_norm = normalize_text(bio_raw);
        let bio_compact = compact_text(&bio_norm);
        let effective_own = own_username.or(profile.username.as_deref());

        if let Some(cr) = custom_rules {
            for kw in &cr.block_keywords {
                if !kw.is_empty() && bio_compact.contains(kw.as_str()) {
                    return Verdict::hit(
                        RULE_CUSTOM_KEYWORD,
                        format!("newcomer bio matched custom blocked keyword {kw:?}"),
                        truncate_chars(bio_raw, 120),
                    );
                }
            }
            for h in extract_external_tg_handles(bio_raw, None) {
                if cr.block_handles.contains(&h) {
                    return Verdict::hit(
                        RULE_CUSTOM_HANDLE,
                        format!("newcomer bio matched blacklisted handle @{h}"),
                        truncate_chars(bio_raw, 120),
                    );
                }
            }
        }

        for kw in &self.compact_bio_keywords {
            if !kw.is_empty() && bio_compact.contains(kw.as_str()) {
                return Verdict::hit(
                    RULE_PROFILE_BIO_FUNNEL,
                    format!("newcomer bio matched promo keyword {kw:?}"),
                    truncate_chars(bio_raw, 120),
                );
            }
        }

        if let Some(pat) = matches_profit_scam_pattern(&bio_compact) {
            return Verdict::hit(
                RULE_PROFILE_BIO_FUNNEL,
                format!("newcomer bio matched money-funnel pattern ({pat})"),
                truncate_chars(bio_raw, 120),
            );
        }

        if contains_telegram_invite(&bio_norm) {
            return Verdict::hit(
                RULE_PROFILE_BIO_FUNNEL,
                "newcomer bio contains Telegram channel/invite link",
                truncate_chars(bio_raw, 120),
            );
        }

        // Independent `@handle` / `t.me/<slug>` funnel check (works even without `personal_chat`!)
        let ext_handles = extract_external_tg_handles(bio_raw, effective_own);
        if !ext_handles.is_empty() && has_funnel_inducement_signal(bio_raw, &bio_compact) {
            return Verdict::hit(
                RULE_PROFILE_BIO_FUNNEL,
                format!(
                    "newcomer bio directs traffic to external @{}",
                    ext_handles[0]
                ),
                truncate_chars(bio_raw, 120),
            );
        }

        if let Some(ref personal_chat) = profile.personal_chat
            && block_personal_channel_first_msg
            && approved_messages == 0
        {
            let title_raw = personal_chat.title.as_deref().unwrap_or("").trim();
            let title_compact = compact_text(&normalize_text(title_raw));
            for kw in &self.compact_bio_keywords {
                if !kw.is_empty() && title_compact.contains(kw.as_str()) {
                    return Verdict::hit(
                        RULE_PROFILE_BIO_FUNNEL,
                        format!("newcomer PersonalChat title matched promo keyword {kw:?}"),
                        format_chat_label(personal_chat),
                    );
                }
            }
            if let Some(pat) = matches_profit_scam_pattern(&title_compact) {
                return Verdict::hit(
                    RULE_PROFILE_BIO_FUNNEL,
                    format!("newcomer PersonalChat title matched money-funnel pattern ({pat})"),
                    format_chat_label(personal_chat),
                );
            }
            if !bio_raw.is_empty()
                && (!ext_handles.is_empty()
                    || bio_norm.contains("http")
                    || bio_compact.contains("置顶")
                    || bio_compact.contains("频道"))
            {
                return Verdict::hit(
                    RULE_PROFILE_BIO_FUNNEL,
                    "newcomer mounts PersonalChat channel with funnel bio",
                    format!(
                        "{} | bio: {}",
                        format_chat_label(personal_chat),
                        truncate_chars(bio_raw, 80)
                    ),
                );
            }
        }

        Verdict::clean()
    }

    /// Inspect a `StickerSet`'s `title` (and `set_name`) for funnel links, contraband keywords,
    /// profit templates, or CTA + `@handle` contact cards (`"直接点此贴纸了解"`).
    pub fn evaluate_sticker_pack(&self, set_name: &str, pack_title: &str) -> Verdict {
        self.evaluate_sticker_pack_with_rules(set_name, pack_title, None)
    }

    pub fn evaluate_sticker_pack_with_rules(
        &self,
        set_name: &str,
        pack_title: &str,
        custom_rules: Option<&CompiledChatRules>,
    ) -> Verdict {
        let title_trimmed = pack_title.trim();
        if title_trimmed.is_empty() {
            return Verdict::clean();
        }

        let norm = normalize_text(title_trimmed);
        let compact = compact_text(&norm);
        let evidence = truncate_chars(&format!("set={set_name} | title={title_trimmed}"), 120);

        if contains_telegram_invite(&norm) || contains_public_tme_link(&norm) {
            return Verdict::hit(
                RULE_STICKER_PACK_AD,
                "sticker pack title contains Telegram funnel link",
                evidence,
            );
        }

        if let Some(pat) = matches_profit_scam_pattern(&compact) {
            return Verdict::hit(
                RULE_STICKER_PACK_AD,
                format!("sticker pack title matched money-funnel pattern ({pat})"),
                evidence,
            );
        }

        for kw in self
            .compact_message_keywords
            .iter()
            .chain(self.compact_bio_keywords.iter())
        {
            if !kw.is_empty() && compact.contains(kw.as_str()) {
                return Verdict::hit(
                    RULE_STICKER_PACK_AD,
                    format!("sticker pack title matched spam keyword {kw:?}"),
                    evidence,
                );
            }
        }

        if let Some(cr) = custom_rules {
            for kw in &cr.block_keywords {
                if !kw.is_empty() && compact.contains(kw.as_str()) {
                    return Verdict::hit(
                        RULE_CUSTOM_KEYWORD,
                        format!("sticker pack title matched custom blocked keyword {kw:?}"),
                        evidence,
                    );
                }
            }
            for h in extract_external_tg_handles(title_trimmed, None) {
                if cr.block_handles.contains(&h) {
                    return Verdict::hit(
                        RULE_CUSTOM_HANDLE,
                        format!("sticker pack title matched blacklisted handle @{h}"),
                        evidence,
                    );
                }
            }
        }

        let handles = extract_external_tg_handles(title_trimmed, None);
        if !handles.is_empty() && has_funnel_inducement_signal(title_trimmed, &compact) {
            return Verdict::hit(
                RULE_STICKER_PACK_AD,
                format!("sticker pack title directs traffic to @{}", handles[0]),
                evidence,
            );
        }

        Verdict::clean()
    }
}

/// Linear-time structural recognizer for Chinese money/gambling profit templates such as
/// `"日入1万"` (folded from `"日入1萬"`), `"1天搞2万"`, `"一天赚5000"`, `"日赚300u"`, `"日入过万"`.
pub fn matches_profit_scam_pattern(compacted: &str) -> Option<&'static str> {
    if compacted.is_empty() {
        return None;
    }
    const PREFIXES: &[&str] = &[
        "日入",
        "日赚",
        "日薪",
        "日结",
        "一天赚",
        "一天能赚",
        "一天可赚",
        "一天稳赚",
        "一天搞",
        "一天入",
        "每天赚",
        "每天搞",
        "单日赚",
        "单日搞",
        "一单赚",
        "每单赚",
        "干活一天",
        "兼职一天",
        "月入",
        "月赚",
        "天入",
        "天赚",
        "天搞",
    ];

    for prefix in PREFIXES {
        let mut search_from = 0usize;
        while let Some(rel) = compacted[search_from..].find(prefix) {
            let start = search_from + rel;
            // `"天入"` / `"天赚"` / `"天搞"` require a preceding digit or CJK numeral
            // (`1天搞2万` / `三天赚八千`), preventing `"今天入1000"` false positives.
            if matches!(*prefix, "天入" | "天赚" | "天搞") {
                let prev_ok = compacted[..start]
                    .chars()
                    .next_back()
                    .is_some_and(is_numeral_or_quantifier);
                if !prev_ok {
                    search_from = start + prefix.len();
                    continue;
                }
            }

            let after_prefix = &compacted[start + prefix.len()..];
            if has_amount_and_money_unit(after_prefix) {
                return Some("profit_amount_template");
            }
            search_from = start + prefix.len();
        }
    }
    None
}

fn is_numeral_or_quantifier(c: char) -> bool {
    c.is_ascii_digit()
        || matches!(
            c,
            '一' | '二'
                | '两'
                | '三'
                | '四'
                | '五'
                | '六'
                | '七'
                | '八'
                | '九'
                | '十'
                | '百'
                | '千'
                | '几'
                | '数'
                | '过'
                | '破'
                | '上'
                | '超'
        )
}

fn has_amount_and_money_unit(s: &str) -> bool {
    let mut chars = s.chars().peekable();
    let mut count = 0usize;
    let mut ascii_digits = 0usize;
    let mut saw_cjk_hundred_or_thousand = false;

    while let Some(&ch) = chars.peek() {
        if is_numeral_or_quantifier(ch) && count < 8 {
            if ch.is_ascii_digit() {
                ascii_digits += 1;
            }
            if matches!(ch, '百' | '千') {
                saw_cjk_hundred_or_thousand = true;
            }
            count += 1;
            chars.next();
        } else {
            break;
        }
    }
    if count == 0 {
        return false;
    }

    if let Some(&unit) = chars.peek() {
        if matches!(unit, '万' | '亿' | '千' | '百' | '元' | '块' | '刀' | '米') {
            return true;
        }
        // Allow `300u` / `2w` / `8k` after explicit ASCII digits when not inside an English word.
        if ascii_digits > 0 && matches!(unit, 'u' | 'w' | 'k') {
            let mut lookahead = chars.clone();
            lookahead.next();
            let next_is_alpha = lookahead.peek().is_some_and(|c| c.is_ascii_alphabetic());
            if !next_is_alpha {
                return true;
            }
        }
    }

    // Spoken Chinese & bare high-amount forms omitting trailing `"元/块"`:
    // - `"一天赚八千"` / `"日入五百"` / `"一天赚三千五"` (`saw_cjk_hundred_or_thousand`)
    // - `"一天赚5000"` / `"日入800"` (`ascii_digits >= 3`)
    saw_cjk_hundred_or_thousand || ascii_digits >= 3
}

/// Extract external Telegram `@handles` and `t.me/<slug>` usernames from raw text,
/// ignoring email addresses (`dev@gmail.com`) and the user's own `own_username`.
pub fn extract_external_tg_handles(raw: &str, own_username: Option<&str>) -> Vec<String> {
    let mut found = Vec::new();
    let own_lower = own_username
        .map(|u| u.trim().trim_start_matches('@').to_ascii_lowercase())
        .filter(|u| !u.is_empty());

    let mut push_candidate = |cand: &str| {
        let cleaned = cand.trim_matches('_');
        if cleaned.len() < 4 || cleaned.len() > 32 {
            return;
        }
        if !cleaned
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
        {
            return;
        }
        let lower = cand.to_ascii_lowercase();
        if own_lower.as_deref() == Some(lower.as_str()) {
            return;
        }
        if !found.contains(&lower) {
            found.push(lower);
        }
    };

    // 1) Scan `@username` tokens not preceded by email/URL identifier characters.
    let chars: Vec<(usize, char)> = raw.char_indices().collect();
    for (idx, &(_, ch)) in chars.iter().enumerate() {
        if ch == '@' || ch == '＠' {
            let preceded_by_ident = idx > 0 && {
                let prev = chars[idx - 1].1;
                prev.is_ascii_alphanumeric() || matches!(prev, '.' | '_' | '-' | '+')
            };
            if preceded_by_ident {
                continue;
            }
            let mut handle = String::new();
            for &(_, next_ch) in &chars[idx + 1..] {
                if next_ch.is_ascii_alphanumeric() || next_ch == '_' {
                    handle.push(next_ch);
                } else {
                    break;
                }
            }
            let after_idx = idx + 1 + handle.chars().count();
            // Skip `user@domain.com` where handle is immediately followed by `.tld`
            let looks_like_domain = after_idx + 1 < chars.len()
                && chars[after_idx].1 == '.'
                && chars[after_idx + 1].1.is_ascii_alphabetic();
            if !looks_like_domain {
                push_candidate(&handle);
            }
        }
    }

    // 2) Scan public `t.me/<slug>` / `telegram.me/<slug>` links.
    let lower_raw = raw.to_ascii_lowercase();
    for prefix in ["t.me/", "telegram.me/"] {
        let mut from = 0usize;
        while let Some(rel) = lower_raw[from..].find(prefix) {
            let start = from + rel + prefix.len();
            let rest = &lower_raw[start..];
            let slug: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if slug != "joinchat" && slug != "addstickers" && slug != "iv" {
                push_candidate(&slug);
            }
            from = start;
        }
    }

    found
}

fn has_funnel_inducement_signal(raw: &str, compacted: &str) -> bool {
    if raw.chars().any(|c| FUNNEL_CTA_EMOJIS.contains(&c)) {
        return true;
    }
    FUNNEL_CTA_WORDS.iter().any(|w| compacted.contains(w))
}

fn has_message_handle_funnel_signal(raw: &str, compacted: &str) -> bool {
    if raw
        .chars()
        .any(|c| MESSAGE_HANDLE_FUNNEL_EMOJIS.contains(&c))
    {
        return true;
    }
    MESSAGE_HANDLE_FUNNEL_WORDS
        .iter()
        .any(|w| compacted.contains(w))
}

fn contains_public_tme_link(text_lower: &str) -> bool {
    text_lower.contains("t.me/") || text_lower.contains("telegram.me/")
}

fn is_same_or_linked_external_reply(
    ext: &ExternalReplyInfo,
    chat_id: i64,
    linked_chat_id: Option<i64>,
) -> bool {
    if let Some(ref chat) = ext.chat
        && (chat.id == chat_id || Some(chat.id) == linked_chat_id)
    {
        return true;
    }
    match &ext.origin {
        MessageOrigin::MessageOriginChannel(origin) => {
            let o: &MessageOriginChannel = Borrow::borrow(origin);
            o.chat.id == chat_id || Some(o.chat.id) == linked_chat_id
        }
        MessageOrigin::MessageOriginChat(origin) => {
            let o: &MessageOriginChat = Borrow::borrow(origin);
            o.sender_chat.id == chat_id || Some(o.sender_chat.id) == linked_chat_id
        }
        _ => false,
    }
}

fn describe_external_origin(ext: &ExternalReplyInfo) -> String {
    if let Some(ref chat) = ext.chat {
        return format_chat_label(chat);
    }
    match &ext.origin {
        MessageOrigin::MessageOriginChannel(origin) => {
            let o: &MessageOriginChannel = Borrow::borrow(origin);
            format!("channel:{}", format_chat_label(&o.chat))
        }
        MessageOrigin::MessageOriginChat(origin) => {
            let o: &MessageOriginChat = Borrow::borrow(origin);
            format!("chat:{}", format_chat_label(&o.sender_chat))
        }
        MessageOrigin::MessageOriginHiddenUser(origin) => {
            format!("hidden_user:{}", origin.sender_user_name)
        }
        MessageOrigin::MessageOriginUser(origin) => {
            let o: &MessageOriginUser = Borrow::borrow(origin);
            format!("user:{}({})", o.sender_user.id, o.sender_user.first_name)
        }
    }
}

pub fn format_chat_label(chat: &Chat) -> String {
    if let Some(ref u) = chat.username
        && !u.is_empty()
    {
        return format!("@{u} ({})", chat.id);
    }
    if let Some(ref t) = chat.title
        && !t.is_empty()
    {
        return format!("{t} ({})", chat.id);
    }
    chat.id.to_string()
}

fn contains_telegram_invite(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "t.me/+",
        "t.me/joinchat/",
        "telegram.me/+",
        "telegram.me/joinchat/",
        "tg://join",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Format a `Contact` payload (`first_name`, `last_name`, `phone_number`) for audit evidence.
pub fn format_contact_summary(contact: &Contact) -> String {
    let full_name = match contact.last_name.as_deref() {
        Some(last) if !last.trim().is_empty() => {
            format!("{} {}", contact.first_name.trim(), last.trim())
        }
        _ => contact.first_name.trim().to_owned(),
    };
    let phone = contact.phone_number.trim();
    let combined = if full_name.is_empty() {
        phone.to_owned()
    } else if phone.is_empty() {
        full_name
    } else {
        format!("{full_name} ({phone})")
    };
    truncate_chars(&combined, 120)
}

/// Produce a human-readable content snapshot for private audit cards across both text
/// and structured non-text payloads (`contact`, `venue`, `poll`, `via_bot`, `document`).
pub fn summarize_message_snapshot(msg: &Message, fallback: &str) -> String {
    if let Some(ref contact) = msg.contact {
        return truncate_chars(
            &format!("[contact] {}", format_contact_summary(contact)),
            160,
        );
    }
    if let Some(txt) = msg.text.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(ref via) = msg.via_bot {
            let tag = via.username.as_deref().unwrap_or(&via.first_name);
            return truncate_chars(&format!("[via @{tag}] {txt}"), 160);
        }
        return truncate_chars(txt, 160);
    }
    if let Some(cap) = msg
        .caption
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return truncate_chars(cap, 160);
    }
    if let Some(ref venue) = msg.venue {
        return truncate_chars(
            &format!("[venue] {} ({})", venue.title.trim(), venue.address.trim()),
            160,
        );
    }
    if let Some(ref poll) = msg.poll {
        return truncate_chars(&format!("[poll] {}", poll.question.trim()), 160);
    }
    if let Some(ref game) = msg.game {
        return truncate_chars(&format!("[game] {}", game.title.trim()), 160);
    }
    if let Some(ref doc) = msg.document
        && let Some(fname) = doc.file_name.as_deref().filter(|s| !s.trim().is_empty())
    {
        return truncate_chars(&format!("[file] {}", fname.trim()), 160);
    }
    if let Some(ref sticker) = msg.sticker {
        let set_label = sticker.set_name.as_deref().unwrap_or("custom");
        let emoji = sticker.emoji.as_deref().unwrap_or("");
        return truncate_chars(format!("[sticker set={set_label} {emoji}]").trim(), 160);
    }
    if msg.photo.as_ref().is_some_and(|p| !p.is_empty()) {
        return "[photo]".to_owned();
    }
    if msg.video.is_some() {
        return "[video]".to_owned();
    }
    if msg.animation.is_some() {
        return "[animation/gif]".to_owned();
    }
    if msg.video_note.is_some() {
        return "[video_note]".to_owned();
    }
    if msg.voice.is_some() {
        return "[voice]".to_owned();
    }
    if msg.audio.is_some() {
        return "[audio]".to_owned();
    }
    if let Some(ref markup) = msg.reply_markup {
        let summary = collect_markup_summary(markup);
        if !summary.is_empty() {
            return truncate_chars(&format!("[buttons] {summary}"), 160);
        }
    }
    fallback.to_owned()
}

/// Return `true` only when a clean message represents genuine typed human conversation
/// eligible to increment `approved_count` toward `TRUST_THRESHOLD` (preventing spammers
/// from farming 5 stickers, dice, forwarded posts, or single-character noise into whitelist).
pub fn qualifies_for_trust_credit(msg: &Message) -> bool {
    let Some(raw_text) = msg.text.as_deref() else {
        return false;
    };
    let trimmed = raw_text.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return false;
    }
    if msg.via_bot.is_some()
        || msg.forward_origin.is_some()
        || msg.contact.is_some()
        || msg.sticker.is_some()
        || msg.dice.is_some()
        || msg.poll.is_some()
        || msg.venue.is_some()
        || msg.location.is_some()
        || msg.game.is_some()
    {
        return false;
    }
    compact_text(&normalize_text(trimmed)).chars().count() >= 2
}

fn detect_locked_media_kind(msg: &Message) -> Option<(&'static str, String)> {
    if let Some(ref sticker) = msg.sticker {
        let set = sticker.set_name.as_deref().unwrap_or("custom");
        return Some(("sticker", format!("sticker(set={set})")));
    }
    if msg.photo.as_ref().is_some_and(|p| !p.is_empty()) {
        return Some(("photo", "photo".to_owned()));
    }
    if msg.video.is_some() {
        return Some(("video", "video".to_owned()));
    }
    if msg.animation.is_some() {
        return Some(("animation", "animation".to_owned()));
    }
    if msg.video_note.is_some() {
        return Some(("video_note", "video_note".to_owned()));
    }
    if let Some(ref doc) = msg.document {
        let name = doc.file_name.as_deref().unwrap_or("unnamed");
        return Some((
            "document",
            truncate_chars(&format!("document({name})"), 100),
        ));
    }
    if msg.voice.is_some() {
        return Some(("voice", "voice".to_owned()));
    }
    if msg.audio.is_some() {
        return Some(("audio", "audio".to_owned()));
    }
    if msg.live_photo.is_some() {
        return Some(("live_photo", "live_photo".to_owned()));
    }
    if msg.paid_media.is_some() {
        return Some(("paid_media", "paid_media".to_owned()));
    }
    None
}

fn markup_has_external_action_button(markup: &InlineKeyboardMarkup) -> bool {
    markup.inline_keyboard.iter().flatten().any(|btn| {
        btn.url.as_deref().is_some_and(|u| !u.trim().is_empty())
            || btn.web_app.is_some()
            || btn.login_url.is_some()
            || btn.switch_inline_query.is_some()
    })
}

fn find_markup_telegram_funnel_url(
    markup: &InlineKeyboardMarkup,
    first_message: bool,
) -> Option<&str> {
    for btn in markup.inline_keyboard.iter().flatten() {
        if let Some(url) = btn.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            let norm = normalize_text(url);
            if contains_telegram_invite(&norm)
                || (first_message && (contains_public_tme_link(&norm) || norm.starts_with("tg://")))
            {
                return Some(url);
            }
        }
    }
    None
}

fn collect_markup_summary(markup: &InlineKeyboardMarkup) -> String {
    let mut items = Vec::new();
    for btn in markup.inline_keyboard.iter().flatten() {
        let t = btn.text.trim();
        if let Some(u) = btn.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
            items.push(format!("{t} -> {u}"));
        } else if !t.is_empty() {
            items.push(t.to_owned());
        }
    }
    items.join(" | ")
}

fn collect_message_text_and_entities<'a>(
    msg: &'a Message,
    chat_id: i64,
    linked_chat_id: Option<i64>,
) -> (String, Vec<&'a MessageEntity>) {
    let mut chunks: Vec<&'a str> = Vec::new();
    let mut push_opt = |opt: Option<&'a str>| {
        if let Some(s) = opt.map(str::trim).filter(|s| !s.is_empty()) {
            chunks.push(s);
        }
    };

    push_opt(msg.text.as_deref());
    push_opt(msg.caption.as_deref());
    push_opt(msg.quote.as_ref().map(|q| q.text.as_str()));

    if let Some(ref contact) = msg.contact {
        push_opt(Some(contact.first_name.as_str()));
        push_opt(contact.last_name.as_deref());
        push_opt(Some(contact.phone_number.as_str()));
        push_opt(contact.vcard.as_deref());
    }
    if let Some(ref venue) = msg.venue {
        push_opt(Some(venue.title.as_str()));
        push_opt(Some(venue.address.as_str()));
    }
    if let Some(ref poll) = msg.poll {
        push_opt(Some(poll.question.as_str()));
        for opt in &poll.options {
            push_opt(Some(opt.text.as_str()));
        }
        push_opt(poll.explanation.as_deref());
    }
    if let Some(ref game) = msg.game {
        push_opt(Some(game.title.as_str()));
        push_opt(Some(game.description.as_str()));
        push_opt(game.text.as_deref());
    }
    if let Some(ref doc) = msg.document {
        push_opt(doc.file_name.as_deref());
    }
    if let Some(ref markup) = msg.reply_markup {
        for btn in markup.inline_keyboard.iter().flatten() {
            push_opt(Some(btn.text.as_str()));
            push_opt(btn.url.as_deref());
        }
    }
    if let Some(ref origin) = msg.forward_origin {
        match origin {
            MessageOrigin::MessageOriginChannel(ch) => {
                let o: &MessageOriginChannel = Borrow::borrow(ch);
                if o.chat.id != chat_id && Some(o.chat.id) != linked_chat_id {
                    push_opt(o.chat.title.as_deref());
                    push_opt(o.chat.username.as_deref());
                    push_opt(o.author_signature.as_deref());
                }
            }
            MessageOrigin::MessageOriginChat(ch) => {
                let o: &MessageOriginChat = Borrow::borrow(ch);
                if o.sender_chat.id != chat_id && Some(o.sender_chat.id) != linked_chat_id {
                    push_opt(o.sender_chat.title.as_deref());
                    push_opt(o.sender_chat.username.as_deref());
                    push_opt(o.author_signature.as_deref());
                }
            }
            MessageOrigin::MessageOriginHiddenUser(hu) => {
                push_opt(Some(hu.sender_user_name.as_str()));
            }
            MessageOrigin::MessageOriginUser(u) => {
                let o: &MessageOriginUser = Borrow::borrow(u);
                push_opt(Some(o.sender_user.first_name.as_str()));
                push_opt(o.sender_user.last_name.as_deref());
            }
        }
    }

    let mut all_entities: Vec<&MessageEntity> = Vec::new();
    if let Some(ref ents) = msg.entities {
        all_entities.extend(ents.iter());
    }
    if let Some(ref ents) = msg.caption_entities {
        all_entities.extend(ents.iter());
    }
    if let Some(ref q) = msg.quote
        && let Some(ref ents) = q.entities
    {
        all_entities.extend(ents.iter());
    }
    if let Some(ref poll) = msg.poll {
        if let Some(ref ents) = poll.question_entities {
            all_entities.extend(ents.iter());
        }
        for opt in &poll.options {
            if let Some(ref ents) = opt.text_entities {
                all_entities.extend(ents.iter());
            }
        }
        if let Some(ref ents) = poll.explanation_entities {
            all_entities.extend(ents.iter());
        }
    }
    if let Some(ref game) = msg.game
        && let Some(ref ents) = game.text_entities
    {
        all_entities.extend(ents.iter());
    }

    (
        chunks.join(
            "
",
        ),
        all_entities,
    )
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_owned();
    }
    let prefix: String = trimmed.chars().take(max_chars).collect();
    format!("{prefix}…")
}

/// Extract normalized ASCII hostname from an HTTP(S) URL.
pub fn extract_url_host(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| {
            if trimmed.len() > 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
                Some(&trimmed[8..])
            } else if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
                Some(&trimmed[7..])
            } else {
                None
            }
        })?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = host_port
        .split(':')
        .next()?
        .trim_matches('.')
        .to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host).to_owned();
    if host.len() >= 4 && host.contains('.') {
        Some(host)
    } else {
        None
    }
}

const PUBLIC_INFRA_DOMAINS: &[&str] = &[
    "t.me",
    "telegram.me",
    "telegram.org",
    "github.com",
    "githubusercontent.com",
    "gitlab.com",
    "google.com",
    "youtube.com",
    "youtu.be",
    "x.com",
    "twitter.com",
    "cloudflare.com",
    "wikipedia.org",
];

/// Extract anti-poisoning `/spam` report candidates from a reported message plus optional
/// inline admin keywords (`/spam 拿码来收`), capping suggested click-to-blacklist items
/// while never blindly blacklisting full natural-language sentences.
pub fn extract_spam_candidates(
    target_msg: &Message,
    inline_args: &str,
    excluded_handles_lower: &HashSet<String>,
    compiled_rules: &CompiledChatRules,
) -> Vec<NewCandidateItem> {
    let mut out: Vec<NewCandidateItem> = Vec::new();
    let mut seen: HashSet<(CustomRuleKind, String)> = HashSet::new();

    // 1) Explicit admin inline keywords (`/spam 车队收码, 供码`) -> auto-applied immediately!
    for token in inline_args.split([',', '，', ';', '；', '\n']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok((raw_val, norm_val)) =
            normalize_custom_rule_value(CustomRuleKind::BlockKeyword, t)
            && seen.insert((CustomRuleKind::BlockKeyword, norm_val.clone()))
        {
            out.push(NewCandidateItem {
                kind: CustomRuleKind::BlockKeyword,
                raw_value: raw_val,
                norm_value: norm_val,
                auto_apply: true,
            });
        }
    }

    let mut pending_suggestions = 0usize;
    let max_suggestions = 4usize;

    // 2) High-precision sticker pack `set_name`
    if let Some(ref sticker) = target_msg.sticker
        && let Some(set_name) = sticker
            .set_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Ok((raw_val, norm_val)) =
            normalize_custom_rule_value(CustomRuleKind::BlockStickerSet, set_name)
        && seen.insert((CustomRuleKind::BlockStickerSet, norm_val.clone()))
    {
        out.push(NewCandidateItem {
            kind: CustomRuleKind::BlockStickerSet,
            raw_value: raw_val,
            norm_value: norm_val,
            auto_apply: false,
        });
        pending_suggestions += 1;
    }

    let (raw_content, all_entities) =
        collect_message_text_and_entities(target_msg, target_msg.chat.id, None);

    // 3) External Telegram `@handle` & `t.me/<slug>` funnel accounts
    let mut handles = extract_external_tg_handles(&raw_content, None);
    for ent in &all_entities {
        if let Some(u) = ent.url.as_deref() {
            for h in extract_external_tg_handles(u, None) {
                if !handles.contains(&h) {
                    handles.push(h);
                }
            }
        }
    }
    for h in handles {
        if pending_suggestions >= max_suggestions {
            break;
        }
        if excluded_handles_lower.contains(&h) {
            continue;
        }
        if let Ok((raw_val, norm_val)) =
            normalize_custom_rule_value(CustomRuleKind::BlockHandle, &h)
            && seen.insert((CustomRuleKind::BlockHandle, norm_val.clone()))
        {
            out.push(NewCandidateItem {
                kind: CustomRuleKind::BlockHandle,
                raw_value: raw_val,
                norm_value: norm_val,
                auto_apply: false,
            });
            pending_suggestions += 1;
        }
    }

    // 4) External promotional domains in URLs / `text_link`s / inline buttons
    let mut raw_urls: Vec<String> = Vec::new();
    for token in raw_content.split_whitespace() {
        if token.starts_with("http://") || token.starts_with("https://") {
            raw_urls.push(
                token
                    .trim_matches(|c: char| {
                        matches!(
                            c,
                            '(' | ')'
                                | '['
                                | ']'
                                | '<'
                                | '>'
                                | '"'
                                | '\''
                                | ','
                                | '，'
                                | '。'
                                | '！'
                                | '!'
                        )
                    })
                    .to_owned(),
            );
        }
    }
    for ent in &all_entities {
        if let Some(u) = ent.url.as_deref() {
            raw_urls.push(u.to_owned());
        }
    }
    for u in raw_urls {
        if pending_suggestions >= max_suggestions {
            break;
        }
        let Some(host) = extract_url_host(&u) else {
            continue;
        };
        let is_public_infra = PUBLIC_INFRA_DOMAINS
            .iter()
            .any(|&d| host == d || (host.len() > d.len() && host.ends_with(&format!(".{d}"))));
        if is_public_infra || compiled_rules.is_domain_allowed(&host) {
            continue;
        }
        if let Ok((raw_val, norm_val)) =
            normalize_custom_rule_value(CustomRuleKind::BlockKeyword, &host)
            && seen.insert((CustomRuleKind::BlockKeyword, norm_val.clone()))
        {
            out.push(NewCandidateItem {
                kind: CustomRuleKind::BlockKeyword,
                raw_value: raw_val,
                norm_value: norm_val,
                auto_apply: false,
            });
            pending_suggestions += 1;
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use crate::runtime::{decode_large_value, decode_update_value};

    use super::*;

    struct StubInspector {
        cas_banned: bool,
        profile_json: Option<serde_json::Value>,
    }

    struct StickerStubInspector {
        titles: std::collections::HashMap<String, String>,
    }

    impl ProfileInspector for StickerStubInspector {
        fn check_cas<'a>(
            &'a self,
            _user_id: i64,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            Box::pin(async { Ok(false) })
        }

        fn fetch_user_profile<'a>(
            &'a self,
            _user_id: i64,
        ) -> Pin<Box<dyn Future<Output = Result<Box<ChatFullInfo>, String>> + Send + 'a>> {
            Box::pin(async { Err("no profile".to_owned()) })
        }

        fn fetch_sticker_set_title<'a>(
            &'a self,
            set_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
            let res = self
                .titles
                .get(set_name)
                .cloned()
                .ok_or_else(|| "not found".to_owned());
            Box::pin(async move { res })
        }
    }

    impl ProfileInspector for StubInspector {
        fn check_cas<'a>(
            &'a self,
            _user_id: i64,
        ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
            let banned = self.cas_banned;
            Box::pin(async move { Ok(banned) })
        }

        fn fetch_user_profile<'a>(
            &'a self,
            _user_id: i64,
        ) -> Pin<Box<dyn Future<Output = Result<Box<ChatFullInfo>, String>> + Send + 'a>> {
            let val = self.profile_json.clone();
            Box::pin(async move {
                match val {
                    Some(v) => decode_large_value::<ChatFullInfo>(v)
                        .await
                        .map_err(|e| e.to_string()),
                    None => Err("no profile".to_owned()),
                }
            })
        }
    }

    async fn decode_msg(val: serde_json::Value) -> Box<Message> {
        let upd = decode_update_value(serde_json::json!({
            "update_id": 1,
            "message": val
        }))
        .await
        .unwrap();
        Box::new(upd.effective_message().unwrap().clone())
    }

    #[tokio::test]
    async fn blocks_external_reply_spam_but_exempts_linked_channel_origin() {
        let detector = Detector::new(&[]);
        let spam_msg = decode_msg(serde_json::json!({
            "message_id": 10,
            "date": 1765000000,
            "chat": { "id": -100100, "type": "supergroup", "title": "Tech Group" },
            "from": { "id": 501, "is_bot": false, "first_name": "Spammer" },
            "text": "👍同意",
            "external_reply": {
                "origin": {
                    "type": "channel",
                    "date": 1764999900,
                    "chat": { "id": -100999888, "type": "channel", "title": "博彩福利总群" },
                    "message_id": 3
                }
            }
        }))
        .await;

        let v1 = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &spam_msg,
                    linked_chat_id: Some(-100200),
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: true,
                },
                None,
            )
            .await;
        assert!(v1.spam);
        assert_eq!(v1.rule, RULE_EXTERNAL_REPLY);

        let v2 = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &spam_msg,
                    linked_chat_id: Some(-100999888),
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: true,
                },
                None,
            )
            .await;
        assert!(!v2.spam);
    }

    #[tokio::test]
    async fn catches_obfuscated_keywords_and_newcomer_bio_personal_channel_funnel() {
        let detector = Detector::new(&["自定义黑词".to_owned()]);
        let obf = decode_msg(serde_json::json!({
            "message_id": 11,
            "date": 1765000000,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 502, "is_bot": false, "first_name": "Bob" },
            "text": "点\u{200B}·我\u{FEFF}·头·像·看"
        }))
        .await;

        let v = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &obf,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v.spam);
        assert_eq!(v.rule, RULE_AD_KEYWORD);

        let innocent_msg = decode_msg(serde_json::json!({
            "message_id": 12,
            "date": 1765000000,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 503, "is_bot": false, "first_name": "CuteGirl" },
            "text": "大家好呀"
        }))
        .await;

        let inspector = StubInspector {
            cas_banned: false,
            profile_json: Some(serde_json::json!({
                "id": 503,
                "type": "private",
                "accent_color_id": 0,
                "max_reaction_count": 1,
                "accepted_gift_types": {
                    "unlimited_gifts": false,
                    "limited_gifts": false,
                    "unique_gifts": false,
                    "premium_subscription": false,
                    "gifts_from_channels": false
                },
                "bio": "更多资源看置顶频道 @xxx_funnel",
                "personal_chat": {
                    "id": -100777111,
                    "type": "channel",
                    "title": "秘密花园频道"
                }
            })),
        };

        let v_bio = detector
            .evaluate(
                EvalInput {
                    message: &innocent_msg,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: true,
                    bio_check_enabled: true,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: true,
                },
                Some(&inspector),
            )
            .await;
        assert!(v_bio.spam);
        assert_eq!(v_bio.rule, RULE_PROFILE_BIO_FUNNEL);
    }

    #[tokio::test]
    async fn catches_vpsmarket_join_billboard_spammer_while_allowing_normal_developer_bio() {
        let detector = Detector::new(&[]);

        // 1) Exact real-world VPSMarket spammer (`6359118500`, `@A5I1R`):
        //    Name: `赚麻了🔥跑进来👍日入1萬`
        //    Bio:  `💰来钱就是筷🔥1天搞2万 来兄弟👉 @puxuu`
        let spam_user: User = serde_json::from_value(serde_json::json!({
            "id": 6359118500_i64,
            "is_bot": false,
            "first_name": "赚麻了🔥跑进来👍日入1萬",
            "username": "A5I1R"
        }))
        .unwrap();

        let v_join_name = detector
            .evaluate_joiner::<StubInspector>(
                JoinEvalInput {
                    user: &spam_user,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel: true,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_join_name.spam);
        assert_eq!(v_join_name.rule, RULE_DISPLAY_NAME_AD);

        // Even if the spammer used a normal name ("阿强"), their Bio alone (`💰来钱就是筷🔥1天搞2万 来兄弟👉 @puxuu`)
        // without any `personal_chat` channel MUST still be caught on join!
        let clean_named_user: User = serde_json::from_value(serde_json::json!({
            "id": 6359118501_i64,
            "is_bot": false,
            "first_name": "阿强",
            "username": "A5I1R"
        }))
        .unwrap();
        let spam_bio_inspector = StubInspector {
            cas_banned: false,
            profile_json: Some(serde_json::json!({
                "id": 6359118501_i64,
                "type": "private",
                "username": "A5I1R",
                "accent_color_id": 0,
                "max_reaction_count": 1,
                "accepted_gift_types": {
                    "unlimited_gifts": false,
                    "limited_gifts": false,
                    "unique_gifts": false,
                    "premium_subscription": false,
                    "gifts_from_channels": false
                },
                "bio": "💰来钱就是筷🔥1天搞2万 来兄弟👉 @puxuu"
            })),
        };
        let v_join_bio = detector
            .evaluate_joiner(
                JoinEvalInput {
                    user: &clean_named_user,
                    cas_enabled: false,
                    bio_check_enabled: true,
                    block_personal_channel: true,
                    allow_remote_l1: true,
                },
                Some(&spam_bio_inspector),
            )
            .await;
        assert!(v_join_bio.spam);
        assert_eq!(v_join_bio.rule, RULE_PROFILE_BIO_FUNNEL);

        // And a subtle CTA-only `@handle` funnel bio (`有事找我 👉 @puxuu`) is also caught:
        let subtle_inspector = StubInspector {
            cas_banned: false,
            profile_json: Some(serde_json::json!({
                "id": 6359118502_i64,
                "type": "private",
                "accent_color_id": 0,
                "max_reaction_count": 1,
                "accepted_gift_types": {
                    "unlimited_gifts": false,
                    "limited_gifts": false,
                    "unique_gifts": false,
                    "premium_subscription": false,
                    "gifts_from_channels": false
                },
                "bio": "不懂来问 👉 @puxuu"
            })),
        };
        let v_subtle = detector
            .evaluate_joiner(
                JoinEvalInput {
                    user: &clean_named_user,
                    cas_enabled: false,
                    bio_check_enabled: true,
                    block_personal_channel: true,
                    allow_remote_l1: true,
                },
                Some(&subtle_inspector),
            )
            .await;
        assert!(v_subtle.spam);
        assert_eq!(v_subtle.rule, RULE_PROFILE_BIO_FUNNEL);

        // 2) Legitimate developer joining with `@company` and email in Bio MUST NOT false-positive!
        let dev_user: User = serde_json::from_value(serde_json::json!({
            "id": 880011,
            "is_bot": false,
            "first_name": "David Chen",
            "username": "davidchen"
        }))
        .unwrap();
        let dev_inspector = StubInspector {
            cas_banned: false,
            profile_json: Some(serde_json::json!({
                "id": 880011,
                "type": "private",
                "username": "davidchen",
                "accent_color_id": 0,
                "max_reaction_count": 1,
                "accepted_gift_types": {
                    "unlimited_gifts": false,
                    "limited_gifts": false,
                    "unique_gifts": false,
                    "premium_subscription": false,
                    "gifts_from_channels": false
                },
                "bio": "Systems Engineer @cloudflare | Rust & Linux | david@example.com"
            })),
        };
        let v_dev = detector
            .evaluate_joiner(
                JoinEvalInput {
                    user: &dev_user,
                    cas_enabled: false,
                    bio_check_enabled: true,
                    block_personal_channel: true,
                    allow_remote_l1: true,
                },
                Some(&dev_inspector),
            )
            .await;
        assert!(
            !v_dev.spam,
            "normal developer bio must never false-positive"
        );
    }

    #[tokio::test]
    async fn catches_multilingual_obfuscated_funnels_across_ru_ja_ko_es() {
        let detector = Detector::new(&[]);

        for sample in [
            "С·м·о·т·р·и  п·р·о·ф·и·л·ь 🔥",
            "プ・ロ・フ・見・て 💕",
            "프·로·필·확·인 💎",
            "mira · mi · bio 🚀",
            "link - in - meiner - bio",
        ] {
            let msg = decode_msg(serde_json::json!({
                "message_id": 88,
                "date": 1765000000,
                "chat": { "id": -1001, "type": "supergroup" },
                "from": { "id": 500, "is_bot": false, "first_name": "Spammer" },
                "text": sample
            }))
            .await;
            let verdict = detector
                .evaluate::<StubInspector>(
                    EvalInput {
                        message: &msg,
                        linked_chat_id: None,
                        chat_meta_complete: true,
                        approved_messages: 0,
                        cas_enabled: false,
                        bio_check_enabled: false,
                        block_personal_channel_first_msg: true,
                        sticker_check_enabled: true,
                        media_unlock_messages: 0,
                        allow_remote_l1: false,
                    },
                    None,
                )
                .await;
            assert!(verdict.spam, "expected multilingual hit for {sample}");
            assert_eq!(verdict.rule, RULE_AD_KEYWORD);
        }
    }

    #[tokio::test]
    async fn blocks_vpsmarket_counterfeit_contact_card_non_text_payloads_and_trust_farming() {
        let detector = Detector::new(&[]);

        // 1) Exact live VPSMarket Contact spam (`Puneet` sending `假钞🔥可快递面交可过机` / `+66 8 2380 3862`)
        let contact_spam = decode_msg(serde_json::json!({
            "message_id": 201,
            "date": 1765000300,
            "chat": { "id": -100100, "type": "supergroup", "title": "VPSMarket" },
            "from": { "id": 771122, "is_bot": false, "first_name": "Puneet" },
            "contact": {
                "phone_number": "+66 8 2380 3862",
                "first_name": "假钞🔥可快递面交可过机",
                "user_id": 66998877
            }
        }))
        .await;
        let v_contact = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &contact_spam,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_contact.spam);
        assert_eq!(v_contact.rule, RULE_CONTACT_CARD);
        assert!(v_contact.evidence.contains("+66 8 2380 3862"));
        assert_eq!(
            summarize_message_snapshot(&contact_spam, "(non-text)"),
            "[contact] 假钞🔥可快递面交可过机 (+66 8 2380 3862)"
        );

        // 2) Even if spammer hides ad text purely in the Contact's avatar image and names the contact "陈经理",
        //    untrusted newcomers sharing ANY Contact card in group are structurally blocked!
        let stealth_contact = decode_msg(serde_json::json!({
            "message_id": 202,
            "date": 1765000301,
            "chat": { "id": -100100, "type": "supergroup", "title": "VPSMarket" },
            "from": { "id": 771122, "is_bot": false, "first_name": "Puneet" },
            "contact": {
                "phone_number": "+66 8 2380 3862",
                "first_name": "陈经理"
            }
        }))
        .await;
        let v_stealth = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &stealth_contact,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 3,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_stealth.spam);
        assert_eq!(v_stealth.rule, RULE_CONTACT_CARD);

        // 3) Venue card & Poll card hiding contraband/funnel text without `text` or `caption`:
        let venue_spam = decode_msg(serde_json::json!({
            "message_id": 203,
            "date": 1765000302,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771123, "is_bot": false, "first_name": "Tom" },
            "location": { "longitude": 100.5, "latitude": 13.7 },
            "venue": {
                "location": { "longitude": 100.5, "latitude": 13.7 },
                "title": "一手假鈔🔥可快遞面交",
                "address": "曼谷直发"
            }
        }))
        .await;
        let v_venue = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &venue_spam,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_venue.spam);
        assert_eq!(v_venue.rule, RULE_AD_KEYWORD);

        // 4) Inline-bot (`via_bot` + external URL button) ad card:
        let via_bot_spam = decode_msg(serde_json::json!({
            "message_id": 204,
            "date": 1765000303,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771124, "is_bot": false, "first_name": "Alex" },
            "via_bot": { "id": 550011, "is_bot": true, "first_name": "PostBot", "username": "PostBot" },
            "text": "限时活动",
            "reply_markup": {
                "inline_keyboard": [[
                    { "text": "点击领取", "url": "https://example.org/promo" }
                ]]
            }
        }))
        .await;
        let v_via = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &via_bot_spam,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    sticker_check_enabled: true,
                    media_unlock_messages: 0,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_via.spam);
        assert_eq!(v_via.rule, RULE_INLINE_BOT_CARD);

        // 5) Anti-farming trust qualification: stickers, single-char noise, commands, and forwards do NOT earn trust!
        let sticker_msg = decode_msg(serde_json::json!({
            "message_id": 205,
            "date": 1765000304,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771125, "is_bot": false, "first_name": "Puneet" },
            "sticker": {
                "file_id": "stk1",
                "file_unique_id": "ustk1",
                "type": "regular",
                "width": 512,
                "height": 512,
                "is_animated": false,
                "is_video": false
            }
        }))
        .await;
        let one_char_msg = decode_msg(serde_json::json!({
            "message_id": 206,
            "date": 1765000305,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771125, "is_bot": false, "first_name": "Puneet" },
            "text": "1"
        }))
        .await;
        let real_chat_msg = decode_msg(serde_json::json!({
            "message_id": 207,
            "date": 1765000306,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771125, "is_bot": false, "first_name": "Puneet" },
            "text": "这台美西CN2线路延迟不错"
        }))
        .await;
        assert!(!qualifies_for_trust_credit(&sticker_msg));
        assert!(!qualifies_for_trust_credit(&one_char_msg));
        assert!(!qualifies_for_trust_credit(&via_bot_spam));
        assert!(qualifies_for_trust_credit(&real_chat_msg));

        // 6) `MEDIA_UNLOCK_MESSAGES = 2` blocks 0-message photo & sticker immediately at L0,
        //    and after 2 clean texts (`approved_messages = 2`), `getStickerSet` catches
        //    `"直接点此贴纸了解"` black-market sticker pack while allowing `"Cute Cats by @fStikBot"`!
        let bare_photo = decode_msg(serde_json::json!({
            "message_id": 208,
            "date": 1765000310,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771126, "is_bot": false, "first_name": "Victor" },
            "photo": [
                { "file_id": "p1", "file_unique_id": "up1", "width": 800, "height": 800 }
            ]
        }))
        .await;
        let v_photo_locked = detector
            .evaluate::<StickerStubInspector>(
                EvalInput {
                    message: &bare_photo,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 1,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_photo_locked.spam);
        assert_eq!(v_photo_locked.rule, RULE_NEWCOMER_MEDIA);

        let sticker_insp = StickerStubInspector {
            titles: std::collections::HashMap::from([
                (
                    "fakemoney_pack".to_owned(),
                    "精仿母板假鈔包過驗鈔機 👉 @fakemoney88".to_owned(),
                ),
                (
                    "cute_cats_by_fstikbot".to_owned(),
                    "Cute Cats by @fStikBot".to_owned(),
                ),
            ]),
        };

        let cute_sticker = decode_msg(serde_json::json!({
            "message_id": 209,
            "date": 1765000311,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771126, "is_bot": false, "first_name": "Victor" },
            "sticker": {
                "file_id": "stk_cat",
                "file_unique_id": "ustk_cat",
                "type": "regular",
                "width": 512,
                "height": 512,
                "is_animated": false,
                "is_video": false,
                "set_name": "cute_cats_by_fstikbot"
            }
        }))
        .await;
        let v_cute = detector
            .evaluate(
                EvalInput {
                    message: &cute_sticker,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 2,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: true,
                },
                Some(&sticker_insp),
            )
            .await;
        assert!(
            !v_cute.spam,
            "normal @fStikBot sticker pack must pass after 2 texts"
        );

        let ad_sticker = decode_msg(serde_json::json!({
            "message_id": 210,
            "date": 1765000312,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 771126, "is_bot": false, "first_name": "Victor" },
            "sticker": {
                "file_id": "stk_fake",
                "file_unique_id": "ustk_fake",
                "type": "regular",
                "width": 512,
                "height": 512,
                "is_animated": false,
                "is_video": false,
                "set_name": "fakemoney_pack"
            }
        }))
        .await;
        let v_ad_sticker = detector
            .evaluate(
                EvalInput {
                    message: &ad_sticker,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 2,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: true,
                },
                Some(&sticker_insp),
            )
            .await;
        assert!(v_ad_sticker.spam);
        assert_eq!(v_ad_sticker.rule, RULE_STICKER_PACK_AD);
    }

    #[tokio::test]
    async fn catches_vpsmarket_money_mule_qian_bug_and_handle_funnel_without_false_positives() {
        let detector = Detector::new(&[]);

        // 1) Exact live VPSMarket spam (`Kierra Kirsten`: `干活一天赚八千 拿码来收就行 @Ksaao8`)
        let ksaao_msg = decode_msg(serde_json::json!({
            "message_id": 301,
            "date": 1765000601,
            "chat": { "id": -100100, "type": "supergroup", "title": "VPSMarket" },
            "from": { "id": 991100, "is_bot": false, "first_name": "Kierra", "last_name": "Kirsten" },
            "text": "干活一天赚八千 拿码来收就行 @Ksaao8"
        }))
        .await;
        let v_ksaao = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &ksaao_msg,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_ksaao.spam);

        // 2) Profit template variants that omit trailing "元/块" (`一天赚八千`, `日入五百`, `一天赚5000`, `日赚8k`, `日结三千`)
        for sample in [
            "在家一天赚八千很轻松",
            "副业日入五百起",
            "每天赚5000不是梦",
            "轻松日赚8k",
            "日结三千日清",
            "3天赚八千",
        ] {
            let compact = compact_text(&normalize_text(sample));
            assert!(
                matches_profit_scam_pattern(&compact).is_some(),
                "expected profit template match on {sample}"
            );
        }

        // 3) Pure message-body `@handle` recruitment funnel without any keyword or profit number:
        let pure_handle_funnel = decode_msg(serde_json::json!({
            "message_id": 302,
            "date": 1765000602,
            "chat": { "id": -100100, "type": "supergroup", "title": "VPSMarket" },
            "from": { "id": 991101, "is_bot": false, "first_name": "Elena" },
            "text": "缺人帮忙代收一单一结 懂的联系 @Ksaao8"
        }))
        .await;
        let v_handle = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &pure_handle_funnel,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 1,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_handle.spam);
        assert_eq!(v_handle.rule, RULE_HANDLE_FUNNEL);

        // 4) First-time speaker dropping public `t.me/Ksaao8` link:
        let public_tme = decode_msg(serde_json::json!({
            "message_id": 303,
            "date": 1765000603,
            "chat": { "id": -100100, "type": "supergroup", "title": "VPSMarket" },
            "from": { "id": 991102, "is_bot": false, "first_name": "Mark" },
            "text": "看看这个 https://t.me/Ksaao8"
        }))
        .await;
        let v_tme = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &public_tme,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: false,
                },
                None,
            )
            .await;
        assert!(v_tme.spam);
        assert_eq!(v_tme.rule, RULE_NEWCOMER_LINK);

        // 5) Normal VPS group conversations MUST NEVER false-positive!
        for clean_sample in [
            "今天入1台RN小鸡，圣何塞延迟很稳",
            "@admin 老板，想了解一下你们家美西 CN2 还有货吗？",
            "请问这个开源项目怎么跑 @alice_dev",
        ] {
            let clean_msg = decode_msg(serde_json::json!({
                "message_id": 310,
                "date": 1765000610,
                "chat": { "id": -100100, "type": "supergroup", "title": "VPSMarket" },
                "from": { "id": 991109, "is_bot": false, "first_name": "NormalUser" },
                "text": clean_sample
            }))
            .await;
            let v_clean = detector
                .evaluate::<StubInspector>(
                    EvalInput {
                        message: &clean_msg,
                        linked_chat_id: None,
                        chat_meta_complete: true,
                        approved_messages: 0,
                        cas_enabled: false,
                        bio_check_enabled: false,
                        sticker_check_enabled: true,
                        media_unlock_messages: 2,
                        block_personal_channel_first_msg: true,
                        allow_remote_l1: false,
                    },
                    None,
                )
                .await;
            assert!(
                !v_clean.spam,
                "legitimate VPS chat must never false-positive: {clean_sample} -> {:?}",
                v_clean
            );
        }
    }

    #[tokio::test]
    async fn custom_rules_exempt_allowed_domains_and_block_blacklisted_stickers_handles_and_keywords()
     {
        let detector = Detector::new(&[]);
        let mut cr = CompiledChatRules::default();
        cr.allow_domains.insert("bestcheapvps.org".into());
        cr.block_sticker_sets.insert("fakemoney88_by_bot".into());
        cr.block_handles.insert("ksaao8".into());
        cr.block_keywords.push("专车接码".into());

        // 1) Whitelisted domain in `text_link` is exempted for untrusted newcomer!
        let allowed_link_msg = decode_msg(serde_json::json!({
            "message_id": 401,
            "date": 1765000700,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 8801, "is_bot": false, "first_name": "Buyer" },
            "text": "查看评测详情",
            "entities": [
                { "type": "text_link", "offset": 0, "length": 6, "url": "https://ip.bestcheapvps.org/route" }
            ]
        }))
        .await;
        let v_allowed = detector
            .evaluate_with_rules::<StubInspector>(
                EvalInput {
                    message: &allowed_link_msg,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: false,
                },
                Some(&cr),
                None,
            )
            .await;
        assert!(
            !v_allowed.spam,
            "allowed domain text_link should pass: {v_allowed:?}"
        );

        // 2) Blacklisted sticker pack blocked at L0 even with `allow_remote_l1 = false` and `approved_messages = 3`!
        let bad_sticker = decode_msg(serde_json::json!({
            "message_id": 402,
            "date": 1765000701,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 8802, "is_bot": false, "first_name": "Mule" },
            "sticker": {
                "file_id": "f1",
                "file_unique_id": "u1",
                "type": "regular",
                "width": 512,
                "height": 512,
                "is_animated": false,
                "is_video": false,
                "set_name": "FakeMoney88_by_bot"
            }
        }))
        .await;
        let v_stk = detector
            .evaluate_with_rules::<StubInspector>(
                EvalInput {
                    message: &bad_sticker,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 3,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: false,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: false,
                },
                Some(&cr),
                None,
            )
            .await;
        assert!(v_stk.spam);
        assert_eq!(v_stk.rule, RULE_CUSTOM_STICKER);

        // 3) Blacklisted `@Ksaao8` blocked even with ZERO inducement keywords!
        let bare_handle = decode_msg(serde_json::json!({
            "message_id": 403,
            "date": 1765000702,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 8803, "is_bot": false, "first_name": "Mule2" },
            "text": "有需要直接找 @Ksaao8"
        }))
        .await;
        let v_hdl = detector
            .evaluate_with_rules::<StubInspector>(
                EvalInput {
                    message: &bare_handle,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 2,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    sticker_check_enabled: true,
                    media_unlock_messages: 2,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: false,
                },
                Some(&cr),
                None,
            )
            .await;
        assert!(v_hdl.spam);
        assert_eq!(v_hdl.rule, RULE_CUSTOM_HANDLE);

        // 4) Candidate extractor pulls inline keyword (auto_apply=true), sticker set, handle, and promo domain without poisoning normal text!
        let reported = decode_msg(serde_json::json!({
            "message_id": 404,
            "date": 1765000703,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 8804, "is_bot": false, "first_name": "Spam" },
            "text": "便宜美西 VPS 联系 @scam_boss99 @group_admin https://pay888.vip/deal https://bestcheapvps.org"
        }))
        .await;
        let mut excluded = HashSet::new();
        excluded.insert("group_admin".to_owned());
        let cands = extract_spam_candidates(&reported, "车队代收", &excluded, &cr);
        assert_eq!(cands.len(), 3);
        assert!(cands[0].auto_apply && cands[0].norm_value == "车队代收");
        assert!(
            !cands[1].auto_apply
                && cands[1].kind == CustomRuleKind::BlockHandle
                && cands[1].norm_value == "scam_boss99"
        );
        assert!(
            !cands[2].auto_apply
                && cands[2].kind == CustomRuleKind::BlockKeyword
                && cands[2].raw_value == "pay888.vip"
        );
    }
}
