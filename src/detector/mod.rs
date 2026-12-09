//! L0 structural protocol checks (`external_reply`, `sender_chat`, `story`,
//! disguised `text_link`, obfuscated funnel keywords) and L1 newcomer profile
//! (`GetChat` `bio` / `personal_chat` + CAS cloud blacklist) cascade.

pub mod normalize;

use std::future::Future;
use std::pin::Pin;

use tgbot_rs::types::{
    Chat, ChatFullInfo, ExternalReplyInfo, Message, MessageEntity, MessageOrigin,
};

pub use normalize::{compact_text, normalize_text};

pub const RULE_EXTERNAL_REPLY: &str = "external_reply";
pub const RULE_SENDER_CHAT: &str = "sender_chat";
pub const RULE_FORWARDED_STORY: &str = "story_forward";
pub const RULE_HIDDEN_LINK: &str = "hidden_text_link";
pub const RULE_NEWCOMER_LINK: &str = "newcomer_invite_link";
pub const RULE_AD_KEYWORD: &str = "ad_keyword";
pub const RULE_CAS_BAN: &str = "cas_blacklist";
pub const RULE_PROFILE_BIO_FUNNEL: &str = "profile_bio_channel";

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
    "跑分兼职",
    "u商收u",
    "高价收u",
    "代实名",
    "裸聊",
    "约炮同城",
    "同城上门",
    "迷药",
    "checkmybio",
    "linkinbio",
    "clickmyprofile",
    "guaranteedprofit",
    "pumpchannel",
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
    "洗u",
    "代付",
    "双向联系",
    "私信领",
    "onlyfans",
    "vipchannel",
    "cryptosignal",
    "18plus",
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
}

/// Evaluation parameters for one untrusted group message.
pub struct EvalInput<'a> {
    pub message: &'a Message,
    pub linked_chat_id: Option<i64>,
    /// When `false` (group `getChat` failed), skip structural checks that depend
    /// on knowing `linked_chat_id` so legitimate linked-channel posts are never
    /// false-deleted during transient API hiccups.
    pub chat_meta_complete: bool,
    pub approved_messages: usize,
    pub cas_enabled: bool,
    pub bio_check_enabled: bool,
    pub block_personal_channel_first_msg: bool,
    /// When `false` (per-chat L1 burst limiter tripped), run L0 local checks only.
    pub allow_remote_l1: bool,
}

/// Detection outcome returned by [`Detector::evaluate`].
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

    pub async fn evaluate<I: ProfileInspector>(
        &self,
        in_msg: EvalInput<'_>,
        inspector: Option<&I>,
    ) -> Verdict {
        let msg = in_msg.message;
        let chat_id = msg.chat.id;
        let linked = in_msg.linked_chat_id.filter(|id| *id != 0);

        // L0-1 / L0-2 / L0-3 rely on `linked_chat_id` to exempt the group's own broadcast channel.
        // Only enforce them when group metadata was confirmed (`chat_meta_complete == true`).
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
                && !is_same_or_linked_external_reply(ext, chat_id, linked)
            {
                return Verdict::hit(
                    RULE_EXTERNAL_REPLY,
                    "untrusted member attached cross-channel external_reply widget",
                    describe_external_origin(ext),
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

        // Gather combined text + entities across `text`, `caption`, and `quote`.
        let raw_content = join_non_empty(&[
            msg.text.as_deref(),
            msg.caption.as_deref(),
            msg.quote.as_ref().map(|q| q.text.as_str()),
        ]);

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

        // L0-4: Disguised `text_link` entities or first-message Telegram invite funnels.
        for ent in all_entities {
            match ent.r#type.as_str() {
                "text_link" => {
                    if let Some(url) = ent.url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                        return Verdict::hit(
                            RULE_HIDDEN_LINK,
                            "untrusted member used disguised text_link entity",
                            url,
                        );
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

        if in_msg.approved_messages == 0 && contains_telegram_invite(&normalized) {
            return Verdict::hit(
                RULE_NEWCOMER_LINK,
                "first-time speaker posted Telegram invite link",
                truncate_chars(&raw_content, 120),
            );
        }

        // L0-5: Obfuscation-resistant ad & bio-funnel keywords.
        for kw in &self.compact_message_keywords {
            if !kw.is_empty() && compacted.contains(kw.as_str()) {
                return Verdict::hit(
                    RULE_AD_KEYWORD,
                    format!("matched ad/funnel keyword {kw:?}"),
                    truncate_chars(&raw_content, 120),
                );
            }
        }

        if !in_msg.allow_remote_l1 {
            return Verdict::clean();
        }
        let (Some(from), Some(insp)) = (msg.from.as_ref(), inspector) else {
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
            let verdict = self.evaluate_profile(&profile, &in_msg);
            if verdict.spam {
                return verdict;
            }
        }

        Verdict::clean()
    }

    fn evaluate_profile(&self, profile: &ChatFullInfo, in_msg: &EvalInput<'_>) -> Verdict {
        let bio_raw = profile.bio.as_deref().unwrap_or("").trim();
        let bio_norm = normalize_text(bio_raw);
        let bio_compact = compact_text(&bio_norm);

        for kw in &self.compact_bio_keywords {
            if !kw.is_empty() && bio_compact.contains(kw.as_str()) {
                return Verdict::hit(
                    RULE_PROFILE_BIO_FUNNEL,
                    format!("newcomer bio matched promo keyword {kw:?}"),
                    truncate_chars(bio_raw, 120),
                );
            }
        }

        if contains_telegram_invite(&bio_norm) {
            return Verdict::hit(
                RULE_PROFILE_BIO_FUNNEL,
                "newcomer bio contains Telegram channel/invite link",
                truncate_chars(bio_raw, 120),
            );
        }

        if let Some(ref personal_chat) = profile.personal_chat
            && in_msg.block_personal_channel_first_msg
            && in_msg.approved_messages == 0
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
            if !bio_raw.is_empty()
                && (bio_norm.contains('@')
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
            origin.chat.id == chat_id || Some(origin.chat.id) == linked_chat_id
        }
        MessageOrigin::MessageOriginChat(origin) => {
            origin.sender_chat.id == chat_id || Some(origin.sender_chat.id) == linked_chat_id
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
            format!("channel:{}", format_chat_label(&origin.chat))
        }
        MessageOrigin::MessageOriginChat(origin) => {
            format!("chat:{}", format_chat_label(&origin.sender_chat))
        }
        MessageOrigin::MessageOriginHiddenUser(origin) => {
            format!("hidden_user:{}", origin.sender_user_name)
        }
        MessageOrigin::MessageOriginUser(origin) => {
            format!(
                "user:{}({})",
                origin.sender_user.id, origin.sender_user.first_name
            )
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

fn join_non_empty(parts: &[Option<&str>]) -> String {
    let mut collected = Vec::new();
    for p in parts.iter().flatten() {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            collected.push(trimmed);
        }
    }
    collected.join("\n")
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

#[cfg(test)]
mod tests {
    use super::*;

    struct StubInspector {
        cas_banned: bool,
        profile_json: Option<serde_json::Value>,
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
                    Some(v) => tgbot_ext::decode_large_value_async::<ChatFullInfo>(v)
                        .await
                        .map_err(|e| e.to_string()),
                    None => Err("no profile".to_owned()),
                }
            })
        }
    }

    fn decode_msg(val: serde_json::Value) -> Box<Message> {
        let upd = tgbot_ext::decode_update_value(&serde_json::json!({
            "update_id": 1,
            "message": val
        }))
        .unwrap();
        Box::new(upd.message.clone().unwrap())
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
        }));

        // Against unrelated channel -> caught immediately at L0!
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
                    allow_remote_l1: true,
                },
                None,
            )
            .await;
        assert!(v1.spam);
        assert_eq!(v1.rule, RULE_EXTERNAL_REPLY);

        // When external_reply origin matches the group's own linked_chat_id -> clean!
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
                    allow_remote_l1: true,
                },
                None,
            )
            .await;
        assert!(!v2.spam);

        // When group metadata failed (`chat_meta_complete = false`) -> skipped conservatively!
        let v3 = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &spam_msg,
                    linked_chat_id: None,
                    chat_meta_complete: false,
                    approved_messages: 0,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: true,
                },
                None,
            )
            .await;
        assert!(!v3.spam);
    }

    #[tokio::test]
    async fn catches_obfuscated_keywords_and_newcomer_bio_personal_channel_funnel() {
        let detector = Detector::new(&["自定义黑产词".to_owned()]);

        let obf_msg = decode_msg(serde_json::json!({
            "message_id": 11,
            "date": 1765000000,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 502, "is_bot": false, "first_name": "Bot" },
            "text": "老哥们 看\u{200B}·我\u{200D}·简\u{FEFF}·介 有好东西"
        }));
        let v_obf = detector
            .evaluate::<StubInspector>(
                EvalInput {
                    message: &obf_msg,
                    linked_chat_id: None,
                    chat_meta_complete: true,
                    approved_messages: 1,
                    cas_enabled: false,
                    bio_check_enabled: false,
                    block_personal_channel_first_msg: true,
                    allow_remote_l1: true,
                },
                None,
            )
            .await;
        assert!(v_obf.spam);
        assert_eq!(v_obf.rule, RULE_AD_KEYWORD);

        // Clean text "大家好", but profile mounts a PersonalChat channel + "@my_vip_chan" funnel bio!
        let innocent_msg = decode_msg(serde_json::json!({
            "message_id": 12,
            "date": 1765000000,
            "chat": { "id": -100100, "type": "supergroup" },
            "from": { "id": 503, "is_bot": false, "first_name": "Lurker" },
            "text": "大家好，请多指教"
        }));
        let inspector = StubInspector {
            cas_banned: false,
            profile_json: Some(serde_json::json!({
                "id": 503,
                "type": "private",
                "first_name": "Lurker",
                "accent_color_id": 1,
                "max_reaction_count": 1,
                "accepted_gift_types": {
                    "unlimited_gifts": false,
                    "limited_gifts": false,
                    "unique_gifts": false,
                    "premium_subscription": false,
                    "gifts_from_channels": false
                },
                "bio": "每天更新精选内容 👉 @daily_promo_chan",
                "personal_chat": {
                    "id": -100777666,
                    "type": "channel",
                    "title": "精选动态"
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
                    allow_remote_l1: true,
                },
                Some(&inspector),
            )
            .await;
        assert!(v_bio.spam);
        assert_eq!(v_bio.rule, RULE_PROFILE_BIO_FUNNEL);
    }
}
