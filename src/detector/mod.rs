//! L0 structural protocol checks (`external_reply`, `sender_chat`, `story`,
//! disguised `text_link`, display-name ad billboards, profit-template & obfuscated
//! funnel keywords) and L1 newcomer/joiner profile (`GetChat` `bio` / `personal_chat`
//! + `@handle` CTA funnels + CAS cloud blacklist) cascade.

pub mod normalize;

use std::borrow::Borrow;
use std::future::Future;
use std::pin::Pin;

use tgbot_rs::types::{
    Chat, ChatFullInfo, ExternalReplyInfo, Message, MessageEntity, MessageOrigin,
    MessageOriginChannel, MessageOriginChat, MessageOriginUser, User,
};

pub use normalize::{compact_text, normalize_text};

pub const RULE_EXTERNAL_REPLY: &str = "external_reply";
pub const RULE_SENDER_CHAT: &str = "sender_chat";
pub const RULE_FORWARDED_STORY: &str = "story_forward";
pub const RULE_HIDDEN_LINK: &str = "hidden_text_link";
pub const RULE_NEWCOMER_LINK: &str = "newcomer_invite_link";
pub const RULE_AD_KEYWORD: &str = "ad_keyword";
pub const RULE_DISPLAY_NAME_AD: &str = "display_name_ad";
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
    "跑分车队",
    "u商收u",
    "高价收u",
    "黑u白资",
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
    pub chat_meta_complete: bool,
    pub approved_messages: usize,
    pub cas_enabled: bool,
    pub bio_check_enabled: bool,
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
        let name_verdict = self.evaluate_display_name(input.user);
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
            let verdict = self.evaluate_profile(
                &profile,
                input.user.username.as_deref(),
                0,
                input.block_personal_channel,
            );
            if verdict.spam {
                return verdict;
            }
        }

        Verdict::clean()
    }

    /// Inspect a user's `first_name` + `last_name` for ad billboards (`赚麻了🔥跑进来👍日入1萬`).
    pub fn evaluate_display_name(&self, user: &User) -> Verdict {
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
            let name_verdict = self.evaluate_display_name(from);
            if name_verdict.spam {
                return name_verdict;
            }
        }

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
            let verdict = self.evaluate_profile(
                &profile,
                from.username.as_deref(),
                in_msg.approved_messages,
                in_msg.block_personal_channel_first_msg,
            );
            if verdict.spam {
                return verdict;
            }
        }

        Verdict::clean()
    }

    fn evaluate_profile(
        &self,
        profile: &ChatFullInfo,
        own_username: Option<&str>,
        approved_messages: usize,
        block_personal_channel_first_msg: bool,
    ) -> Verdict {
        let bio_raw = profile.bio.as_deref().unwrap_or("").trim();
        let bio_norm = normalize_text(bio_raw);
        let bio_compact = compact_text(&bio_norm);
        let effective_own = own_username.or(profile.username.as_deref());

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
        "天入",
        "天赚",
        "一天赚",
        "一天搞",
        "一天入",
        "每天赚",
        "每天搞",
        "单日赚",
        "单日搞",
        "月入",
        "月赚",
        "天搞",
    ];

    for prefix in PREFIXES {
        let mut search_from = 0usize;
        while let Some(rel) = compacted[search_from..].find(prefix) {
            let start = search_from + rel;
            // `"天搞"` requires a preceding digit or CJK numeral (`1天搞2万` / `三天搞五万`)
            if *prefix == "天搞" {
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
    let mut saw_ascii_digit = false;

    while let Some(&ch) = chars.peek() {
        if is_numeral_or_quantifier(ch) && count < 8 {
            if ch.is_ascii_digit() {
                saw_ascii_digit = true;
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

    let Some(unit) = chars.next() else {
        return false;
    };
    if matches!(unit, '万' | '千' | '元' | '块' | '刀' | '米') {
        return true;
    }
    // Allow `300u` / `2w` only after explicit ASCII digits and not inside an English word.
    if saw_ascii_digit && matches!(unit, 'u' | 'w') {
        let next_is_alpha = chars.peek().is_some_and(|c| c.is_ascii_alphabetic());
        if !next_is_alpha {
            return true;
        }
    }
    false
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
    use crate::runtime::{decode_large_value, decode_update_value};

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
                        allow_remote_l1: false,
                    },
                    None,
                )
                .await;
            assert!(verdict.spam, "expected multilingual hit for {sample}");
            assert_eq!(verdict.rule, RULE_AD_KEYWORD);
        }
    }
}
