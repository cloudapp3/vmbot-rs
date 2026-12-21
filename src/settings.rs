//! Stateless private self-service `/settings` control panel (`vms:` <= 64-byte
//! inline callback protocol + `#vmcfg:` `ForceReply` rule entry) and `/spam`
//! report feedback card builder.

use std::time::Duration;

use tgbot_rs::types::{ForceReply, InlineKeyboardButton, InlineKeyboardMarkup};

use crate::config::{Config, PunishAction, format_compact_duration};
use crate::detector::truncate_chars;
use crate::format::escape_html;
use crate::i18n::Lang;
use crate::store::{ChatPolicy, CustomRule, CustomRuleKind, PolicyPreset, ReportCandidate};

const GROUPS_PER_PAGE: usize = 8;
const RULES_PER_PAGE: usize = 8;

/// Resolved per-group effective policy combining `ChatPolicy` overrides with `Config` defaults.
#[derive(Debug, Clone)]
pub struct EffectiveGroupPolicy {
    pub punish_action: PunishAction,
    pub punish_overridden: bool,
    pub trust_threshold: usize,
    pub trust_overridden: bool,
    pub media_unlock_messages: usize,
    pub media_overridden: bool,
    pub strike_mute_threshold: usize,
    pub strike_mute_duration: Duration,
    pub strike_overridden: bool,
    pub join_check_enabled: bool,
    pub join_overridden: bool,
    pub clean_service_msg_enabled: bool,
    pub clean_service_overridden: bool,
    pub bio_check_enabled: bool,
    pub bio_overridden: bool,
    pub sticker_check_enabled: bool,
    pub sticker_overridden: bool,
    pub cas_enabled: bool,
    pub cas_overridden: bool,
    pub lang: Lang,
    pub lang_overridden: bool,
    pub audit_chat_id: Option<i64>,
}

impl EffectiveGroupPolicy {
    pub fn resolve(cfg: &Config, pol: &ChatPolicy, fallback_lang: Lang) -> Self {
        let strike_dur = pol
            .strike_mute_duration_secs
            .map(Duration::from_secs)
            .unwrap_or(cfg.strike_mute_duration);
        Self {
            punish_action: pol.punish_action.unwrap_or(cfg.punish_action),
            punish_overridden: pol.punish_action.is_some(),
            trust_threshold: pol.trust_threshold.unwrap_or(cfg.trust_threshold).max(1),
            trust_overridden: pol.trust_threshold.is_some(),
            media_unlock_messages: pol
                .media_unlock_messages
                .unwrap_or(cfg.media_unlock_messages),
            media_overridden: pol.media_unlock_messages.is_some(),
            strike_mute_threshold: pol
                .strike_mute_threshold
                .unwrap_or(cfg.strike_mute_threshold),
            strike_mute_duration: strike_dur,
            strike_overridden: pol.strike_mute_threshold.is_some()
                || pol.strike_mute_duration_secs.is_some(),
            join_check_enabled: pol.join_check_enabled.unwrap_or(cfg.join_check_enabled),
            join_overridden: pol.join_check_enabled.is_some(),
            clean_service_msg_enabled: pol
                .clean_service_msg_enabled
                .unwrap_or(cfg.clean_service_messages),
            clean_service_overridden: pol.clean_service_msg_enabled.is_some(),
            bio_check_enabled: pol.bio_check_enabled.unwrap_or(cfg.bio_check_enabled),
            bio_overridden: pol.bio_check_enabled.is_some(),
            sticker_check_enabled: pol
                .sticker_check_enabled
                .unwrap_or(cfg.sticker_check_enabled),
            sticker_overridden: pol.sticker_check_enabled.is_some(),
            cas_enabled: pol.cas_enabled.unwrap_or(cfg.cas_enabled),
            cas_overridden: pol.cas_enabled.is_some(),
            lang: pol.lang.unwrap_or(fallback_lang),
            lang_overridden: pol.lang.is_some(),
            audit_chat_id: pol.audit_chat_id,
        }
    }
}

/// Multi-state fields cycled via `vms:cyc:<chat_id>:<field>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CycleField {
    Mode,
    Trust,
    Media,
    Strike,
    Lang,
}

impl CycleField {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "mode" => Some(Self::Mode),
            "trust" => Some(Self::Trust),
            "media" => Some(Self::Media),
            "strike" => Some(Self::Strike),
            "lang" => Some(Self::Lang),
            _ => None,
        }
    }

    pub fn apply(self, pol: &mut ChatPolicy) {
        match self {
            Self::Mode => {
                pol.punish_action = match pol.punish_action {
                    None => Some(PunishAction::Delete),
                    Some(PunishAction::Delete) => Some(PunishAction::Mute),
                    Some(PunishAction::Mute) => Some(PunishAction::Ban),
                    Some(PunishAction::Ban) => None,
                };
            }
            Self::Trust => {
                pol.trust_threshold = match pol.trust_threshold {
                    None => Some(3),
                    Some(3) => Some(5),
                    Some(5) => Some(8),
                    Some(8) => Some(10),
                    _ => None,
                };
            }
            Self::Media => {
                pol.media_unlock_messages = match pol.media_unlock_messages {
                    None => Some(0),
                    Some(0) => Some(1),
                    Some(1) => Some(2),
                    Some(2) => Some(3),
                    Some(3) => Some(5),
                    _ => None,
                };
            }
            Self::Strike => {
                const D7: u64 = 7 * 86_400;
                const D1: u64 = 24 * 3600;
                let next = match (pol.strike_mute_threshold, pol.strike_mute_duration_secs) {
                    (None, _) => Some((2, D7)),
                    (Some(2), _) => Some((3, D7)),
                    (Some(3), Some(D7) | None) => Some((5, D1)),
                    (Some(5), _) => Some((0, D7)),
                    _ => None,
                };
                match next {
                    Some((t, d)) => {
                        pol.strike_mute_threshold = Some(t);
                        pol.strike_mute_duration_secs = Some(d);
                    }
                    None => {
                        pol.strike_mute_threshold = None;
                        pol.strike_mute_duration_secs = None;
                    }
                }
            }
            Self::Lang => {
                pol.lang = match pol.lang {
                    None => Some(Lang::Zh),
                    Some(Lang::Zh) => Some(Lang::En),
                    Some(Lang::En) => Some(Lang::Ru),
                    Some(Lang::Ru) => Some(Lang::Es),
                    Some(Lang::Es) => Some(Lang::Ja),
                    Some(Lang::Ja) => Some(Lang::Ko),
                    Some(Lang::Ko) => Some(Lang::Pt),
                    Some(Lang::Pt) => Some(Lang::De),
                    Some(Lang::De) => None,
                };
            }
        }
    }
}

/// Boolean / DM-binding switches flipped in 1 click via `vms:tog:<chat_id>:<field>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleField {
    Join,
    CleanService,
    Bio,
    Sticker,
    Cas,
    AuditLog,
}

impl ToggleField {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "join" => Some(Self::Join),
            "svc" => Some(Self::CleanService),
            "bio" => Some(Self::Bio),
            "stk" => Some(Self::Sticker),
            "cas" => Some(Self::Cas),
            "log" => Some(Self::AuditLog),
            _ => None,
        }
    }

    pub fn apply(self, pol: &mut ChatPolicy, cfg: &Config, viewer_dm_id: i64) {
        match self {
            Self::Join => {
                let cur = pol.join_check_enabled.unwrap_or(cfg.join_check_enabled);
                pol.join_check_enabled = Some(!cur);
            }
            Self::CleanService => {
                let cur = pol
                    .clean_service_msg_enabled
                    .unwrap_or(cfg.clean_service_messages);
                pol.clean_service_msg_enabled = Some(!cur);
            }
            Self::Bio => {
                let cur = pol.bio_check_enabled.unwrap_or(cfg.bio_check_enabled);
                pol.bio_check_enabled = Some(!cur);
            }
            Self::Sticker => {
                let cur = pol
                    .sticker_check_enabled
                    .unwrap_or(cfg.sticker_check_enabled);
                pol.sticker_check_enabled = Some(!cur);
            }
            Self::Cas => {
                let cur = pol.cas_enabled.unwrap_or(cfg.cas_enabled);
                pol.cas_enabled = Some(!cur);
            }
            Self::AuditLog => {
                if pol.audit_chat_id == Some(viewer_dm_id) {
                    pol.audit_chat_id = Some(0);
                } else {
                    pol.audit_chat_id = Some(viewer_dm_id);
                }
            }
        }
    }
}

/// Parsed stateless `vms:<op>:<chat_id>:<arg>` callback payload (all <= 38 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmsAction {
    ListGroups {
        page: usize,
    },
    OpenGroup {
        chat_id: i64,
    },
    ApplyPreset {
        chat_id: i64,
        preset: Option<PolicyPreset>,
    },
    CycleField {
        chat_id: i64,
        field: CycleField,
    },
    ToggleField {
        chat_id: i64,
        field: ToggleField,
    },
    OpenRules {
        chat_id: i64,
        page: usize,
    },
    RemoveRule {
        chat_id: i64,
        rule_id: i64,
    },
    PromptAddRule {
        chat_id: i64,
        kind: CustomRuleKind,
    },
    ApplyCandidate {
        chat_id: i64,
        candidate_id: i64,
    },
    PromoteGlobal {
        chat_id: i64,
        batch_id: i64,
    },
    UndoSpamBatch {
        chat_id: i64,
        batch_id: i64,
    },
}

pub fn parse_vms_callback(data: &str) -> Option<VmsAction> {
    let mut parts = data.split(':');
    if parts.next()? != "vms" {
        return None;
    }
    let op = parts.next()?;
    let cid = parts.next()?.parse::<i64>().ok()?;
    let arg = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    match op {
        "list" => Some(VmsAction::ListGroups {
            page: arg.parse::<usize>().ok()?,
        }),
        "open" => (cid < 0).then_some(VmsAction::OpenGroup { chat_id: cid }),
        "pre" => {
            if cid >= 0 {
                return None;
            }
            if arg == "def" {
                Some(VmsAction::ApplyPreset {
                    chat_id: cid,
                    preset: None,
                })
            } else {
                Some(VmsAction::ApplyPreset {
                    chat_id: cid,
                    preset: Some(PolicyPreset::parse(arg)?),
                })
            }
        }
        "cyc" => (cid < 0).then_some(VmsAction::CycleField {
            chat_id: cid,
            field: CycleField::parse(arg)?,
        }),
        "tog" => (cid < 0).then_some(VmsAction::ToggleField {
            chat_id: cid,
            field: ToggleField::parse(arg)?,
        }),
        "rules" => (cid < 0).then_some(VmsAction::OpenRules {
            chat_id: cid,
            page: arg.parse::<usize>().ok()?,
        }),
        "rmr" => (cid < 0).then_some(VmsAction::RemoveRule {
            chat_id: cid,
            rule_id: arg.parse::<i64>().ok()?,
        }),
        "ask" => (cid < 0).then_some(VmsAction::PromptAddRule {
            chat_id: cid,
            kind: CustomRuleKind::parse(arg)?,
        }),
        "add" => (cid < 0).then_some(VmsAction::ApplyCandidate {
            chat_id: cid,
            candidate_id: arg.parse::<i64>().ok()?,
        }),
        "gadd" => (cid < 0).then_some(VmsAction::PromoteGlobal {
            chat_id: cid,
            batch_id: arg.parse::<i64>().ok()?,
        }),
        "undo" => (cid < 0).then_some(VmsAction::UndoSpamBatch {
            chat_id: cid,
            batch_id: arg.parse::<i64>().ok()?,
        }),
        _ => None,
    }
}

/// Parse `#vmcfg:<chat_id>:<kind>` anchor embedded inside a `ForceReply` prompt message.
pub fn parse_force_reply_anchor(prompt_text: &str) -> Option<(i64, CustomRuleKind)> {
    let idx = prompt_text.find("#vmcfg:")?;
    let rest = &prompt_text[idx + "#vmcfg:".len()..];
    let token: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
        .collect();
    let (cid_str, kind_str) = token.split_once(':')?;
    let cid = cid_str.parse::<i64>().ok()?;
    if cid >= 0 {
        return None;
    }
    let kind = CustomRuleKind::parse(kind_str)?;
    Some((cid, kind))
}

pub fn build_start_settings_keyboard(lang: Lang) -> InlineKeyboardMarkup {
    let label = if lang == Lang::Zh {
        "⚙️ 管理群组策略与黑白名单 (/settings)"
    } else {
        "⚙️ Manage Group Policies & Rules (/settings)"
    };
    InlineKeyboardMarkup {
        inline_keyboard: vec![vec![cb_btn(label, "vms:list:0:0".to_owned())]],
        force_reply: None,
    }
}

pub fn render_group_redirect_hint(
    lang: Lang,
    chat_id: i64,
    bot_username: Option<&str>,
) -> (String, Option<InlineKeyboardMarkup>) {
    let text = if lang == Lang::Zh {
        "⚙️ 为避免打扰群聊，请点击下方按钮在私聊中配置本群独立防广告策略与黑白名单（本提示 12 秒后自动销毁）："
            .to_owned()
    } else {
        "⚙️ Open private chat below to configure per-group anti-ad policies & custom rules (auto-deletes in 12s):"
            .to_owned()
    };

    let markup = bot_username.filter(|u| !u.is_empty()).map(|uname| {
        let btn_label = if lang == Lang::Zh {
            "⚙️ 打开本群私聊配置台"
        } else {
            "⚙️ Open Group Settings in DM"
        };
        InlineKeyboardMarkup {
            inline_keyboard: vec![vec![InlineKeyboardButton {
                text: btn_label.to_owned(),
                url: Some(format!("https://t.me/{uname}?start=cfg_{chat_id}")),
                ..Default::default()
            }]],
            force_reply: None,
        }
    });
    (text, markup)
}

/// Render the private-chat group picker listing groups where the user has `can_restrict_members`.
pub fn render_group_picker(
    lang: Lang,
    manageable_groups: &[(i64, String)],
    page: usize,
) -> (String, InlineKeyboardMarkup) {
    let zh = lang == Lang::Zh;
    if manageable_groups.is_empty() {
        let html = if zh {
            "⚙️ <b>群组策略控制台</b>\n\n\
             暂未检测到你拥有管理权限（封禁成员权限）的受保护群组。\n\
             • 请先将 Bot 拉入群组并设为管理员（勾选<b>删除消息</b>与<b>封禁用户</b>权限）；\n\
             • 然后在群内发送一次 <code>/settings</code> 或 <code>/status</code> 即可在此处管理。"
                .to_owned()
        } else {
            "⚙️ <b>Group Policy Console</b>\n\n\
             No protected groups where you hold ban/restrict admin permissions were found yet.\n\
             • Add the bot to your group as administrator with <b>Delete messages</b> & <b>Ban users</b>;\n\
             • Send <code>/settings</code> or <code>/status</code> once in that group to register it."
                .to_owned()
        };
        let kb = InlineKeyboardMarkup {
            inline_keyboard: vec![vec![cb_btn(
                if zh {
                    "🔄 刷新群组列表"
                } else {
                    "🔄 Refresh Groups"
                },
                "vms:list:0:0".to_owned(),
            )]],
            force_reply: None,
        };
        return (html, kb);
    }

    let total_pages = manageable_groups.len().div_ceil(GROUPS_PER_PAGE).max(1);
    let safe_page = page.min(total_pages - 1);
    let start = safe_page * GROUPS_PER_PAGE;
    let slice = &manageable_groups[start..(start + GROUPS_PER_PAGE).min(manageable_groups.len())];

    let html = if zh {
        format!(
            "⚙️ <b>选择要配置的群组</b>（共 {} 个可管理群，第 {}/{} 页）\n\
             点击下方群组即可独立调整处置模式、信任门槛、场景预设及自定义黑白词库：",
            manageable_groups.len(),
            safe_page + 1,
            total_pages
        )
    } else {
        format!(
            "⚙️ <b>Select a Group to Configure</b> ({} manageable groups, page {}/{})\n\
             Tap a group below to customize its enforcement mode, thresholds, presets, and custom blacklists:",
            manageable_groups.len(),
            safe_page + 1,
            total_pages
        )
    };

    let mut rows: Vec<Vec<InlineKeyboardButton>> = Vec::new();
    for (cid, title) in slice {
        let disp = if title.trim().is_empty() {
            format!("Group {cid}")
        } else {
            format!("🛡 {} ({cid})", truncate_chars(title, 26))
        };
        rows.push(vec![cb_btn(&disp, format!("vms:open:{cid}:0"))]);
    }

    if total_pages > 1 {
        let mut nav = Vec::new();
        if safe_page > 0 {
            nav.push(cb_btn(
                if zh {
                    "⬅️ 上一页"
                } else {
                    "⬅️ Prev"
                },
                format!("vms:list:0:{}", safe_page - 1),
            ));
        }
        if safe_page + 1 < total_pages {
            nav.push(cb_btn(
                if zh {
                    "下一页 ➡️"
                } else {
                    "Next ➡️"
                },
                format!("vms:list:0:{}", safe_page + 1),
            ));
        }
        if !nav.is_empty() {
            rows.push(nav);
        }
    }

    (
        html,
        InlineKeyboardMarkup {
            inline_keyboard: rows,
            force_reply: None,
        },
    )
}

/// Render the full per-group policy panel (`vms:open:<chat_id>:0`).
pub fn render_group_settings_panel(
    ui_lang: Lang,
    chat_id: i64,
    chat_title: Option<&str>,
    eff: &EffectiveGroupPolicy,
    rule_counts: (usize, usize),
    viewer_dm_id: i64,
) -> (String, InlineKeyboardMarkup) {
    let zh = ui_lang == Lang::Zh;
    let title_disp = chat_title
        .filter(|t| !t.trim().is_empty())
        .map(escape_html)
        .unwrap_or_else(|| chat_id.to_string());

    let mark = |overridden: bool| if overridden { "*" } else { "" };
    let yn = |on: bool| if on { "✅" } else { "❌" };
    let strike_str = if eff.strike_mute_threshold == 0 {
        if zh {
            "已关".to_owned()
        } else {
            "off".to_owned()
        }
    } else {
        format!(
            "{}x→{}",
            eff.strike_mute_threshold,
            format_compact_duration(eff.strike_mute_duration)
        )
    };

    let audit_status = match eff.audit_chat_id {
        Some(0) => {
            if zh {
                "🔇 已关闭推送*"
            } else {
                "🔇 Muted*"
            }
        }
        Some(id) if id == viewer_dm_id => {
            if zh {
                "📩 当前私聊 (已绑定*)"
            } else {
                "📩 Bound to this DM*"
            }
        }
        Some(_) => {
            if zh {
                "📩 已绑定其他管理会话*"
            } else {
                "📩 Bound to another admin chat*"
            }
        }
        None => {
            if zh {
                "跟随全局默认"
            } else {
                "Global default"
            }
        }
    };

    let (group_rules, global_rules) = rule_counts;
    let html = if zh {
        format!(
            "⚙️ <b>群组独立策略 · {title_disp}</b> (<code>{chat_id}</code>)\n\
             <i>带 <code>*</code> 项表示本群独立覆盖值，其余跟随全局默认</i>\n\n\
             • 处置模式: <code>{}{}</code>  |  三振禁言: <code>{}{}</code>\n\
             • 白名单门槛: <code>{}{}</code> 条  |  富媒体解锁: <code>{}{}</code> 条\n\
             • 入群静默检: {}{}  |  简介/频道检: {}{}\n\
             • 贴纸包透视: {}{}  |  CAS 云黑库: {}{}\n\
             • 入退群清理: {}{}  |  群语言: <code>{}{}</code>\n\
             • 审计通知: {audit_status}\n\
             • 动态规则库: 本群专属 <b>{group_rules}</b> 条（另含全局联防 <b>{global_rules}</b> 条）",
            eff.punish_action,
            mark(eff.punish_overridden),
            strike_str,
            mark(eff.strike_overridden),
            eff.trust_threshold,
            mark(eff.trust_overridden),
            eff.media_unlock_messages,
            mark(eff.media_overridden),
            yn(eff.join_check_enabled),
            mark(eff.join_overridden),
            yn(eff.bio_check_enabled),
            mark(eff.bio_overridden),
            yn(eff.sticker_check_enabled),
            mark(eff.sticker_overridden),
            yn(eff.cas_enabled),
            mark(eff.cas_overridden),
            yn(eff.clean_service_msg_enabled),
            mark(eff.clean_service_overridden),
            eff.lang.short_label(),
            mark(eff.lang_overridden),
        )
    } else {
        format!(
            "⚙️ <b>Group Policy · {title_disp}</b> (<code>{chat_id}</code>)\n\
             <i>Fields marked <code>*</code> override global defaults for this group</i>\n\n\
             • Mode: <code>{}{}</code>  |  Strike Mute: <code>{}{}</code>\n\
             • Trust Gate: <code>{}{}</code> msgs  |  Media Lock: <code>{}{}</code> msgs\n\
             • Join Check: {}{}  |  Bio/Channel: {}{}\n\
             • Sticker Pack: {}{}  |  CAS Cloud: {}{}\n\
             • Clean Join/Leave: {}{}  |  Language: <code>{}{}</code>\n\
             • Audit DM: {audit_status}\n\
             • Custom Rules: <b>{group_rules}</b> group rules (+<b>{global_rules}</b> global)",
            eff.punish_action,
            mark(eff.punish_overridden),
            strike_str,
            mark(eff.strike_overridden),
            eff.trust_threshold,
            mark(eff.trust_overridden),
            eff.media_unlock_messages,
            mark(eff.media_overridden),
            yn(eff.join_check_enabled),
            mark(eff.join_overridden),
            yn(eff.bio_check_enabled),
            mark(eff.bio_overridden),
            yn(eff.sticker_check_enabled),
            mark(eff.sticker_overridden),
            yn(eff.cas_enabled),
            mark(eff.cas_overridden),
            yn(eff.clean_service_msg_enabled),
            mark(eff.clean_service_overridden),
            eff.lang.short_label(),
            mark(eff.lang_overridden),
        )
    };

    let bound_here = eff.audit_chat_id == Some(viewer_dm_id);
    let rows = if zh {
        vec![
            vec![
                cb_btn("⚡ 严格交易", format!("vms:pre:{chat_id}:strict")),
                cb_btn("🛠 技术交流", format!("vms:pre:{chat_id}:tech")),
                cb_btn("☕ 宽松吹水", format!("vms:pre:{chat_id}:chill")),
            ],
            vec![
                cb_btn(
                    &format!(
                        "🔨 模式: {}{}",
                        eff.punish_action,
                        mark(eff.punish_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:mode"),
                ),
                cb_btn(
                    &format!("⏳ 三振: {strike_str}{}", mark(eff.strike_overridden)),
                    format!("vms:cyc:{chat_id}:strike"),
                ),
            ],
            vec![
                cb_btn(
                    &format!(
                        "📈 信任: {}条{}",
                        eff.trust_threshold,
                        mark(eff.trust_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:trust"),
                ),
                cb_btn(
                    &format!(
                        "🖼 媒体锁: {}条{}",
                        eff.media_unlock_messages,
                        mark(eff.media_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:media"),
                ),
            ],
            vec![
                cb_btn(
                    &format!("🚪 入群检: {}", yn(eff.join_check_enabled)),
                    format!("vms:tog:{chat_id}:join"),
                ),
                cb_btn(
                    &format!("🪪 简介检: {}", yn(eff.bio_check_enabled)),
                    format!("vms:tog:{chat_id}:bio"),
                ),
                cb_btn(
                    &format!("🎭 贴纸检: {}", yn(eff.sticker_check_enabled)),
                    format!("vms:tog:{chat_id}:stk"),
                ),
            ],
            vec![
                cb_btn(
                    &format!(
                        "🧹 删入退群: {}{}",
                        yn(eff.clean_service_msg_enabled),
                        mark(eff.clean_service_overridden)
                    ),
                    format!("vms:tog:{chat_id}:svc"),
                ),
                cb_btn(
                    &format!("🌐 CAS: {}", yn(eff.cas_enabled)),
                    format!("vms:tog:{chat_id}:cas"),
                ),
            ],
            vec![
                cb_btn(
                    &format!(
                        "🌍 语言: {}{}",
                        eff.lang.short_label(),
                        mark(eff.lang_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:lang"),
                ),
                cb_btn(
                    if bound_here {
                        "📩 审计: 已绑我"
                    } else {
                        "📩 审计: 绑定我"
                    },
                    format!("vms:tog:{chat_id}:log"),
                ),
            ],
            vec![cb_btn(
                &format!("📕 管理黑白词 / 放行域名 / 黑贴纸包 ({group_rules})"),
                format!("vms:rules:{chat_id}:0"),
            )],
            vec![
                cb_btn("🔄 恢复默认阈值", format!("vms:pre:{chat_id}:def")),
                cb_btn("⬅️ 返回群列表", "vms:list:0:0".to_owned()),
            ],
        ]
    } else {
        vec![
            vec![
                cb_btn("⚡ Strict Trade", format!("vms:pre:{chat_id}:strict")),
                cb_btn("🛠 Tech Group", format!("vms:pre:{chat_id}:tech")),
                cb_btn("☕ Chill Chat", format!("vms:pre:{chat_id}:chill")),
            ],
            vec![
                cb_btn(
                    &format!(
                        "🔨 Mode: {}{}",
                        eff.punish_action,
                        mark(eff.punish_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:mode"),
                ),
                cb_btn(
                    &format!("⏳ Strikes: {strike_str}{}", mark(eff.strike_overridden)),
                    format!("vms:cyc:{chat_id}:strike"),
                ),
            ],
            vec![
                cb_btn(
                    &format!(
                        "📈 Trust: {}{}",
                        eff.trust_threshold,
                        mark(eff.trust_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:trust"),
                ),
                cb_btn(
                    &format!(
                        "🖼 MediaLock: {}{}",
                        eff.media_unlock_messages,
                        mark(eff.media_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:media"),
                ),
            ],
            vec![
                cb_btn(
                    &format!("🚪 Join: {}", yn(eff.join_check_enabled)),
                    format!("vms:tog:{chat_id}:join"),
                ),
                cb_btn(
                    &format!("🪪 Bio: {}", yn(eff.bio_check_enabled)),
                    format!("vms:tog:{chat_id}:bio"),
                ),
                cb_btn(
                    &format!("🎭 Sticker: {}", yn(eff.sticker_check_enabled)),
                    format!("vms:tog:{chat_id}:stk"),
                ),
            ],
            vec![
                cb_btn(
                    &format!(
                        "🧹 Join/Leave: {}{}",
                        yn(eff.clean_service_msg_enabled),
                        mark(eff.clean_service_overridden)
                    ),
                    format!("vms:tog:{chat_id}:svc"),
                ),
                cb_btn(
                    &format!("🌐 CAS: {}", yn(eff.cas_enabled)),
                    format!("vms:tog:{chat_id}:cas"),
                ),
            ],
            vec![
                cb_btn(
                    &format!(
                        "🌍 Lang: {}{}",
                        eff.lang.short_label(),
                        mark(eff.lang_overridden)
                    ),
                    format!("vms:cyc:{chat_id}:lang"),
                ),
                cb_btn(
                    if bound_here {
                        "📩 Audit: Bound"
                    } else {
                        "📩 Bind Audit DM"
                    },
                    format!("vms:tog:{chat_id}:log"),
                ),
            ],
            vec![cb_btn(
                &format!("📕 Manage Custom Rules & Allow Domains ({group_rules})"),
                format!("vms:rules:{chat_id}:0"),
            )],
            vec![
                cb_btn("🔄 Reset Defaults", format!("vms:pre:{chat_id}:def")),
                cb_btn("⬅️ All Groups", "vms:list:0:0".to_owned()),
            ],
        ]
    };

    (
        html,
        InlineKeyboardMarkup {
            inline_keyboard: rows,
            force_reply: None,
        },
    )
}

/// Render the custom rules sub-panel (`vms:rules:<chat_id>:<page>`) allowing 1-click deletion
/// and `ForceReply` rule addition.
pub fn render_group_rules_panel(
    lang: Lang,
    chat_id: i64,
    chat_title: Option<&str>,
    rules: &[CustomRule],
    global_count: usize,
    page: usize,
) -> (String, InlineKeyboardMarkup) {
    let zh = lang == Lang::Zh;
    let title_disp = chat_title
        .filter(|t| !t.trim().is_empty())
        .map(escape_html)
        .unwrap_or_else(|| chat_id.to_string());

    let total_pages = rules.len().div_ceil(RULES_PER_PAGE).max(1);
    let safe_page = page.min(total_pages - 1);
    let start = safe_page * RULES_PER_PAGE;
    let slice = if rules.is_empty() {
        &[][..]
    } else {
        &rules[start..(start + RULES_PER_PAGE).min(rules.len())]
    };

    let mut html = if zh {
        format!(
            "📕 <b>自定义黑白词与贴纸库 · {title_disp}</b> (<code>{chat_id}</code>)\n\
             本群规则 <b>{}</b> 条（全局联防库另生效 <b>{global_count}</b> 条）\n\n",
            rules.len()
        )
    } else {
        format!(
            "📕 <b>Custom Rules & Blacklists · {title_disp}</b> (<code>{chat_id}</code>)\n\
             <b>{}</b> group rules active (+<b>{global_count}</b> global shared rules)\n\n",
            rules.len()
        )
    };

    if slice.is_empty() {
        html.push_str(if zh {
            "<i>暂无本群自定义规则。点击下方按钮添加，或在群内回复漏网广告发送 <code>/spam</code> 自动提取。</i>"
        } else {
            "<i>No custom group rules yet. Use the buttons below or reply <code>/spam</code> to an ad in the group.</i>"
        });
    } else {
        for r in slice {
            let badge = kind_badge(lang, r.kind);
            html.push_str(&format!(
                "• {badge}: <code>{}</code>\n",
                escape_html(&r.raw_value)
            ));
        }
        html.push_str(if zh {
            "\n<i>点击下方带 🗑 的按钮即可移除对应规则：</i>"
        } else {
            "\n<i>Tap any 🗑 button below to remove that rule:</i>"
        });
    }

    let mut rows: Vec<Vec<InlineKeyboardButton>> = Vec::new();
    for pair in slice.chunks(2) {
        let mut r_row = Vec::with_capacity(2);
        for item in pair {
            let label = format!("🗑 {}", truncate_chars(&item.raw_value, 18));
            r_row.push(cb_btn(&label, format!("vms:rmr:{chat_id}:{}", item.id)));
        }
        rows.push(r_row);
    }

    if total_pages > 1 {
        let mut nav = Vec::new();
        if safe_page > 0 {
            nav.push(cb_btn(
                if zh {
                    "⬅️ 上一页"
                } else {
                    "⬅️ Prev"
                },
                format!("vms:rules:{chat_id}:{}", safe_page - 1),
            ));
        }
        if safe_page + 1 < total_pages {
            nav.push(cb_btn(
                if zh {
                    "下一页 ➡️"
                } else {
                    "Next ➡️"
                },
                format!("vms:rules:{chat_id}:{}", safe_page + 1),
            ));
        }
        if !nav.is_empty() {
            rows.push(nav);
        }
    }

    if zh {
        rows.push(vec![
            cb_btn("➕ 加违禁词", format!("vms:ask:{chat_id}:kw")),
            cb_btn("🌐 加放行域名", format!("vms:ask:{chat_id}:dom")),
        ]);
        rows.push(vec![
            cb_btn("🎭 加黑贴纸包", format!("vms:ask:{chat_id}:stk")),
            cb_btn("🚫 加黑导流号", format!("vms:ask:{chat_id}:hdl")),
        ]);
        rows.push(vec![cb_btn(
            "⬅️ 返回群策略面板",
            format!("vms:open:{chat_id}:0"),
        )]);
    } else {
        rows.push(vec![
            cb_btn("➕ Block Keyword", format!("vms:ask:{chat_id}:kw")),
            cb_btn("🌐 Allow Domain", format!("vms:ask:{chat_id}:dom")),
        ]);
        rows.push(vec![
            cb_btn("🎭 Block StickerSet", format!("vms:ask:{chat_id}:stk")),
            cb_btn("🚫 Block @Handle", format!("vms:ask:{chat_id}:hdl")),
        ]);
        rows.push(vec![cb_btn(
            "⬅️ Back to Group Policy",
            format!("vms:open:{chat_id}:0"),
        )]);
    }

    (
        html,
        InlineKeyboardMarkup {
            inline_keyboard: rows,
            force_reply: None,
        },
    )
}

/// Build the stateless `#vmcfg:<chat_id>:<kind>` `ForceReply` prompt message.
pub fn render_force_reply_prompt(
    lang: Lang,
    chat_id: i64,
    chat_title: Option<&str>,
    kind: CustomRuleKind,
) -> (String, ForceReply) {
    let zh = lang == Lang::Zh;
    let title_disp = chat_title
        .filter(|t| !t.trim().is_empty())
        .map(escape_html)
        .unwrap_or_else(|| chat_id.to_string());
    let anchor = format!("#vmcfg:{chat_id}:{}", kind.short_code());

    let (headline, example, placeholder) = match (zh, kind) {
        (true, CustomRuleKind::BlockKeyword) => (
            "添加本群自定义违禁词",
            "例如：<code>专车接码, 车队代收</code>（自动支持繁简与穿插符号折叠）",
            "输入违禁词，多个用逗号或换行分隔",
        ),
        (true, CustomRuleKind::AllowDomain) => (
            "添加本群白名单放行域名",
            "例如：<code>bestcheapvps.org, kktt.net</code>（自动豁免子域名隐藏链接拦截）",
            "输入放行域名，如 bestcheapvps.org",
        ),
        (true, CustomRuleKind::BlockStickerSet) => (
            "添加拉黑贴纸包 (set_name)",
            "例如：<code>FakeMoney_by_bot</code> 或 <code>https://t.me/addstickers/xxx</code>",
            "输入贴纸包名或 addstickers 链接",
        ),
        (true, CustomRuleKind::BlockHandle) => (
            "添加拉黑导流账号 (@handle)",
            "例如：<code>@Ksaao8, t.me/scam99</code>（提及即在 L0 直接拦截）",
            "输入 @用户名 或 t.me/用户名",
        ),
        (false, CustomRuleKind::BlockKeyword) => (
            "Add Custom Blocked Keywords",
            "Example: <code>fastcash, muleteam</code> (comma or newline separated)",
            "Enter blocked keywords...",
        ),
        (false, CustomRuleKind::AllowDomain) => (
            "Add Whitelisted Domains",
            "Example: <code>bestcheapvps.org, kktt.net</code> (exempts subdomains too)",
            "Enter allowed domains...",
        ),
        (false, CustomRuleKind::BlockStickerSet) => (
            "Blacklist Sticker Set",
            "Example: <code>SpamPack_by_bot</code> or <code>https://t.me/addstickers/xxx</code>",
            "Enter sticker set_name or URL...",
        ),
        (false, CustomRuleKind::BlockHandle) => (
            "Blacklist Funnel @Handle",
            "Example: <code>@Ksaao8, t.me/scam99</code> (instant L0 block)",
            "Enter @handle or t.me/handle...",
        ),
    };

    let html = if zh {
        format!(
            "📝 <b>{headline}</b> · <b>{title_disp}</b> [<code>{anchor}</code>]\n\
             请直接回复本条消息发送内容（支持逗号或换行批量输入）：\n\
             {example}"
        )
    } else {
        format!(
            "📝 <b>{headline}</b> · <b>{title_disp}</b> [<code>{anchor}</code>]\n\
             Reply directly to this message (comma or newline separated):\n\
             {example}"
        )
    };

    let fr = ForceReply {
        force_reply: true,
        input_field_placeholder: Some(placeholder.to_owned()),
        selective: None,
    };
    (html, fr)
}

/// Build the DM feedback card & interactive blacklist buttons after an admin runs `/spam`.
#[allow(clippy::too_many_arguments)]
pub fn render_spam_report_card(
    lang: Lang,
    chat_id: i64,
    chat_title: Option<&str>,
    target_label: &str,
    operator_label: &str,
    action_taken: &str,
    snapshot: &str,
    batch_id: i64,
    candidates: &[ReportCandidate],
    show_global_promote: bool,
) -> (String, InlineKeyboardMarkup) {
    let zh = lang == Lang::Zh;
    let chat_disp = chat_title
        .filter(|t| !t.trim().is_empty())
        .map(escape_html)
        .unwrap_or_else(|| chat_id.to_string());

    let mut html = if zh {
        format!(
            "🎯 <b>人工举报已处置 (/spam)</b>\n\
             • 群组: <b>{chat_disp}</b> (<code>{chat_id}</code>)\n\
             • 目标: {target_label}\n\
             • 操作管理员: {}\n\
             • 执行动作: <code>{}</code>\n\
             • 原文快照: <pre>{}</pre>",
            escape_html(operator_label),
            escape_html(action_taken),
            escape_html(snapshot),
        )
    } else {
        format!(
            "🎯 <b>Manual /spam Report Enforced</b>\n\
             • Group: <b>{chat_disp}</b> (<code>{chat_id}</code>)\n\
             • Target: {target_label}\n\
             • Admin: {}\n\
             • Action: <code>{}</code>\n\
             • Snapshot: <pre>{}</pre>",
            escape_html(operator_label),
            escape_html(action_taken),
            escape_html(snapshot),
        )
    };

    if !candidates.is_empty() {
        html.push_str(if zh {
            "\n\n👇 <i>点击下方提取特征即可一键加入黑名单（零整句污染风险）：</i>"
        } else {
            "\n\n👇 <i>Tap extracted features below to blacklist in 1 click:</i>"
        });
    }

    let kb = render_spam_report_buttons(lang, chat_id, batch_id, candidates, show_global_promote);
    (html, kb)
}

pub fn render_spam_report_buttons(
    lang: Lang,
    chat_id: i64,
    batch_id: i64,
    candidates: &[ReportCandidate],
    show_global_promote: bool,
) -> InlineKeyboardMarkup {
    let zh = lang == Lang::Zh;
    let mut rows: Vec<Vec<InlineKeyboardButton>> = Vec::new();

    for cand in candidates {
        let val_short = truncate_chars(&cand.raw_value, 22);
        let applied = cand.applied_rule_id.is_some();
        let label = match (zh, applied, cand.kind) {
            (true, true, CustomRuleKind::BlockStickerSet) => {
                format!("✅ 已拉黑贴纸包: {val_short}")
            }
            (true, false, CustomRuleKind::BlockStickerSet) => {
                format!("🚫 拉黑贴纸包: {val_short}")
            }
            (true, true, CustomRuleKind::BlockHandle) => format!("✅ 已拉黑导流号: {val_short}"),
            (true, false, CustomRuleKind::BlockHandle) => format!("🚫 拉黑导流号: {val_short}"),
            (true, true, _) => format!("✅ 已拉黑词条: {val_short}"),
            (true, false, _) => format!("🚫 拉黑词条: {val_short}"),
            (false, true, CustomRuleKind::BlockStickerSet) => {
                format!("✅ Blacklisted Pack: {val_short}")
            }
            (false, false, CustomRuleKind::BlockStickerSet) => {
                format!("🚫 Blacklist Pack: {val_short}")
            }
            (false, true, CustomRuleKind::BlockHandle) => {
                format!("✅ Blacklisted Handle: {val_short}")
            }
            (false, false, CustomRuleKind::BlockHandle) => {
                format!("🚫 Blacklist Handle: {val_short}")
            }
            (false, true, _) => format!("✅ Blacklisted Term: {val_short}"),
            (false, false, _) => format!("🚫 Blacklist Term: {val_short}"),
        };
        rows.push(vec![cb_btn(
            &label,
            format!("vms:add:{chat_id}:{}", cand.id),
        )]);
    }

    if show_global_promote && !candidates.is_empty() {
        let all_global = candidates.iter().all(|c| c.global_rule_id.is_some());
        let glabel = match (zh, all_global) {
            (true, true) => "✅ 已同步封杀至全局跨群黑库",
            (true, false) => "🌐 同步封杀至全局跨群黑库",
            (false, true) => "✅ Synced to Global Cross-Group Blacklist",
            (false, false) => "🌐 Promote All to Global Blacklist",
        };
        rows.push(vec![cb_btn(
            glabel,
            format!("vms:gadd:{chat_id}:{batch_id}"),
        )]);
    }

    rows.push(vec![
        cb_btn(
            if zh {
                "↩️ 误操作解封并回滚"
            } else {
                "↩️ Undo Ban & Rollback"
            },
            format!("vms:undo:{chat_id}:{batch_id}"),
        ),
        cb_btn(
            if zh {
                "⚙️ 该群策略"
            } else {
                "⚙️ Group Policy"
            },
            format!("vms:open:{chat_id}:0"),
        ),
    ]);

    InlineKeyboardMarkup {
        inline_keyboard: rows,
        force_reply: None,
    }
}

pub fn settings_shortcut_button(lang: Lang, chat_id: i64) -> InlineKeyboardButton {
    cb_btn(
        if lang == Lang::Zh {
            "⚙️ 该群策略"
        } else {
            "⚙️ Group Policy"
        },
        format!("vms:open:{chat_id}:0"),
    )
}

fn kind_badge(lang: Lang, kind: CustomRuleKind) -> &'static str {
    if lang == Lang::Zh {
        match kind {
            CustomRuleKind::BlockKeyword => "🚫 违禁词",
            CustomRuleKind::AllowDomain => "🌐 放行域名",
            CustomRuleKind::BlockStickerSet => "🎭 黑贴纸包",
            CustomRuleKind::BlockHandle => "📵 黑导流号",
        }
    } else {
        match kind {
            CustomRuleKind::BlockKeyword => "🚫 Keyword",
            CustomRuleKind::AllowDomain => "🌐 AllowDomain",
            CustomRuleKind::BlockStickerSet => "🎭 StickerSet",
            CustomRuleKind::BlockHandle => "📵 @Handle",
        }
    }
}

fn cb_btn(label: &str, callback_data: String) -> InlineKeyboardButton {
    debug_assert!(
        callback_data.len() <= 64,
        "Telegram callback_data exceeded 64 bytes: {callback_data}"
    );
    InlineKeyboardButton {
        text: label.to_owned(),
        callback_data: Some(callback_data),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_all_callbacks_within_64_bytes(kb: &InlineKeyboardMarkup) {
        for btn in kb.inline_keyboard.iter().flatten() {
            if let Some(ref d) = btn.callback_data {
                assert!(d.len() <= 64, "callback_data > 64 bytes ({}): {d}", d.len());
                assert!(
                    parse_vms_callback(d).is_some(),
                    "callback_data failed roundtrip parse: {d}"
                );
            }
        }
    }

    #[test]
    fn settings_and_spam_keyboards_obey_64_byte_budget_and_roundtrip_cleanly() {
        let worst_cid = -1_009_999_999_999_i64;
        let cfg = Config::default();
        let mut pol = ChatPolicy::default();
        pol.apply_preset(PolicyPreset::StrictTrade);
        let eff = EffectiveGroupPolicy::resolve(&cfg, &pol, Lang::Zh);

        let (_, panel_kb) = render_group_settings_panel(
            Lang::Zh,
            worst_cid,
            Some("VPSMarket 全球主机交易总群"),
            &eff,
            (12, 5),
            888999000,
        );
        assert_all_callbacks_within_64_bytes(&panel_kb);

        let rules = vec![CustomRule {
            id: 987654,
            scope_chat_id: worst_cid,
            kind: CustomRuleKind::BlockStickerSet,
            raw_value: "FakeMoney88_by_bot".into(),
            norm_value: "fakemoney88_by_bot".into(),
            source: "spam_cmd".into(),
            created_by: 1000,
            created_at: 1765000000,
        }];
        let (_, rules_kb) =
            render_group_rules_panel(Lang::Zh, worst_cid, Some("VPSMarket"), &rules, 3, 0);
        assert_all_callbacks_within_64_bytes(&rules_kb);

        let cands = vec![ReportCandidate {
            id: 654321,
            batch_id: 123456,
            chat_id: worst_cid,
            target_id: 777111,
            target_is_sender_chat: false,
            kind: CustomRuleKind::BlockHandle,
            raw_value: "@Ksaao8".into(),
            norm_value: "ksaao8".into(),
            applied_rule_id: None,
            global_rule_id: None,
            created_at: 1765000000,
        }];
        let (_, spam_kb) = render_spam_report_card(
            Lang::Zh,
            worst_cid,
            Some("VPSMarket"),
            "Mule (@mule, <code>777111</code>)",
            "@admin",
            "deleted + banned",
            "干活联系 @Ksaao8",
            123456,
            &cands,
            true,
        );
        assert_all_callbacks_within_64_bytes(&spam_kb);
    }

    #[test]
    fn force_reply_anchor_survives_html_stripping() {
        let (html, fr) = render_force_reply_prompt(
            Lang::Zh,
            -1001987654321,
            Some("VPSMarket"),
            CustomRuleKind::AllowDomain,
        );
        assert!(fr.force_reply);
        // Simulate Telegram stripping `<b>` and `<code>` tags in `reply_to_message.text`
        let stripped = html
            .replace("<b>", "")
            .replace("</b>", "")
            .replace("<code>", "")
            .replace("</code>", "");
        assert_eq!(
            parse_force_reply_anchor(&stripped),
            Some((-1001987654321, CustomRuleKind::AllowDomain))
        );
    }
}
