//! Zero-dependency compile-time 8-language internationalization (`i18n`) covering:
//! - Telegram Bot commands (`/start`, `/status`, `/stats`, `/trust`, `/bindlog`, `/mode`, `/lang`),
//!   onboarding permission hints, private silent-interception audit cards, and callback alerts;
//! - 5-step interactive streaming setup wizard (`vmbot-rs init`);
//! - Full-screen `ratatui` operations & monitoring console (`vmbot-rs tui`, `[l]` live switch).
//!
//! Supported languages (`Lang::ALL`):
//! `en` (English), `zh` (简体中文), `ru` (Русский), `es` (Español),
//! `ja` (日本語), `ko` (한국어), `pt` (Português), `de` (Deutsch).

use serde::{Deserialize, Serialize};

use crate::config::PunishAction;
use crate::format::escape_html;
use crate::store::ChatStats;

/// Supported UI and Telegram interaction languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    En,
    Zh,
    Ru,
    Es,
    Ja,
    Ko,
    Pt,
    De,
}

impl Lang {
    pub const ALL: [Self; 8] = [
        Self::En,
        Self::Zh,
        Self::Ru,
        Self::Es,
        Self::Ja,
        Self::Ko,
        Self::Pt,
        Self::De,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Zh => "zh",
            Self::Ru => "ru",
            Self::Es => "es",
            Self::Ja => "ja",
            Self::Ko => "ko",
            Self::Pt => "pt",
            Self::De => "de",
        }
    }

    pub const fn native_name(self) -> &'static str {
        match self {
            Self::En => "English (en)",
            Self::Zh => "简体中文 (zh)",
            Self::Ru => "Русский (ru)",
            Self::Es => "Español (es)",
            Self::Ja => "日本語 (ja)",
            Self::Ko => "한국어 (ko)",
            Self::Pt => "Português (pt)",
            Self::De => "Deutsch (de)",
        }
    }

    pub const fn short_label(self) -> &'static str {
        match self {
            Self::En => "EN",
            Self::Zh => "中文",
            Self::Ru => "RU",
            Self::Es => "ES",
            Self::Ja => "日本語",
            Self::Ko => "한국어",
            Self::Pt => "PT",
            Self::De => "DE",
        }
    }

    pub const fn next_cycle(self) -> Self {
        match self {
            Self::En => Self::Zh,
            Self::Zh => Self::Ru,
            Self::Ru => Self::Es,
            Self::Es => Self::Ja,
            Self::Ja => Self::Ko,
            Self::Ko => Self::Pt,
            Self::Pt => Self::De,
            Self::De => Self::En,
        }
    }

    /// Parse BCP-47 (`zh-hans`, `pt-BR`), POSIX (`ja_JP.UTF-8`), or short (`ru`, `es`) tags.
    pub fn parse_tag(raw: &str) -> Option<Self> {
        let cleaned = raw
            .trim()
            .split(['.', '@'])
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .replace('_', "-");
        if cleaned.is_empty() || cleaned == "c" || cleaned == "posix" {
            return None;
        }
        let primary = cleaned.split('-').next().unwrap_or(&cleaned);
        match primary {
            "en" | "eng" => Some(Self::En),
            "zh" | "cn" | "chs" | "cht" => Some(Self::Zh),
            "ru" | "rus" | "uk" | "be" | "kk" => Some(Self::Ru),
            "es" | "spa" => Some(Self::Es),
            "ja" | "jp" | "jpn" => Some(Self::Ja),
            "ko" | "kr" | "kor" => Some(Self::Ko),
            "pt" | "por" | "br" => Some(Self::Pt),
            "de" | "deu" | "ger" => Some(Self::De),
            _ => None,
        }
    }

    /// Detect preferred language from process environment (`DEFAULT_LANG`, `VMBOT_LANG`,
    /// `LC_ALL`, `LC_MESSAGES`, `LANG`), defaulting to `Lang::En`.
    pub fn detect_from_env<F>(getenv: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        for key in [
            "DEFAULT_LANG",
            "VMBOT_LANG",
            "LC_ALL",
            "LC_MESSAGES",
            "LANG",
        ] {
            if let Some(val) = getenv(key)
                && let Some(lang) = Self::parse_tag(&val)
            {
                return lang;
            }
        }
        Self::En
    }

    pub const fn tui(self) -> &'static TuiStrings {
        match self {
            Self::En => &TUI_EN,
            Self::Zh => &TUI_ZH,
            Self::Ru => &TUI_RU,
            Self::Es => &TUI_ES,
            Self::Ja => &TUI_JA,
            Self::Ko => &TUI_KO,
            Self::Pt => &TUI_PT,
            Self::De => &TUI_DE,
        }
    }

    pub const fn wizard(self) -> &'static WizardStrings {
        match self {
            Self::En => &WIZ_EN,
            Self::Zh => &WIZ_ZH,
            Self::Ru => &WIZ_RU,
            Self::Es => &WIZ_ES,
            Self::Ja => &WIZ_JA,
            Self::Ko => &WIZ_KO,
            Self::Pt => &WIZ_PT,
            Self::De => &WIZ_DE,
        }
    }

    pub const fn bot(self) -> &'static BotStrings {
        match self {
            Self::En => &BOT_EN,
            Self::Zh => &BOT_ZH,
            Self::Ru => &BOT_RU,
            Self::Es => &BOT_ES,
            Self::Ja => &BOT_JA,
            Self::Ko => &BOT_KO,
            Self::Pt => &BOT_PT,
            Self::De => &BOT_DE,
        }
    }

    /// Human-readable rule label localized for `ratatui` charts and audit summaries.
    pub fn rule_label(self, rule: &str) -> &'static str {
        let t = self.tui();
        match rule {
            "external_reply" => t.rule_external_reply,
            "sender_chat" | "unauthorized_sender_chat" => t.rule_sender_chat,
            "story_forward" | "external_story" => t.rule_story,
            "cas_blacklist" | "cas_banned" => t.rule_cas,
            "profile_bio_channel" | "bio_link" | "bio_keyword" | "bio_ad" | "personal_channel" => {
                t.rule_bio_channel
            }
            "hidden_text_link" => t.rule_hidden_link,
            "newcomer_invite_link" | "invite_link" => t.rule_invite_link,
            "ad_keyword" => t.rule_ad_keyword,
            "display_name_ad" => t.rule_display_name_ad,
            "contact_card" => t.rule_contact_card,
            "inline_bot_card" => t.rule_inline_bot_card,
            "newcomer_media_lock" => t.rule_newcomer_media,
            "sticker_pack_ad" => t.rule_sticker_pack_ad,
            "handle_funnel" => t.rule_handle_funnel,
            "custom_keyword" => match self {
                Self::Zh => "自定义违禁词",
                Self::En => "Custom blocked keyword",
                Self::Ru => "Пользовательский фильтр",
                Self::Es => "Palabra bloqueada",
                Self::Ja => "カスタム禁止語句",
                Self::Ko => "사용자 지정 금지어",
                Self::Pt => "Palavra personalizada",
                Self::De => "Eigener Sperrbegriff",
            },
            "custom_sticker_blacklist" => match self {
                Self::Zh => "黑名单贴纸包",
                Self::En => "Blacklisted sticker pack",
                Self::Ru => "Чёрный список стикеров",
                Self::Es => "Pack stickers bloqueado",
                Self::Ja => "禁止スタンプパック",
                Self::Ko => "차단된 스티커 팩",
                Self::Pt => "Pack de stickers banido",
                Self::De => "Gesperrtes Stickerpaket",
            },
            "custom_handle_blacklist" => match self {
                Self::Zh => "黑名单导流号",
                Self::En => "Blacklisted @handle",
                Self::Ru => "Заблокированный @аккаунт",
                Self::Es => "@Usuario bloqueado",
                Self::Ja => "禁止@アカウント",
                Self::Ko => "차단된 @계정",
                Self::Pt => "@Conta bloqueada",
                Self::De => "Gesperrter @Account",
            },
            "manual_spam" => match self {
                Self::Zh => "管理员 /spam 举报",
                Self::En => "Admin /spam report",
                Self::Ru => "Ручной бан /spam",
                Self::Es => "Reporte admin /spam",
                Self::Ja => "管理者 /spam 通報",
                Self::Ko => "관리자 /spam 신고",
                Self::Pt => "Denúncia /spam",
                Self::De => "Admin /spam Meldung",
            },
            _ => t.rule_other,
        }
    }

    /// Format relative elapsed seconds in the target language.
    pub fn format_ago(self, diff_secs: i64) -> String {
        if diff_secs < 0 {
            return self.tui().no_record.to_owned();
        }
        let s = diff_secs;
        match self {
            Self::En => {
                if s < 60 {
                    format!("{s}s ago")
                } else if s < 3600 {
                    format!("{}m ago", s / 60)
                } else if s < 86_400 {
                    format!("{}h ago", s / 3600)
                } else {
                    format!("{}d ago", s / 86_400)
                }
            }
            Self::Zh => {
                if s < 60 {
                    format!("{s} 秒前")
                } else if s < 3600 {
                    format!("{} 分钟前", s / 60)
                } else if s < 86_400 {
                    format!("{} 小时前", s / 3600)
                } else {
                    format!("{} 天前", s / 86_400)
                }
            }
            Self::Ru => {
                if s < 60 {
                    format!("{s} сек назад")
                } else if s < 3600 {
                    format!("{} мин назад", s / 60)
                } else if s < 86_400 {
                    format!("{} ч назад", s / 3600)
                } else {
                    format!("{} дн назад", s / 86_400)
                }
            }
            Self::Es => {
                if s < 60 {
                    format!("hace {s}s")
                } else if s < 3600 {
                    format!("hace {}m", s / 60)
                } else if s < 86_400 {
                    format!("hace {}h", s / 3600)
                } else {
                    format!("hace {}d", s / 86_400)
                }
            }
            Self::Ja => {
                if s < 60 {
                    format!("{s}秒前")
                } else if s < 3600 {
                    format!("{}分前", s / 60)
                } else if s < 86_400 {
                    format!("{}時間前", s / 3600)
                } else {
                    format!("{}日前", s / 86_400)
                }
            }
            Self::Ko => {
                if s < 60 {
                    format!("{s}초 전")
                } else if s < 3600 {
                    format!("{}분 전", s / 60)
                } else if s < 86_400 {
                    format!("{}시간 전", s / 3600)
                } else {
                    format!("{}일 전", s / 86_400)
                }
            }
            Self::Pt => {
                if s < 60 {
                    format!("há {s}s")
                } else if s < 3600 {
                    format!("há {}m", s / 60)
                } else if s < 86_400 {
                    format!("há {}h", s / 3600)
                } else {
                    format!("há {}d", s / 86_400)
                }
            }
            Self::De => {
                if s < 60 {
                    format!("vor {s}s")
                } else if s < 3600 {
                    format!("vor {}m", s / 60)
                } else if s < 86_400 {
                    format!("vor {}h", s / 3600)
                } else {
                    format!("vor {}T", s / 86_400)
                }
            }
        }
    }
}

impl std::fmt::Display for Lang {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

// =============================================================================
// 1. Telegram Bot Localized Formatters & Static Strings
// =============================================================================

pub struct BotStrings {
    pub start_html: &'static str,
    pub status_title: &'static str,
    pub status_threshold_label: &'static str,
    pub status_punish_label: &'static str,
    pub status_strike_mute_label: &'static str,
    pub status_cas_label: &'static str,
    pub status_bio_label: &'static str,
    pub status_join_label: &'static str,
    pub status_clean_service_label: &'static str,
    pub status_sticker_label: &'static str,
    pub status_media_unlock_label: &'static str,
    pub status_public_label: &'static str,
    pub status_lang_label: &'static str,
    pub stats_title: &'static str,
    pub stats_blocked_label: &'static str,
    pub stats_trusted_label: &'static str,
    pub stats_unbanned_label: &'static str,
    pub stats_by_rule_label: &'static str,
    pub trust_usage: &'static str,
    pub bindlog_usage: &'static str,
    pub bindlog_denied: &'static str,
    pub lang_usage: &'static str,
    pub missing_delete_perm_hint: &'static str,
    pub unknown_sender: &'static str,
    pub non_text_placeholder: &'static str,
    pub audit_title: &'static str,
    pub audit_group_label: &'static str,
    pub audit_target_label: &'static str,
    pub audit_rule_label: &'static str,
    pub audit_evidence_label: &'static str,
    pub audit_action_label: &'static str,
    pub audit_snapshot_label: &'static str,
    pub btn_recover: &'static str,
    pub btn_keep: &'static str,
    pub cb_chat_mismatch: &'static str,
    pub cb_payload_invalid: &'static str,
    pub cb_audit_disabled: &'static str,
    pub cb_no_permission: &'static str,
    pub cb_unban_failed: &'static str,
    pub cb_unmute_failed: &'static str,
    pub cb_unbanchat_failed: &'static str,
    pub cb_flush_failed: &'static str,
    pub cb_applied_toast: &'static str,
}

impl Lang {
    #[allow(clippy::too_many_arguments)]
    pub fn render_status_html(
        self,
        threshold: usize,
        punish: PunishAction,
        strike_mute_threshold: usize,
        strike_mute_dur_label: &str,
        cas: bool,
        bio: bool,
        join_check: bool,
        clean_service_messages: bool,
        sticker_check: bool,
        media_unlock: usize,
        public_mode: bool,
    ) -> String {
        let b = self.bot();
        let strike_summary = if strike_mute_threshold == 0 {
            "off".to_owned()
        } else {
            format!("{strike_mute_threshold}x -> {strike_mute_dur_label}")
        };
        format!(
            "<b>{}</b>\n\
             • {}: <code>{threshold}</code>\n\
             • {}: <code>{punish}</code>\n\
             • {}: <code>{}</code>\n\
             • {}: <code>{cas}</code>\n\
             • {}: <code>{bio}</code>\n\
             • {}: <code>{join_check}</code>\n\
             • {}: <code>{clean_service_messages}</code>\n\
             • {}: <code>{sticker_check}</code>\n\
             • {}: <code>{media_unlock}</code>\n\
             • {}: <code>{public_mode}</code>\n\
             • {}: <code>{}</code>",
            b.status_title,
            b.status_threshold_label,
            b.status_punish_label,
            b.status_strike_mute_label,
            escape_html(&strike_summary),
            b.status_cas_label,
            b.status_bio_label,
            b.status_join_label,
            b.status_clean_service_label,
            b.status_sticker_label,
            b.status_media_unlock_label,
            b.status_public_label,
            b.status_lang_label,
            self.native_name(),
        )
    }

    pub fn render_stats_html(self, stats: &ChatStats, trusted_members: usize) -> String {
        let b = self.bot();
        let mut out = format!("<b>{}</b>\n", b.stats_title);
        out.push_str(&format!(
            "• {}: <b>{}</b>\n",
            b.stats_blocked_label, stats.total
        ));
        out.push_str(&format!(
            "• {}: <b>{trusted_members}</b>\n",
            b.stats_trusted_label
        ));
        if stats.unbanned > 0 {
            out.push_str(&format!(
                "• {}: <b>{}</b>\n",
                b.stats_unbanned_label, stats.unbanned
            ));
        }
        if !stats.by_rule.is_empty() {
            out.push_str(&format!("\n<b>{}</b>\n", b.stats_by_rule_label));
            for (rule, count) in &stats.by_rule {
                out.push_str(&format!("• <code>{}</code>: {count}\n", escape_html(rule)));
            }
        }
        out.push_str(
            "\n<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · \
             Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>",
        );
        out
    }

    pub fn render_trusted_ok(self, user_id: i64) -> String {
        match self {
            Self::En => format!("Added user <code>{user_id}</code> to the trusted whitelist."),
            Self::Zh => format!("已将用户 <code>{user_id}</code> 加入群组信任白名单。"),
            Self::Ru => format!("Пользователь <code>{user_id}</code> добавлен в белый список."),
            Self::Es => format!("Usuario <code>{user_id}</code> añadido a la lista blanca."),
            Self::Ja => format!("ユーザー <code>{user_id}</code> をホワイトリストに追加しました。"),
            Self::Ko => {
                format!("사용자 <code>{user_id}</code>님을 신뢰 화이트리스트에 추가했습니다.")
            }
            Self::Pt => format!("Usuário <code>{user_id}</code> adicionado à lista de confiança."),
            Self::De => format!("Nutzer <code>{user_id}</code> zur Vertrauensliste hinzugefügt."),
        }
    }

    pub fn render_bindlog_result(
        self,
        group_id: i64,
        audit_chat_id: i64,
        disabled: bool,
    ) -> String {
        if disabled {
            match self {
                Self::En => format!(
                    "Disabled audit cards for group <code>{group_id}</code> (pure silent mode)."
                ),
                Self::Zh => {
                    format!("已关闭群组 <code>{group_id}</code> 的审计卡推送（恢复纯静默处置）。")
                }
                Self::Ru => format!(
                    "Карточки аудита для группы <code>{group_id}</code> отключены (тихий режим)."
                ),
                Self::Es => format!(
                    "Tarjetas de auditoría desactivadas para el grupo <code>{group_id}</code>."
                ),
                Self::Ja => format!(
                    "グループ <code>{group_id}</code> の監査通知をオフにしました（完全サイレント）。"
                ),
                Self::Ko => {
                    format!("그룹 <code>{group_id}</code>의 감사 카드 알림을 껐습니다 (무음 모드).")
                }
                Self::Pt => format!(
                    "Cartões de auditoria desativados para o grupo <code>{group_id}</code>."
                ),
                Self::De => format!(
                    "Audit-Karten für Gruppe <code>{group_id}</code> deaktiviert (Stiller Modus)."
                ),
            }
        } else {
            match self {
                Self::En => format!(
                    "Bound audit cards for group <code>{group_id}</code> to this chat (<code>{audit_chat_id}</code>)."
                ),
                Self::Zh => format!(
                    "已将群组 <code>{group_id}</code> 的拦截审计卡绑定到当前会话 (<code>{audit_chat_id}</code>)。"
                ),
                Self::Ru => format!(
                    "Журнал аудита группы <code>{group_id}</code> привязан к этому чату (<code>{audit_chat_id}</code>)."
                ),
                Self::Es => format!(
                    "Auditoría del grupo <code>{group_id}</code> vinculada a este chat (<code>{audit_chat_id}</code>)."
                ),
                Self::Ja => format!(
                    "グループ <code>{group_id}</code> の監査カードをこのチャット (<code>{audit_chat_id}</code>) に紐付けました。"
                ),
                Self::Ko => format!(
                    "그룹 <code>{group_id}</code>의 감사 카드를 현재 대화방 (<code>{audit_chat_id}</code>)에 연결했습니다."
                ),
                Self::Pt => format!(
                    "Auditoria do grupo <code>{group_id}</code> vinculada a este chat (<code>{audit_chat_id}</code>)."
                ),
                Self::De => format!(
                    "Audit-Karten für Gruppe <code>{group_id}</code> an diesen Chat (<code>{audit_chat_id}</code>) gebunden."
                ),
            }
        }
    }

    pub fn render_mode_updated(self, group_id: i64, action: PunishAction) -> String {
        match self {
            Self::En => format!(
                "Set anti-spam enforcement mode for group <code>{group_id}</code> to <code>{action}</code>."
            ),
            Self::Zh => format!(
                "已将群组 <code>{group_id}</code> 的反广告处置模式设为 <code>{action}</code>。"
            ),
            Self::Ru => format!(
                "Режим защиты для группы <code>{group_id}</code> изменён на <code>{action}</code>."
            ),
            Self::Es => format!(
                "Modo de acción para el grupo <code>{group_id}</code> cambiado a <code>{action}</code>."
            ),
            Self::Ja => format!(
                "グループ <code>{group_id}</code> の処置モードを <code>{action}</code> に設定しました。"
            ),
            Self::Ko => format!(
                "그룹 <code>{group_id}</code>의 제재 모드를 <code>{action}</code>(으)로 설정했습니다."
            ),
            Self::Pt => format!(
                "Modo de punição do grupo <code>{group_id}</code> definido como <code>{action}</code>."
            ),
            Self::De => format!(
                "Schutzmodus für Gruppe <code>{group_id}</code> auf <code>{action}</code> gesetzt."
            ),
        }
    }

    pub fn render_lang_updated(self, group_id: i64, auto_mode: bool) -> String {
        let name = self.native_name();
        if auto_mode {
            match self {
                Self::En => format!("Group <code>{group_id}</code> language reset to automatic."),
                Self::Zh => {
                    format!("已将群组 <code>{group_id}</code> 语言恢复为自动跟随管理员客户端。")
                }
                Self::Ru => {
                    format!("Язык группы <code>{group_id}</code> сброшен на автоматический.")
                }
                Self::Es => {
                    format!("Idioma del grupo <code>{group_id}</code> restablecido a automático.")
                }
                Self::Ja => {
                    format!("グループ <code>{group_id}</code> の言語を自動判定に戻しました。")
                }
                Self::Ko => {
                    format!("그룹 <code>{group_id}</code> 언어를 자동 감지로 재설정했습니다.")
                }
                Self::Pt => {
                    format!("Idioma do grupo <code>{group_id}</code> redefinido para automático.")
                }
                Self::De => format!(
                    "Sprache für Gruppe <code>{group_id}</code> auf Automatisch zurückgesetzt."
                ),
            }
        } else {
            match self {
                Self::En => {
                    format!("Language for group <code>{group_id}</code> set to <b>{name}</b>.")
                }
                Self::Zh => {
                    format!("已将群组 <code>{group_id}</code> 的交互语言设为 <b>{name}</b>。")
                }
                Self::Ru => {
                    format!("Язык группы <code>{group_id}</code> установлен на <b>{name}</b>.")
                }
                Self::Es => {
                    format!("Idioma del grupo <code>{group_id}</code> cambiado a <b>{name}</b>.")
                }
                Self::Ja => format!(
                    "グループ <code>{group_id}</code> の言語を <b>{name}</b> に設定しました。"
                ),
                Self::Ko => format!(
                    "그룹 <code>{group_id}</code>의 언어를 <b>{name}</b>(으)로 설정했습니다."
                ),
                Self::Pt => {
                    format!("Idioma do grupo <code>{group_id}</code> definido para <b>{name}</b>.")
                }
                Self::De => {
                    format!("Sprache für Gruppe <code>{group_id}</code> auf <b>{name}</b> gesetzt.")
                }
            }
        }
    }

    pub fn render_join_onboarding_hint(self, chat_id: i64) -> String {
        match self {
            Self::En => format!(
                "👋 Thanks for adding <b>vmbot-rs</b> (Group ID: <code>{chat_id}</code>).\n\
                 Promote this bot to administrator with <b>Delete Messages</b> and <b>Ban Users</b> permissions to enable silent zero-captcha spam protection (sent once)."
            ),
            Self::Zh => format!(
                "👋 感谢拉入 <b>vmbot-rs</b>（群ID：<code>{chat_id}</code>）。\n\
                 请将本机器人设为管理员并勾选 <b>删除消息</b> 与 <b>封禁用户</b> 权限，即可开启零验证码静默反广告（本提示仅发一次）。"
            ),
            Self::Ru => format!(
                "👋 Спасибо за добавление <b>vmbot-rs</b> (ID группы: <code>{chat_id}</code>).\n\
                 Назначьте бота администратором с правами <b>Удаление сообщений</b> и <b>Блокировка пользователей</b> для включения тихой защиты без капчи."
            ),
            Self::Es => format!(
                "👋 Gracias por añadir <b>vmbot-rs</b> (ID de grupo: <code>{chat_id}</code>).\n\
                 Haz administrador al bot con permisos de <b>Eliminar mensajes</b> y <b>Restringir usuarios</b> para activar la protección silenciosa sin captcha."
            ),
            Self::Ja => format!(
                "👋 <b>vmbot-rs</b> を追加いただきありがとうございます（グループID: <code>{chat_id}</code>）。\n\
                 ボットを管理者に設定し、<b>メッセージの削除</b> と <b>ユーザーのBAN</b> 権限を付与するとサイレント防御が有効になります。"
            ),
            Self::Ko => format!(
                "👋 <b>vmbot-rs</b>를 초대해 주셔서 감사합니다 (그룹 ID: <code>{chat_id}</code>).\n\
                 봇을 관리자로 지정하고 <b>메시지 삭제</b> 및 <b>사용자 차단</b> 권한을 부여하면 무캡차 자동 스팸 차단이 활성화됩니다."
            ),
            Self::Pt => format!(
                "👋 Obrigado por adicionar o <b>vmbot-rs</b> (ID do grupo: <code>{chat_id}</code>).\n\
                 Promova o bot a administrador com permissões de <b>Apagar mensagens</b> e <b>Banir usuários</b> para ativar a proteção silenciosa sem captcha."
            ),
            Self::De => format!(
                "👋 Danke fürs Hinzufügen von <b>vmbot-rs</b> (Gruppen-ID: <code>{chat_id}</code>).\n\
                 Bitte gib dem Bot Admin-Rechte zum <b>Nachrichten löschen</b> und <b>Nutzer sperren</b>, um den stillen Spamschutz ohne Captcha zu aktivieren."
            ),
        }
    }

    pub fn render_audit_resolution_suffix(self, verb: &str, operator_escaped: &str) -> String {
        match (self, verb) {
            (Self::Zh, "unban") => {
                format!("\n\n✅ <b>已解封并加入信任白名单</b>（操作人：{operator_escaped}）")
            }
            (Self::Zh, "unmute") => {
                format!("\n\n✅ <b>已解除禁言并加入信任白名单</b>（操作人：{operator_escaped}）")
            }
            (Self::Zh, "trust") => {
                format!("\n\n✅ <b>已加入信任白名单</b>（操作人：{operator_escaped}）")
            }
            (Self::Zh, "unbanchat") => {
                format!("\n\n✅ <b>已解封该频道身份并加白</b>（操作人：{operator_escaped}）")
            }
            (Self::Zh, _) => format!("\n\n🔒 <b>已确认维持拦截</b>（复核人：{operator_escaped}）"),

            (Self::Ru, "unban") => format!(
                "\n\n✅ <b>Разблокирован и добавлен в белый список</b> ({operator_escaped})"
            ),
            (Self::Ru, "unmute") => {
                format!("\n\n✅ <b>Мут снят, добавлен в белый список</b> ({operator_escaped})")
            }
            (Self::Ru, "trust") => {
                format!("\n\n✅ <b>Добавлен в белый список</b> ({operator_escaped})")
            }
            (Self::Ru, "unbanchat") => {
                format!("\n\n✅ <b>Канал разблокирован и одобрен</b> ({operator_escaped})")
            }
            (Self::Ru, _) => format!("\n\n🔒 <b>Блокировка подтверждена</b> ({operator_escaped})"),

            (Self::Es, "unban") => {
                format!("\n\n✅ <b>Desbloqueado y en lista blanca</b> ({operator_escaped})")
            }
            (Self::Es, "unmute") => {
                format!("\n\n✅ <b>Silencio quitado y en lista blanca</b> ({operator_escaped})")
            }
            (Self::Es, "trust") => {
                format!("\n\n✅ <b>Añadido a lista blanca</b> ({operator_escaped})")
            }
            (Self::Es, "unbanchat") => {
                format!("\n\n✅ <b>Canal desbloqueado y aprobado</b> ({operator_escaped})")
            }
            (Self::Es, _) => format!("\n\n🔒 <b>Sanción mantenida</b> ({operator_escaped})"),

            (Self::Ja, "unban") => {
                format!("\n\n✅ <b>BAN解除・ホワイトリスト登録済</b>（担当: {operator_escaped}）")
            }
            (Self::Ja, "unmute") => format!(
                "\n\n✅ <b>ミュート解除・ホワイトリスト登録済</b>（担当: {operator_escaped}）"
            ),
            (Self::Ja, "trust") => {
                format!("\n\n✅ <b>ホワイトリスト登録済</b>（担当: {operator_escaped}）")
            }
            (Self::Ja, "unbanchat") => {
                format!("\n\n✅ <b>チャンネルBAN解除・許可済</b>（担当: {operator_escaped}）")
            }
            (Self::Ja, _) => {
                format!("\n\n🔒 <b>処置を維持しました</b>（確認: {operator_escaped}）")
            }

            (Self::Ko, "unban") => {
                format!("\n\n✅ <b>차단 해제 및 화이트리스트 등록됨</b> ({operator_escaped})")
            }
            (Self::Ko, "unmute") => {
                format!("\n\n✅ <b>음소거 해제 및 화이트리스트 등록됨</b> ({operator_escaped})")
            }
            (Self::Ko, "trust") => {
                format!("\n\n✅ <b>화이트리스트 등록됨</b> ({operator_escaped})")
            }
            (Self::Ko, "unbanchat") => {
                format!("\n\n✅ <b>채널 차단 해제 및 허용됨</b> ({operator_escaped})")
            }
            (Self::Ko, _) => format!("\n\n🔒 <b>제재 유지 확인됨</b> ({operator_escaped})"),

            (Self::Pt, "unban") => {
                format!("\n\n✅ <b>Desbanido e na lista de confiança</b> ({operator_escaped})")
            }
            (Self::Pt, "unmute") => format!(
                "\n\n✅ <b>Silêncio removido e na lista de confiança</b> ({operator_escaped})"
            ),
            (Self::Pt, "trust") => {
                format!("\n\n✅ <b>Adicionado à lista de confiança</b> ({operator_escaped})")
            }
            (Self::Pt, "unbanchat") => {
                format!("\n\n✅ <b>Canal desbanido e autorizado</b> ({operator_escaped})")
            }
            (Self::Pt, _) => format!("\n\n🔒 <b>Ação mantida</b> ({operator_escaped})"),

            (Self::De, "unban") => {
                format!("\n\n✅ <b>Entsperrt & auf Vertrauensliste</b> ({operator_escaped})")
            }
            (Self::De, "unmute") => {
                format!("\n\n✅ <b>Stummschaltung aufgehoben & vertraut</b> ({operator_escaped})")
            }
            (Self::De, "trust") => {
                format!("\n\n✅ <b>Zur Vertrauensliste hinzugefügt</b> ({operator_escaped})")
            }
            (Self::De, "unbanchat") => {
                format!("\n\n✅ <b>Kanal entsperrt & erlaubt</b> ({operator_escaped})")
            }
            (Self::De, _) => format!("\n\n🔒 <b>Maßnahme beibehalten</b> ({operator_escaped})"),

            (_, "unban") => format!("\n\n✅ <b>Unbanned & whitelisted</b> (by {operator_escaped})"),
            (_, "unmute") => format!("\n\n✅ <b>Unmuted & whitelisted</b> (by {operator_escaped})"),
            (_, "trust") => {
                format!("\n\n✅ <b>Added to trusted whitelist</b> (by {operator_escaped})")
            }
            (_, "unbanchat") => {
                format!("\n\n✅ <b>Channel unbanned & approved</b> (by {operator_escaped})")
            }
            (_, _) => format!("\n\n🔒 <b>Enforcement kept</b> (reviewed by {operator_escaped})"),
        }
    }

    pub fn render_pairing_confirmation_dm(self, handle: &str) -> String {
        match self {
            Self::En => format!(
                "✅ {handle} admin & private audit channel paired!\n\nSilent spam interception snapshots and 1-click \"Unban & Whitelist\" recovery cards will arrive here."
            ),
            Self::Zh => format!(
                "✅ {handle} 管理员与私聊审计通道配对成功！\n\n后续群内静默拦截的广告快照与「✅ 误杀解封并加白」按钮将推送至本窗口。"
            ),
            Self::Ru => format!(
                "✅ Администратор и канал аудита {handle} успешно привязаны!\n\nСюда будут приходить отчёты о тихой блокировке спама с кнопкой разблокировки в 1 клик."
            ),
            Self::Es => format!(
                "✅ ¡Administrador y canal de auditoría de {handle} vinculados!\n\nLas tarjetas de intercepción silenciosa con botón de restauración en 1 clic llegarán aquí."
            ),
            Self::Ja => format!(
                "✅ {handle} の管理者および個別監査チャンネルのペアリングが完了しました！\n\nサイレント削除されたスパムのスナップショットとワンクリック解除ボタンがここに届きます。"
            ),
            Self::Ko => format!(
                "✅ {handle} 관리자 및 개인 감사 알림 채널 연결이 완료되었습니다!\n\n그룹에서 조용히 차단된 스팸 스냅샷과 원클릭 복구 카드가 이곳으로 전송됩니다."
            ),
            Self::Pt => format!(
                "✅ Administrador e canal de auditoria de {handle} vinculados com sucesso!\n\nOs cartões de bloqueio silencioso com botão de restauração em 1 clique chegarão aqui."
            ),
            Self::De => format!(
                "✅ {handle} Administrator & privater Audit-Kanal erfolgreich gekoppelt!\n\nStille Spam-Abfangberichte mit 1-Klick-Wiederherstellung werden hierher gesendet."
            ),
        }
    }
}

const BOT_EN: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — Zero-Captcha Telegram Group Anti-Spam Bot\n\n",
        "• Blocks cross-channel <code>external_reply</code> widgets, bio/personal-channel funnels, spoofed channel personas & story ads\n",
        "• Silent group deletion (zero chat clutter) + private 1-click false-positive recovery cards\n\n",
        "<b>Setup:</b> Add this bot to your group as an admin with <i>Delete Messages</i> and <i>Ban Users</i> permissions.\n",
        "Commands: /status · /stats · /bindlog &lt;group_id&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs Active",
    status_threshold_label: "Trust threshold (clean msgs)",
    status_punish_label: "Punish action",
    status_strike_mute_label: "Cyclic strike auto-mute",
    status_cas_label: "CAS cloud blacklist",
    status_bio_label: "Newcomer Bio/Channel check",
    status_join_label: "Silent joiner Name/Bio check",
    status_clean_service_label: "Auto-delete join/leave notices",
    status_sticker_label: "Sticker-pack title funnel check",
    status_media_unlock_label: "Newcomer media unlock (texts)",
    status_public_label: "Multi-tenant public privacy mode",
    status_lang_label: "Language",
    stats_title: "vmbot-rs Interception Report",
    stats_blocked_label: "Silent interceptions",
    stats_trusted_label: "Promoted trusted members",
    stats_unbanned_label: "Admin false-positive recoveries",
    stats_by_rule_label: "By rule:",
    trust_usage: "Usage: reply <code>/trust</code> in group, or DM <code>/trust &lt;group_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "Usage: send <code>/bindlog &lt;group_id&gt;</code> in DM or admin log group (add <code>off</code> to unbind)",
    bindlog_denied: "Permission denied: you must be an admin with Ban/Restrict rights in that target group.",
    lang_usage: "Usage: <code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code> (in DM: <code>/lang &lt;group_id&gt; &lt;code&gt;</code>)",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b> is now an admin, but <b>Delete Messages</b> permission is still disabled. Please enable it to activate spam filtering.",
    unknown_sender: "Unknown sender",
    non_text_placeholder: "[non-text message]",
    audit_title: "vmbot-rs Silent Interception Audit",
    audit_group_label: "Group",
    audit_target_label: "Sender",
    audit_rule_label: "Rule",
    audit_evidence_label: "Evidence",
    audit_action_label: "Action",
    audit_snapshot_label: "Snapshot",
    btn_recover: "✅ Unban & Whitelist",
    btn_keep: "🔒 Keep Action",
    cb_chat_mismatch: "Audit chat mismatch; action rejected",
    cb_payload_invalid: "Button payload verification failed",
    cb_audit_disabled: "Audit channel is not enabled for this group",
    cb_no_permission: "Permission denied: requires Ban/Restrict admin rights in that group",
    cb_unban_failed: "unbanChatMember failed — check bot admin permissions",
    cb_unmute_failed: "restrictChatMember unmute failed — check bot admin permissions",
    cb_unbanchat_failed: "unbanChatSenderChat failed — check bot admin permissions",
    cb_flush_failed: "State persistence failed, please retry",
    cb_applied_toast: "Action applied",
};

const BOT_ZH: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — 零验证码 Telegram 群组反灰产/反广告机器人\n\n",
        "• 专治 2026 跨频道引用挂件 (<code>external_reply</code>)、主页简介/绑定频道引流、频道马甲与快拍广告\n",
        "• 群内静默秒删零刷屏，私聊推送审计卡片支持一键误杀解封加白\n\n",
        "<b>使用方式：</b>将本机器人拉入群组并授予 <i>删除消息</i> 与 <i>封禁用户</i> 管理员权限即可生效。\n",
        "常用指令：/status · /stats · /bindlog &lt;群ID&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs 运行正常",
    status_threshold_label: "信任晋升阈值（正常消息数）",
    status_punish_label: "处置动作",
    status_strike_mute_label: "累计被删循环禁言",
    status_cas_label: "CAS 云黑名单",
    status_bio_label: "新人主页 Bio/频道核验",
    status_join_label: "进群昵称/简介静默安检",
    status_clean_service_label: "删除入群/离开群提示",
    status_sticker_label: "贴纸包标题引流透视",
    status_media_unlock_label: "新人发图/贴纸解锁门槛（条）",
    status_public_label: "公益多租户隐私模式",
    status_lang_label: "当前语言",
    stats_title: "vmbot-rs 拦截统计简报",
    stats_blocked_label: "累计静默拦截",
    stats_trusted_label: "已晋升信任成员",
    stats_unbanned_label: "管理员误杀恢复",
    stats_by_rule_label: "按规则分布：",
    trust_usage: "用法：群内回复发送 <code>/trust</code>，或私聊 <code>/trust &lt;group_chat_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "用法：在私聊或管理小群发送 <code>/bindlog &lt;目标群ID&gt;</code>（解绑加 <code>off</code>）",
    bindlog_denied: "权限不足：只有该目标群具备封禁/限制成员权限的管理员才能绑定审计日志。",
    lang_usage: "用法：<code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code>（私聊：<code>/lang &lt;群ID&gt; &lt;语言代码&gt;</code>）",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b> 已成为管理员，但尚未勾选 <b>删除消息</b> 权限，请开启后即可自动拦截广告。",
    unknown_sender: "未知发送者",
    non_text_placeholder: "[非文本消息]",
    audit_title: "vmbot-rs 静默拦截审计",
    audit_group_label: "群组",
    audit_target_label: "对象",
    audit_rule_label: "命中规则",
    audit_evidence_label: "证据摘要",
    audit_action_label: "处置状态",
    audit_snapshot_label: "内容快照",
    btn_recover: "✅ 误杀解封并加白",
    btn_keep: "🔒 维持处置",
    cb_chat_mismatch: "审计会话不匹配，拒绝执行",
    cb_payload_invalid: "按钮载荷校验未通过",
    cb_audit_disabled: "该群未启用审计会话",
    cb_no_permission: "无权限：需具备该群封禁/限制成员管理员权限",
    cb_unban_failed: "解封 API 调用失败，请检查机器人管理员权限",
    cb_unmute_failed: "解除禁言 API 调用失败，请检查机器人管理员权限",
    cb_unbanchat_failed: "解封频道身份失败，请检查机器人管理员权限",
    cb_flush_failed: "状态落盘失败，请重试",
    cb_applied_toast: "操作已生效",
};

const BOT_RU: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — Антиспам-бот для групп Telegram без капчи\n\n",
        "• Блокирует внешние цитаты (<code>external_reply</code>), спам в био/личных каналах, подмену каналов и сторис\n",
        "• Тихое удаление без засорения чата + карточки аудита в ЛС с разбаном в 1 клик\n\n",
        "<b>Настройка:</b> Добавьте бота в группу администратором с правами <i>Удаление сообщений</i> и <i>Блокировка пользователей</i>.\n",
        "Команды: /status · /stats · /bindlog &lt;id_группы&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs активен",
    status_threshold_label: "Порог доверия (сообщений)",
    status_punish_label: "Режим наказания",
    status_strike_mute_label: "Циклический авто-мут за удаления",
    status_cas_label: "База CAS антиспам",
    status_bio_label: "Проверка био/канала новичков",
    status_join_label: "Тихая проверка при входе",
    status_clean_service_label: "Удаление системных сообщений входа/выхода",
    status_sticker_label: "Проверка названий стикерпаков",
    status_media_unlock_label: "Порог медиа для новичков (сообщ.)",
    status_public_label: "Публичный мультиарендный режим",
    status_lang_label: "Язык",
    stats_title: "Статистика перехвата vmbot-rs",
    stats_blocked_label: "Тихо заблокировано",
    stats_trusted_label: "В белом списке",
    stats_unbanned_label: "Восстановлено админами",
    stats_by_rule_label: "По правилам:",
    trust_usage: "Использование: ответьте <code>/trust</code> в группе или в ЛС <code>/trust &lt;group_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "Использование: отправьте <code>/bindlog &lt;id_группы&gt;</code> в ЛС или лог-чат (<code>off</code> для отключения)",
    bindlog_denied: "Нет прав: требуются права администратора с блокировкой участников в указанной группе.",
    lang_usage: "Использование: <code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code> (в ЛС: <code>/lang &lt;id_группы&gt; &lt;код&gt;</code>)",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b> назначен админом, но право <b>Удаление сообщений</b> отключено. Включите его для защиты от спама.",
    unknown_sender: "Неизвестный отправитель",
    non_text_placeholder: "[нетекстовое сообщение]",
    audit_title: "vmbot-rs · Журнал тихой блокировки",
    audit_group_label: "Группа",
    audit_target_label: "Отправитель",
    audit_rule_label: "Правило",
    audit_evidence_label: "Признак",
    audit_action_label: "Действие",
    audit_snapshot_label: "Содержимое",
    btn_recover: "✅ Разбанить и в белый список",
    btn_keep: "🔒 Оставить в силе",
    cb_chat_mismatch: "Несовпадение чата аудита",
    cb_payload_invalid: "Ошибка проверки кнопки",
    cb_audit_disabled: "Журнал аудита для этой группы отключён",
    cb_no_permission: "Нет прав: нужны права блокировки участников в этой группе",
    cb_unban_failed: "Ошибка API разблокировки — проверьте права бота",
    cb_unmute_failed: "Ошибка API снятия мута — проверьте права бота",
    cb_unbanchat_failed: "Ошибка API разблокировки канала — проверьте права бота",
    cb_flush_failed: "Ошибка сохранения состояния, повторите попытку",
    cb_applied_toast: "Выполнено",
};

const BOT_ES: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — Bot antispam sin captcha para grupos de Telegram\n\n",
        "• Bloquea citas externas (<code>external_reply</code>), spam en biografía/canal personal, canales falsos y anuncios de historias\n",
        "• Eliminación silenciosa sin ensuciar el grupo + tarjetas privadas de recuperación en 1 clic\n\n",
        "<b>Uso:</b> Añade el bot como administrador con permisos de <i>Eliminar mensajes</i> y <i>Restringir usuarios</i>.\n",
        "Comandos: /status · /stats · /bindlog &lt;id_grupo&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs Activo",
    status_threshold_label: "Umbral de confianza (mensajes)",
    status_punish_label: "Acción de sanción",
    status_strike_mute_label: "Silencio cíclico por borrados",
    status_cas_label: "Lista negra CAS",
    status_bio_label: "Revisión de Bio/Canal",
    status_join_label: "Revisión silenciosa al entrar",
    status_clean_service_label: "Borrar avisos de entrada/salida",
    status_sticker_label: "Inspección de packs de stickers",
    status_media_unlock_label: "Mensajes para desbloquear multimedia",
    status_public_label: "Modo público multi-grupo",
    status_lang_label: "Idioma",
    stats_title: "Informe de Intercepción vmbot-rs",
    stats_blocked_label: "Bloqueos silenciosos",
    stats_trusted_label: "Miembros de confianza",
    stats_unbanned_label: "Restauraciones por admin",
    stats_by_rule_label: "Por regla:",
    trust_usage: "Uso: responde <code>/trust</code> en el grupo o por privado <code>/trust &lt;group_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "Uso: envía <code>/bindlog &lt;id_grupo&gt;</code> por privado o grupo de logs (añade <code>off</code> para desactivar)",
    bindlog_denied: "Permiso denegado: debes ser administrador con permiso de restringir miembros en ese grupo.",
    lang_usage: "Uso: <code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code> (privado: <code>/lang &lt;id_grupo&gt; &lt;código&gt;</code>)",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b> es administrador, pero falta el permiso <b>Eliminar mensajes</b>. Actívalo para filtrar spam.",
    unknown_sender: "Remitente desconocido",
    non_text_placeholder: "[mensaje sin texto]",
    audit_title: "Auditoría Silenciosa vmbot-rs",
    audit_group_label: "Grupo",
    audit_target_label: "Usuario",
    audit_rule_label: "Regla",
    audit_evidence_label: "Evidencia",
    audit_action_label: "Acción",
    audit_snapshot_label: "Contenido",
    btn_recover: "✅ Desbloquear y confiar",
    btn_keep: "🔒 Mantener sanción",
    cb_chat_mismatch: "El chat de auditoría no coincide",
    cb_payload_invalid: "Validación de botón fallida",
    cb_audit_disabled: "Auditoría no habilitada para este grupo",
    cb_no_permission: "Sin permiso: requiere permisos de restringir miembros en el grupo",
    cb_unban_failed: "Error al desbloquear — revisa los permisos del bot",
    cb_unmute_failed: "Error al quitar silencio — revisa los permisos del bot",
    cb_unbanchat_failed: "Error al desbloquear canal — revisa los permisos del bot",
    cb_flush_failed: "Error al guardar estado, inténtalo de nuevo",
    cb_applied_toast: "Acción aplicada",
};

const BOT_JA: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — 認証不要の Telegram グループ対スパム・広告ボット\n\n",
        "• 外部チャンネル引用 (<code>external_reply</code>)、プロフィール/個人チャンネル誘導、なりすましチャンネル、ストーリー広告を即座に遮断\n",
        "• グループ内は完全サイレント削除 + 個別チャットへの監査カード通知とワンクリック誤検知解除\n\n",
        "<b>使い方:</b> ボットをグループの管理者に追加し、<i>メッセージの削除</i> と <i>ユーザーのBAN</i> 権限を有効にしてください。\n",
        "コマンド: /status · /stats · /bindlog &lt;グループID&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs 稼働中",
    status_threshold_label: "信頼昇格しきい値（通常発言数）",
    status_punish_label: "処置モード",
    status_strike_mute_label: "累積削除による循環ミュート",
    status_cas_label: "CAS クラウドブラックリスト",
    status_bio_label: "新規メンバー Bio/チャンネル検査",
    status_join_label: "参加時ニックネーム/Bio静默検査",
    status_clean_service_label: "参加・退出システム通知の削除",
    status_sticker_label: "スタンプパック名スパム検査",
    status_media_unlock_label: "新規メディア解禁メッセージ数",
    status_public_label: "マルチテナント公開保護モード",
    status_lang_label: "言語",
    stats_title: "vmbot-rs サイレント遮断統計",
    stats_blocked_label: "累計サイレント遮断",
    stats_trusted_label: "ホワイトリスト昇格人数",
    stats_unbanned_label: "管理者による誤検知解除",
    stats_by_rule_label: "ルール別内訳:",
    trust_usage: "使い方: グループ内で返信して <code>/trust</code>、またはDMで <code>/trust &lt;group_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "使い方: DMまたは管理グループで <code>/bindlog &lt;グループID&gt;</code>（解除は <code>off</code> を追加）",
    bindlog_denied: "権限不足: 対象グループでメンバー制限権限を持つ管理者のみ設定できます。",
    lang_usage: "使い方: <code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code>（DM: <code>/lang &lt;グループID&gt; &lt;コード&gt;</code>）",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b> は管理者になりましたが、<b>メッセージの削除</b> 権限がオフです。有効にすると自動遮断が開始されます。",
    unknown_sender: "不明な送信者",
    non_text_placeholder: "[非テキストメッセージ]",
    audit_title: "vmbot-rs サイレント遮断監査",
    audit_group_label: "グループ",
    audit_target_label: "対象",
    audit_rule_label: "検知ルール",
    audit_evidence_label: "根拠",
    audit_action_label: "処置",
    audit_snapshot_label: "内容スナップショット",
    btn_recover: "✅ 解除してホワイトリスト登録",
    btn_keep: "🔒 処置を維持",
    cb_chat_mismatch: "監査チャットが一致しないため拒否されました",
    cb_payload_invalid: "ボタン検証に失敗しました",
    cb_audit_disabled: "このグループでは監査通知が無効です",
    cb_no_permission: "権限不足: 対象グループのメンバー制限権限が必要です",
    cb_unban_failed: "BAN解除APIに失敗しました。ボットの管理者権限を確認してください",
    cb_unmute_failed: "ミュート解除APIに失敗しました。ボットの管理者権限を確認してください",
    cb_unbanchat_failed: "チャンネルBAN解除に失敗しました。ボットの権限を確認してください",
    cb_flush_failed: "状態の保存に失敗しました。再試行してください",
    cb_applied_toast: "反映しました",
};

const BOT_KO: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — 캡차 없는 Telegram 그룹 스팸·광고 차단 봇\n\n",
        "• 외부 채널 인용(<code>external_reply</code>), 프로필 소개/개인 채널 유도, 채널 사칭 및 스토리 광고 즉시 차단\n",
        "• 그룹 내 조용한 즉시 삭제 + 개인 메시지로 감사 카드 전송 및 원클릭 오탐 복구\n\n",
        "<b>사용법:</b> 봇을 그룹 관리자로 추가하고 <i>메시지 삭제</i> 및 <i>사용자 차단</i> 권한을 켜주세요.\n",
        "명령어: /status · /stats · /bindlog &lt;그룹ID&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs 정상 작동 중",
    status_threshold_label: "신뢰 승격 기준 (정상 메시지 수)",
    status_punish_label: "제재 모드",
    status_strike_mute_label: "누적 삭제 순환 자동 음소거",
    status_cas_label: "CAS 클라우드 블랙리스트",
    status_bio_label: "신규 멤버 프로필/채널 검사",
    status_join_label: "입장 시 닉네임/프로필 무음 검사",
    status_clean_service_label: "입장/퇴장 시스템 알림 삭제",
    status_sticker_label: "스티커팩 제목 광고 투시",
    status_media_unlock_label: "신규 미디어 잠금 해제 대화 수",
    status_public_label: "멀티테넌트 공익 보호 모드",
    status_lang_label: "언어",
    stats_title: "vmbot-rs 스팸 차단 통계",
    stats_blocked_label: "누적 무음 차단",
    stats_trusted_label: "화이트리스트 멤버",
    stats_unbanned_label: "관리자 오탐 복구",
    stats_by_rule_label: "규칙별 분포:",
    trust_usage: "사용법: 그룹에서 답장으로 <code>/trust</code> 또는 개인 메시지 <code>/trust &lt;group_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "사용법: 개인 메시지나 관리방에서 <code>/bindlog &lt;그룹ID&gt;</code> (해제는 <code>off</code> 추가)",
    bindlog_denied: "권한 부족: 해당 그룹의 사용자 차단 권한이 있는 관리자만 설정할 수 있습니다.",
    lang_usage: "사용법: <code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code> (개인창: <code>/lang &lt;그룹ID&gt; &lt;코드&gt;</code>)",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b>가 관리자가 되었지만 <b>메시지 삭제</b> 권한이 꺼져 있습니다. 권한을 켜야 광고가 차단됩니다.",
    unknown_sender: "알 수 없는 발신자",
    non_text_placeholder: "[텍스트 외 메시지]",
    audit_title: "vmbot-rs 무음 차단 감사",
    audit_group_label: "그룹",
    audit_target_label: "대상",
    audit_rule_label: "적중 규칙",
    audit_evidence_label: "근거",
    audit_action_label: "조치 상태",
    audit_snapshot_label: "내용 스냅샷",
    btn_recover: "✅ 차단 해제 및 화이트리스트",
    btn_keep: "🔒 제재 유지",
    cb_chat_mismatch: "감사 대화방이 일치하지 않습니다",
    cb_payload_invalid: "버튼 검증에 실패했습니다",
    cb_audit_disabled: "이 그룹은 감사 알림이 비활성화되어 있습니다",
    cb_no_permission: "권한 없음: 해당 그룹의 멤버 제한 관리자 권한이 필요합니다",
    cb_unban_failed: "차단 해제 API 실패 — 봇 관리자 권한을 확인하세요",
    cb_unmute_failed: "음소거 해제 API 실패 — 봇 관리자 권한을 확인하세요",
    cb_unbanchat_failed: "채널 차단 해제 실패 — 봇 관리자 권한을 확인하세요",
    cb_flush_failed: "상태 저장 실패, 다시 시도해 주세요",
    cb_applied_toast: "적용되었습니다",
};

const BOT_PT: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — Bot anti-spam sem captcha para grupos do Telegram\n\n",
        "• Bloqueia citações externas (<code>external_reply</code>), funis na bio/canal pessoal, canais falsos e stories de spam\n",
        "• Exclusão silenciosa sem poluir o grupo + cartões privados de recuperação em 1 clique\n\n",
        "<b>Como usar:</b> Adicione o bot ao grupo como administrador com permissões de <i>Apagar mensagens</i> e <i>Banir usuários</i>.\n",
        "Comandos: /status · /stats · /bindlog &lt;id_grupo&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs Ativo",
    status_threshold_label: "Limite de confiança (mensagens)",
    status_punish_label: "Modo de punição",
    status_strike_mute_label: "Silêncio cíclico por exclusões",
    status_cas_label: "Lista negra CAS",
    status_bio_label: "Verificação de Bio/Canal",
    status_join_label: "Verificação silenciosa ao entrar",
    status_clean_service_label: "Apagar avisos de entrada/saída",
    status_sticker_label: "Inspeção de pacotes de figurinhas",
    status_media_unlock_label: "Mensagens p/ liberar mídia",
    status_public_label: "Modo público multi-grupo",
    status_lang_label: "Idioma",
    stats_title: "Relatório de Bloqueios vmbot-rs",
    stats_blocked_label: "Bloqueios silenciosos",
    stats_trusted_label: "Membros confiáveis",
    stats_unbanned_label: "Reversões por admin",
    stats_by_rule_label: "Por regra:",
    trust_usage: "Uso: responda <code>/trust</code> no grupo ou no privado <code>/trust &lt;group_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "Uso: envie <code>/bindlog &lt;id_grupo&gt;</code> no privado ou grupo de log (adicione <code>off</code> para desativar)",
    bindlog_denied: "Sem permissão: você precisa ser admin com direito de restringir membros nesse grupo.",
    lang_usage: "Uso: <code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code> (privado: <code>/lang &lt;id_grupo&gt; &lt;código&gt;</code>)",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b> já é administrador, mas a permissão <b>Apagar mensagens</b> está desativada. Ative-a para bloquear spam.",
    unknown_sender: "Remetente desconhecido",
    non_text_placeholder: "[mensagem sem texto]",
    audit_title: "Auditoria Silenciosa vmbot-rs",
    audit_group_label: "Grupo",
    audit_target_label: "Remetente",
    audit_rule_label: "Regra",
    audit_evidence_label: "Evidência",
    audit_action_label: "Ação",
    audit_snapshot_label: "Conteúdo",
    btn_recover: "✅ Desbanir e confiar",
    btn_keep: "🔒 Manter punição",
    cb_chat_mismatch: "Chat de auditoria incompatível",
    cb_payload_invalid: "Falha na verificação do botão",
    cb_audit_disabled: "Auditoria desativada para este grupo",
    cb_no_permission: "Sem permissão: requer permissão de restringir membros no grupo",
    cb_unban_failed: "Falha ao desbanir — verifique as permissões do bot",
    cb_unmute_failed: "Falha ao remover silêncio — verifique as permissões do bot",
    cb_unbanchat_failed: "Falha ao desbanir canal — verifique as permissões do bot",
    cb_flush_failed: "Falha ao salvar estado, tente novamente",
    cb_applied_toast: "Ação aplicada",
};

const BOT_DE: BotStrings = BotStrings {
    start_html: concat!(
        "<b>vmbot-rs v0.1</b> — Captcha-freier Anti-Spam-Bot für Telegram-Gruppen\n\n",
        "• Blockiert externe Kanalzitate (<code>external_reply</code>), Bio-/Kanal-Spam, Kanal-Identitäten & Story-Werbung\n",
        "• Stilles Löschen ohne Gruppen-Spam + private Audit-Karten mit 1-Klick-Freischaltung\n\n",
        "<b>Einrichtung:</b> Bot als Admin mit den Rechten <i>Nachrichten löschen</i> und <i>Nutzer sperren</i> hinzufügen.\n",
        "Befehle: /status · /stats · /bindlog &lt;gruppen_id&gt; · /mode &lt;ban|mute|delete&gt; · /lang &lt;en|zh|ru|es|ja|ko|pt|de&gt;\n\n",
        "<i>Powered by <a href=\"https://github.com/cloudapp3/vmbot-rs\">cloudapp3/vmbot-rs</a> · ",
        "Built on <a href=\"https://github.com/cloudapp3/tgbot-rs\">cloudapp3/tgbot-rs</a></i>"
    ),
    status_title: "vmbot-rs Aktiv",
    status_threshold_label: "Vertrauensschwelle (Nachrichten)",
    status_punish_label: "Maßnahme",
    status_strike_mute_label: "Zyklischer Auto-Mute nach Löschungen",
    status_cas_label: "CAS-Sperrliste",
    status_bio_label: "Bio-/Kanalprüfung für Neue",
    status_join_label: "Stille Beitrittsprüfung (Name/Bio)",
    status_clean_service_label: "Beitritts-/Austrittshinweise löschen",
    status_sticker_label: "Stickerpaket-Titelprüfung",
    status_media_unlock_label: "Medienfreigabe nach Texten",
    status_public_label: "Öffentlicher Mandantenmodus",
    status_lang_label: "Sprache",
    stats_title: "vmbot-rs Abfangstatistik",
    stats_blocked_label: "Stille Blockierungen",
    stats_trusted_label: "Vertrauenswürdige Mitglieder",
    stats_unbanned_label: "Admin-Freischaltungen",
    stats_by_rule_label: "Nach Regel:",
    trust_usage: "Nutzung: in Gruppe auf Nachricht mit <code>/trust</code> antworten oder per DM <code>/trust &lt;group_id&gt; &lt;user_id&gt;</code>",
    bindlog_usage: "Nutzung: <code>/bindlog &lt;gruppen_id&gt;</code> im Privatchat senden (<code>off</code> zum Trennen)",
    bindlog_denied: "Keine Berechtigung: Du musst Admin mit Sperrrechten in dieser Gruppe sein.",
    lang_usage: "Nutzung: <code>/lang &lt;en|zh|ru|es|ja|ko|pt|de|auto&gt;</code> (DM: <code>/lang &lt;gruppen_id&gt; &lt;code&gt;</code>)",
    missing_delete_perm_hint: "⚠️ <b>vmbot-rs</b> ist Admin, aber das Recht <b>Nachrichten löschen</b> fehlt noch. Bitte aktivieren.",
    unknown_sender: "Unbekannter Absender",
    non_text_placeholder: "[Nicht-Text-Nachricht]",
    audit_title: "vmbot-rs Stilles Abfang-Audit",
    audit_group_label: "Gruppe",
    audit_target_label: "Absender",
    audit_rule_label: "Regel",
    audit_evidence_label: "Hinweis",
    audit_action_label: "Status",
    audit_snapshot_label: "Auszug",
    btn_recover: "✅ Entsperren & Vertrauen",
    btn_keep: "🔒 Beibehalten",
    cb_chat_mismatch: "Audit-Chat stimmt nicht überein",
    cb_payload_invalid: "Button-Prüfung fehlgeschlagen",
    cb_audit_disabled: "Audit für diese Gruppe deaktiviert",
    cb_no_permission: "Keine Berechtigung: Sperrrechte in der Zielgruppe erforderlich",
    cb_unban_failed: "Entsperren fehlgeschlagen — Bot-Rechte prüfen",
    cb_unmute_failed: "Stummschaltung aufheben fehlgeschlagen — Bot-Rechte prüfen",
    cb_unbanchat_failed: "Kanal entsperren fehlgeschlagen — Bot-Rechte prüfen",
    cb_flush_failed: "Speichern fehlgeschlagen, bitte erneut versuchen",
    cb_applied_toast: "Ausgeführt",
};

// =============================================================================
// 2. ratatui Dashboard Localized Strings (`vmbot-rs tui`)
// =============================================================================

pub struct TuiStrings {
    pub scope_public: &'static str,
    pub scope_private: &'static str,
    pub default_mode_prefix: &'static str,
    pub config_prefix: &'static str,
    pub unbound_env: &'static str,
    pub kpi_blocked_title: &'static str,
    pub kpi_unbanned_prefix: &'static str,
    pub kpi_trusted_title: &'static str,
    pub kpi_pending_prefix: &'static str,
    pub kpi_threshold_prefix: &'static str,
    pub kpi_groups_title: &'static str,
    pub kpi_state_prefix: &'static str,
    pub kpi_last_title: &'static str,
    pub polling_direct: &'static str,
    pub no_record: &'static str,
    pub groups_pane_title: &'static str,
    pub empty_groups_headline: &'static str,
    pub empty_groups_step1: &'static str,
    pub empty_groups_step2: &'static str,
    pub empty_groups_step3: &'static str,
    pub col_group: &'static str,
    pub col_blocked: &'static str,
    pub col_trusted: &'static str,
    pub col_mode: &'static str,
    pub col_audit: &'static str,
    pub audit_silent: &'static str,
    pub audit_global: &'static str,
    pub audit_custom_prefix: &'static str,
    pub rules_pane_prefix: &'static str,
    pub rules_scope_global: &'static str,
    pub rules_scope_group: &'static str,
    pub rules_tab_hint: &'static str,
    pub rules_empty: &'static str,
    pub logs_pane_title: &'static str,
    pub toast_prefix: &'static str,
    pub toast_ready: &'static str,
    pub key_select: &'static str,
    pub key_scope: &'static str,
    pub key_group_mode: &'static str,
    pub key_global_mode: &'static str,
    pub key_public: &'static str,
    pub key_lang: &'static str,
    pub key_restart: &'static str,
    pub key_start_stop: &'static str,
    pub key_wizard: &'static str,
    pub key_help: &'static str,
    pub key_quit: &'static str,
    pub help_title: &'static str,
    pub help_close_hint: &'static str,
    pub help_lines: &'static [&'static str],
    pub rule_external_reply: &'static str,
    pub rule_sender_chat: &'static str,
    pub rule_story: &'static str,
    pub rule_cas: &'static str,
    pub rule_bio_channel: &'static str,
    pub rule_hidden_link: &'static str,
    pub rule_invite_link: &'static str,
    pub rule_ad_keyword: &'static str,
    pub rule_display_name_ad: &'static str,
    pub rule_contact_card: &'static str,
    pub rule_inline_bot_card: &'static str,
    pub rule_newcomer_media: &'static str,
    pub rule_sticker_pack_ad: &'static str,
    pub rule_handle_funnel: &'static str,
    pub rule_other: &'static str,
}

const TUI_EN: TuiStrings = TuiStrings {
    scope_public: " PUBLIC HOST ",
    scope_private: " PRIVATE ",
    default_mode_prefix: "Default",
    config_prefix: "Env",
    unbound_env: "(no .env)",
    kpi_blocked_title: " Silent Blocked ",
    kpi_unbanned_prefix: "Restored",
    kpi_trusted_title: " Trusted Members ",
    kpi_pending_prefix: "Pending",
    kpi_threshold_prefix: "Goal",
    kpi_groups_title: " Protected Groups ",
    kpi_state_prefix: "State",
    kpi_last_title: " Last Interception ",
    polling_direct: "Zero-domain Long Polling",
    no_record: "None yet",
    groups_pane_title: " Managed Groups & Policy (↑/↓ select · [m] cycle group mode) ",
    empty_groups_headline: "  No group activity recorded yet.",
    empty_groups_step1: "  1. Add the bot to your Telegram group as an administrator",
    empty_groups_step2: "  2. Grant 'Delete Messages' and 'Ban Users' permissions",
    empty_groups_step3: "  3. Send /status or wait for messages to appear here automatically",
    col_group: "Group Title / Chat ID",
    col_blocked: "Hits",
    col_trusted: "Trusted",
    col_mode: "Mode",
    col_audit: "Audit",
    audit_silent: "Silent",
    audit_global: "Global",
    audit_custom_prefix: "Chat",
    rules_pane_prefix: "Hits by Rule",
    rules_scope_global: "All Groups",
    rules_scope_group: "Selected",
    rules_tab_hint: "[Tab]",
    rules_empty: "\n  No spam interceptions recorded yet.",
    logs_pane_title: " Service Logs (journalctl -u vmbot-rs · redacted) ",
    toast_prefix: "Status",
    toast_ready: "Ready: [m] group mode · [g] global mode · [l] switch language · [w] setup wizard",
    key_select: "Select",
    key_scope: "Scope",
    key_group_mode: "GrpMode",
    key_global_mode: "GlbMode",
    key_public: "Public",
    key_lang: "Lang",
    key_restart: "Restart",
    key_start_stop: "Start/Stop",
    key_wizard: "Wizard",
    key_help: "Help",
    key_quit: "Quit",
    help_title: " vmbot-rs TUI Shortcuts ",
    help_close_hint: "  Press Enter / Esc / ? to close this help window",
    help_lines: &[
        "  ↑/↓ or j/k   Select group in Managed Groups table",
        "  Tab          Toggle rule breakdown (All Groups <-> Selected Group)",
        "  m            Cycle selected group's mode (Inherit -> delete -> mute -> ban) via SIGHUP",
        "  g            Cycle global PUNISH_ACTION in .env and restart service",
        "  p            Toggle multi-tenant PUBLIC_MODE in .env",
        "  l            Cycle UI & default bot language (EN/ZH/RU/ES/JA/KO/PT/DE)",
        "  r / s        Restart (r) or Start/Stop (s) systemd vmbot-rs.service",
        "  w            Launch 5-step interactive setup wizard",
        "  q / Esc      Exit console (background systemd service keeps running)",
    ],
    rule_external_reply: "External Reply",
    rule_sender_chat: "Channel Persona",
    rule_story: "Story Forward",
    rule_cas: "CAS Blacklist",
    rule_bio_channel: "Bio/Channel Ad",
    rule_hidden_link: "Hidden Link",
    rule_invite_link: "Invite Link",
    rule_ad_keyword: "Spam Keyword",
    rule_display_name_ad: "Ad Display Name",
    rule_contact_card: "Contact Card Ad",
    rule_inline_bot_card: "Inline Bot Card",
    rule_newcomer_media: "Newcomer Media Lock",
    rule_sticker_pack_ad: "Sticker-Pack Funnel",
    rule_handle_funnel: "@Handle Funnel",
    rule_other: "Other Rule",
};

const TUI_ZH: TuiStrings = TuiStrings {
    scope_public: " PUBLIC 公益托管 ",
    scope_private: " PRIVATE 自用 ",
    default_mode_prefix: "默认档位",
    config_prefix: "配置",
    unbound_env: "(未绑定 .env)",
    kpi_blocked_title: " 累计静默拦截 ",
    kpi_unbanned_prefix: "误杀恢复",
    kpi_trusted_title: " 白名单群友 ",
    kpi_pending_prefix: "观察期",
    kpi_threshold_prefix: "门槛",
    kpi_groups_title: " 已纳管群组 ",
    kpi_state_prefix: "状态库",
    kpi_last_title: " 最近拦截时间 ",
    polling_direct: "免域名长轮询直连",
    no_record: "暂无记录",
    groups_pane_title: " 纳管群组与分群策略 (↑/↓ 选群 · [m] 切换该群档位) ",
    empty_groups_headline: "  尚无群组活动记录。",
    empty_groups_step1: "  1. 将机器人拉进你的 Telegram 群组并设为管理员",
    empty_groups_step2: "  2. 勾选「删除消息」与「封禁用户」权限",
    empty_groups_step3: "  3. 群内有人发言或发送 /status 后将自动出现在此列表",
    col_group: "群组名称 / Chat ID",
    col_blocked: "拦截",
    col_trusted: "白名单",
    col_mode: "生效档位",
    col_audit: "审计路由",
    audit_silent: "纯静默",
    audit_global: "全局审计",
    audit_custom_prefix: "独立",
    rules_pane_prefix: "命中规则分布",
    rules_scope_global: "全局汇总",
    rules_scope_group: "当前群",
    rules_tab_hint: "[Tab] 切换",
    rules_empty: "\n  暂无拦截命中记录。",
    logs_pane_title: " 服务近期日志 (journalctl -u vmbot-rs · 自动脱敏) ",
    toast_prefix: "提示",
    toast_ready: "就绪：[m] 切该群档位 · [g] 切全局档位 · [l] 切换多国语言 · [w] 打开 5 步向导",
    key_select: "选群",
    key_scope: "全局/单群",
    key_group_mode: "该群档位",
    key_global_mode: "全局档位",
    key_public: "公益",
    key_lang: "语言",
    key_restart: "重启",
    key_start_stop: "启停",
    key_wizard: "向导",
    key_help: "帮助",
    key_quit: "退出",
    help_title: " vmbot-rs TUI 快捷键说明 ",
    help_close_hint: "  按回车 / Esc / ? 关闭本帮助窗口",
    help_lines: &[
        "  ↑/↓ 或 j/k   在左侧纳管群组列表中上下移动",
        "  Tab          切换右侧规则统计范围（全局汇总 <-> 当前选中群）",
        "  m            循环切换选中群处置档位（继承 -> delete -> mute -> ban）并 SIGHUP 热生效",
        "  g            循环切换 .env 中的全局默认 PUNISH_ACTION 并平滑重启服务",
        "  p            开启 / 关闭多租户公益托管隐私模式 (PUBLIC_MODE)",
        "  l            实时切换面板与默认语言（中 / 英 / 俄 / 西 / 日 / 韩 / 葡 / 德）",
        "  r / s        一键重启 (r) 或 启动/停止 (s) systemd vmbot-rs 服务",
        "  w            进入 5 步流式部署向导（修改 Token / 审计配对 / Webhook）",
        "  q / Esc      退出管理面板（不影响后台正在运行的 systemd 服务）",
    ],
    rule_external_reply: "外部频道引用挂件",
    rule_sender_chat: "陌生频道马甲代发",
    rule_story: "外部快拍名片转发",
    rule_cas: "CAS 云端黑名单",
    rule_bio_channel: "新人简介/频道引流",
    rule_hidden_link: "伪装文字超链接",
    rule_invite_link: "外部群/频道邀请链",
    rule_ad_keyword: "混淆违禁词命中",
    rule_display_name_ad: "广告昵称挂牌",
    rule_contact_card: "联系人名片引流",
    rule_inline_bot_card: "内联按钮广告卡",
    rule_newcomer_media: "新人未解锁富媒体",
    rule_sticker_pack_ad: "贴纸包标题引流",
    rule_handle_funnel: "正文@账号引流",
    rule_other: "其他规则",
};

const TUI_RU: TuiStrings = TuiStrings {
    scope_public: " ПУБЛИЧНЫЙ ",
    scope_private: " ЛИЧНЫЙ ",
    default_mode_prefix: "Режим",
    config_prefix: "Файл",
    unbound_env: "(нет .env)",
    kpi_blocked_title: " Заблокировано ",
    kpi_unbanned_prefix: "Разбанено",
    kpi_trusted_title: " Белый список ",
    kpi_pending_prefix: "Новички",
    kpi_threshold_prefix: "Порог",
    kpi_groups_title: " Группы под защитой ",
    kpi_state_prefix: "База",
    kpi_last_title: " Последний блок ",
    polling_direct: "Long Polling без домена",
    no_record: "Нет данных",
    groups_pane_title: " Группы и политика (↑/↓ выбор · [m] режим группы) ",
    empty_groups_headline: "  Активность групп пока отсутствует.",
    empty_groups_step1: "  1. Добавьте бота в группу Telegram администратором",
    empty_groups_step2: "  2. Включите права «Удаление сообщений» и «Блокировка»",
    empty_groups_step3: "  3. Отправьте /status в группе для отображения здесь",
    col_group: "Группа / Chat ID",
    col_blocked: "Блок",
    col_trusted: "Довер.",
    col_mode: "Режим",
    col_audit: "Аудит",
    audit_silent: "Тихий",
    audit_global: "Общий",
    audit_custom_prefix: "Чат",
    rules_pane_prefix: "По правилам",
    rules_scope_global: "Все группы",
    rules_scope_group: "Группа",
    rules_tab_hint: "[Tab]",
    rules_empty: "\n  Срабатываний пока нет.",
    logs_pane_title: " Логи службы (journalctl -u vmbot-rs) ",
    toast_prefix: "Статус",
    toast_ready: "Готово: [m] режим группы · [g] общий режим · [l] язык · [w] мастер настройки",
    key_select: "Выбор",
    key_scope: "Охват",
    key_group_mode: "Реж.гр",
    key_global_mode: "Общ.реж",
    key_public: "Публ.",
    key_lang: "Язык",
    key_restart: "Рестарт",
    key_start_stop: "Старт/Стоп",
    key_wizard: "Мастер",
    key_help: "Справка",
    key_quit: "Выход",
    help_title: " Клавиши управления vmbot-rs ",
    help_close_hint: "  Нажмите Enter / Esc / ? чтобы закрыть окно",
    help_lines: &[
        "  ↑/↓ или j/k  Выбор группы в таблице слева",
        "  Tab          Переключение статистики (Все группы <-> Выбранная группа)",
        "  m            Смена режима выбранной группы (SIGHUP без остановки)",
        "  g            Смена общего режима PUNISH_ACTION в .env",
        "  p            Переключение публичного режима PUBLIC_MODE",
        "  l            Переключение языка интерфейса (EN/ZH/RU/ES/JA/KO/PT/DE)",
        "  r / s        Перезапуск (r) или Старт/Стоп (s) службы systemd",
        "  w            Запуск 5-шагового мастера настройки",
        "  q / Esc      Выход из панели (фоновая служба продолжает работу)",
    ],
    rule_external_reply: "Внешняя цитата",
    rule_sender_chat: "Чужой канал",
    rule_story: "Репост сторис",
    rule_cas: "База CAS",
    rule_bio_channel: "Спам в био/канале",
    rule_hidden_link: "Скрытая ссылка",
    rule_invite_link: "Инвайт-ссылка",
    rule_ad_keyword: "Спам-слово",
    rule_display_name_ad: "Рекламный ник",
    rule_contact_card: "Визитка-спам",
    rule_inline_bot_card: "Инлайн-бот спам",
    rule_newcomer_media: "Медиа-лок новичков",
    rule_sticker_pack_ad: "Спам-стикерпак",
    rule_handle_funnel: "Спам @аккаунтом",
    rule_other: "Другое",
};

const TUI_ES: TuiStrings = TuiStrings {
    scope_public: " PÚBLICO ",
    scope_private: " PRIVADO ",
    default_mode_prefix: "Modo",
    config_prefix: "Env",
    unbound_env: "(sin .env)",
    kpi_blocked_title: " Bloqueados ",
    kpi_unbanned_prefix: "Restaurados",
    kpi_trusted_title: " Lista Blanca ",
    kpi_pending_prefix: "Nuevos",
    kpi_threshold_prefix: "Meta",
    kpi_groups_title: " Grupos Activos ",
    kpi_state_prefix: "Estado",
    kpi_last_title: " Último Bloqueo ",
    polling_direct: "Long Polling sin dominio",
    no_record: "Sin datos",
    groups_pane_title: " Grupos y Políticas (↑/↓ elegir · [m] modo grupo) ",
    empty_groups_headline: "  Aún no hay actividad de grupos.",
    empty_groups_step1: "  1. Añade el bot a tu grupo de Telegram como administrador",
    empty_groups_step2: "  2. Activa «Eliminar mensajes» y «Restringir usuarios»",
    empty_groups_step3: "  3. Envía /status en el grupo para verlo en esta lista",
    col_group: "Grupo / Chat ID",
    col_blocked: "Bloq",
    col_trusted: "Conf.",
    col_mode: "Modo",
    col_audit: "Auditoría",
    audit_silent: "Silencio",
    audit_global: "Global",
    audit_custom_prefix: "Chat",
    rules_pane_prefix: "Reglas",
    rules_scope_global: "Global",
    rules_scope_group: "Grupo",
    rules_tab_hint: "[Tab]",
    rules_empty: "\n  Sin bloqueos registrados aún.",
    logs_pane_title: " Registros del servicio (journalctl -u vmbot-rs) ",
    toast_prefix: "Estado",
    toast_ready: "Listo: [m] modo grupo · [g] modo global · [l] idioma · [w] asistente",
    key_select: "Grupo",
    key_scope: "Vista",
    key_group_mode: "ModoGrp",
    key_global_mode: "ModoGlb",
    key_public: "Público",
    key_lang: "Idioma",
    key_restart: "Reiniciar",
    key_start_stop: "Iniciar/Parar",
    key_wizard: "Asistente",
    key_help: "Ayuda",
    key_quit: "Salir",
    help_title: " Atajos de vmbot-rs TUI ",
    help_close_hint: "  Pulsa Enter / Esc / ? para cerrar esta ayuda",
    help_lines: &[
        "  ↑/↓ o j/k    Seleccionar grupo en la tabla",
        "  Tab          Cambiar vista de reglas (Global <-> Grupo seleccionado)",
        "  m            Cambiar modo del grupo (Heredar -> delete -> mute -> ban)",
        "  g            Cambiar modo global PUNISH_ACTION en .env",
        "  p            Alternar modo público multi-grupo PUBLIC_MODE",
        "  l            Cambiar idioma en vivo (EN/ZH/RU/ES/JA/KO/PT/DE)",
        "  r / s        Reiniciar (r) o Iniciar/Detener (s) servicio systemd",
        "  w            Abrir asistente interactivo de 5 pasos",
        "  q / Esc      Salir del panel (el servicio sigue activo)",
    ],
    rule_external_reply: "Cita externa",
    rule_sender_chat: "Canal no autorizado",
    rule_story: "Historia externa",
    rule_cas: "Lista negra CAS",
    rule_bio_channel: "Spam en Bio/Canal",
    rule_hidden_link: "Enlace oculto",
    rule_invite_link: "Enlace invitación",
    rule_ad_keyword: "Palabra spam",
    rule_display_name_ad: "Nombre con spam",
    rule_contact_card: "Tarjeta contacto",
    rule_inline_bot_card: "Tarjeta bot inline",
    rule_newcomer_media: "Bloqueo multimedia nuevo",
    rule_sticker_pack_ad: "Pack de stickers spam",
    rule_handle_funnel: "Embudo @usuario",
    rule_other: "Otra regla",
};

const TUI_JA: TuiStrings = TuiStrings {
    scope_public: " PUBLIC 公開ホスト ",
    scope_private: " PRIVATE 自用 ",
    default_mode_prefix: "既定",
    config_prefix: "設定",
    unbound_env: "(.env 未設定)",
    kpi_blocked_title: " 累計サイレント遮断 ",
    kpi_unbanned_prefix: "誤検知解除",
    kpi_trusted_title: " 信頼メンバー ",
    kpi_pending_prefix: "観察中",
    kpi_threshold_prefix: "基準",
    kpi_groups_title: " 保護グループ数 ",
    kpi_state_prefix: "状態",
    kpi_last_title: " 最終遮断時刻 ",
    polling_direct: "ドメイン不要 Long Polling",
    no_record: "記録なし",
    groups_pane_title: " 管理グループと個別方針 (↑/↓ 選択 · [m] 処置切替) ",
    empty_groups_headline: "  グループの記録がまだありません。",
    empty_groups_step1: "  1. ボットを Telegram グループに管理者として追加",
    empty_groups_step2: "  2.「メッセージ削除」と「ユーザーBAN」権限を付与",
    empty_groups_step3: "  3. グループ内で /status を送信するとここに表示されます",
    col_group: "グループ名 / Chat ID",
    col_blocked: "遮断",
    col_trusted: "信頼",
    col_mode: "処置",
    col_audit: "監査通知",
    audit_silent: "完全無音",
    audit_global: "全体監査",
    audit_custom_prefix: "個別",
    rules_pane_prefix: "検知ルール内訳",
    rules_scope_global: "全体集計",
    rules_scope_group: "選択中",
    rules_tab_hint: "[Tab]",
    rules_empty: "\n  遮断記録はまだありません。",
    logs_pane_title: " サービスログ (journalctl -u vmbot-rs · 自動マスク) ",
    toast_prefix: "案内",
    toast_ready: "準備完了: [m] 個別処置 · [g] 全体処置 · [l] 言語切替 · [w] 設定ウィザード",
    key_select: "選択",
    key_scope: "集計切替",
    key_group_mode: "個別処置",
    key_global_mode: "全体処置",
    key_public: "公開モード",
    key_lang: "言語",
    key_restart: "再起動",
    key_start_stop: "起動/停止",
    key_wizard: "設定案内",
    key_help: "ヘルプ",
    key_quit: "終了",
    help_title: " vmbot-rs TUI ショートカット ",
    help_close_hint: "  Enter / Esc / ? キーで閉じます",
    help_lines: &[
        "  ↑/↓ または j/k  左側のグループ一覧を選択移動",
        "  Tab             右側のルール統計（全体集計 <-> 選択グループ）を切替",
        "  m               選択グループの処置（継承 -> delete -> mute -> ban）を即時切替",
        "  g               .env の既定 PUNISH_ACTION を切替えてサービス再起動",
        "  p               マルチテナント公開モード (PUBLIC_MODE) を切替",
        "  l               表示・既定言語を切替 (EN/ZH/RU/ES/JA/KO/PT/DE)",
        "  r / s           systemd サービスの再起動 (r) / 起動・停止 (s)",
        "  w               5ステップ初期設定ウィザードを開く",
        "  q / Esc         パネルを終了（バックグラウンドサービスは継続稼働）",
    ],
    rule_external_reply: "外部チャンネル引用",
    rule_sender_chat: "未承認チャンネル発言",
    rule_story: "外部ストーリー転送",
    rule_cas: "CAS ブラックリスト",
    rule_bio_channel: "Bio/個人CH誘導",
    rule_hidden_link: "偽装テキストリンク",
    rule_invite_link: "外部招待リンク",
    rule_ad_keyword: "難読化スパム語句",
    rule_display_name_ad: "広告ニックネーム",
    rule_contact_card: "連絡先カード広告",
    rule_inline_bot_card: "インラインBot広告",
    rule_newcomer_media: "新規メディア制限",
    rule_sticker_pack_ad: "広告スタンプパック",
    rule_handle_funnel: "@ID誘導スパム",
    rule_other: "その他",
};

const TUI_KO: TuiStrings = TuiStrings {
    scope_public: " PUBLIC 공익 호스팅 ",
    scope_private: " PRIVATE 개인용 ",
    default_mode_prefix: "기본",
    config_prefix: "설정",
    unbound_env: "(.env 없음)",
    kpi_blocked_title: " 누적 무음 차단 ",
    kpi_unbanned_prefix: "복구",
    kpi_trusted_title: " 화이트리스트 ",
    kpi_pending_prefix: "관찰중",
    kpi_threshold_prefix: "기준",
    kpi_groups_title: " 보호 중인 그룹 ",
    kpi_state_prefix: "상태파일",
    kpi_last_title: " 최근 차단 시각 ",
    polling_direct: "무도메인 Long Polling",
    no_record: "기록 없음",
    groups_pane_title: " 관리 그룹 및 개별 정책 (↑/↓ 선택 · [m] 그룹 모드 전환) ",
    empty_groups_headline: "  아직 기록된 그룹 활동이 없습니다.",
    empty_groups_step1: "  1. 봇을 Telegram 그룹에 관리자로 초대하세요",
    empty_groups_step2: "  2. '메시지 삭제' 및 '사용자 차단' 권한을 부여하세요",
    empty_groups_step3: "  3. 그룹에서 /status 를 보내면 이 목록에 표시됩니다",
    col_group: "그룹 이름 / Chat ID",
    col_blocked: "차단",
    col_trusted: "신뢰",
    col_mode: "모드",
    col_audit: "감사 알림",
    audit_silent: "무음",
    audit_global: "전역 감사",
    audit_custom_prefix: "개별",
    rules_pane_prefix: "규칙별 차단 분포",
    rules_scope_global: "전체 합계",
    rules_scope_group: "선택 그룹",
    rules_tab_hint: "[Tab]",
    rules_empty: "\n  아직 차단 기록이 없습니다.",
    logs_pane_title: " 서비스 최근 로그 (journalctl -u vmbot-rs · 토큰 마스킹) ",
    toast_prefix: "상태",
    toast_ready: "준비 완료: [m] 그룹 모드 · [g] 전역 모드 · [l] 언어 전환 · [w] 설정 마법사",
    key_select: "선택",
    key_scope: "범위",
    key_group_mode: "그룹모드",
    key_global_mode: "전역모드",
    key_public: "공익모드",
    key_lang: "언어",
    key_restart: "재시작",
    key_start_stop: "시작/중지",
    key_wizard: "마법사",
    key_help: "도움말",
    key_quit: "종료",
    help_title: " vmbot-rs TUI 단축키 안내 ",
    help_close_hint: "  Enter / Esc / ? 키를 누르면 닫힙니다",
    help_lines: &[
        "  ↑/↓ 또는 j/k   왼쪽 그룹 목록에서 위아래로 이동",
        "  Tab            오른쪽 규칙 통계 범위 전환 (전체 합계 <-> 선택 그룹)",
        "  m              선택한 그룹의 제재 모드 전환 (SIGHUP 무중단 반영)",
        "  g              .env 의 전역 PUNISH_ACTION 변경 및 서비스 재시작",
        "  p              멀티테넌트 공익 모드 (PUBLIC_MODE) 켜기/끄기",
        "  l              인터페이스 및 기본 언어 전환 (EN/ZH/RU/ES/JA/KO/PT/DE)",
        "  r / s          systemd 서비스 재시작 (r) 또는 시작/중지 (s)",
        "  w              5단계 대화형 설치 마법사 열기",
        "  q / Esc        패널 종료 (백그라운드 서비스는 계속 실행됨)",
    ],
    rule_external_reply: "외부 채널 인용",
    rule_sender_chat: "미승인 채널 사칭",
    rule_story: "외부 스토리 전달",
    rule_cas: "CAS 블랙리스트",
    rule_bio_channel: "프로필/개인채널 홍보",
    rule_hidden_link: "위장 하이퍼링크",
    rule_invite_link: "외부 초대 링크",
    rule_ad_keyword: "변조 스팸 키워드",
    rule_display_name_ad: "광고 닉네임",
    rule_contact_card: "연락처 카드 광고",
    rule_inline_bot_card: "인라인 봇 카드",
    rule_newcomer_media: "신규 미디어 잠금",
    rule_sticker_pack_ad: "광고 스티커팩",
    rule_handle_funnel: "@계정 유도 스팸",
    rule_other: "기타 규칙",
};

const TUI_PT: TuiStrings = TuiStrings {
    scope_public: " PÚBLICO ",
    scope_private: " PRIVADO ",
    default_mode_prefix: "Padrão",
    config_prefix: "Env",
    unbound_env: "(sem .env)",
    kpi_blocked_title: " Bloqueados ",
    kpi_unbanned_prefix: "Revertidos",
    kpi_trusted_title: " Lista Confiável ",
    kpi_pending_prefix: "Novos",
    kpi_threshold_prefix: "Meta",
    kpi_groups_title: " Grupos Protegidos ",
    kpi_state_prefix: "Estado",
    kpi_last_title: " Último Bloqueio ",
    polling_direct: "Long Polling sem domínio",
    no_record: "Sem registro",
    groups_pane_title: " Grupos e Políticas (↑/↓ escolher · [m] modo do grupo) ",
    empty_groups_headline: "  Nenhuma atividade de grupo registrada.",
    empty_groups_step1: "  1. Adicione o bot ao grupo do Telegram como administrador",
    empty_groups_step2: "  2. Marque «Apagar mensagens» e «Banir usuários»",
    empty_groups_step3: "  3. Envie /status no grupo para aparecer nesta lista",
    col_group: "Grupo / Chat ID",
    col_blocked: "Bloq",
    col_trusted: "Conf.",
    col_mode: "Modo",
    col_audit: "Auditoria",
    audit_silent: "Silêncio",
    audit_global: "Global",
    audit_custom_prefix: "Chat",
    rules_pane_prefix: "Regras Acionadas",
    rules_scope_global: "Global",
    rules_scope_group: "Grupo",
    rules_tab_hint: "[Tab]",
    rules_empty: "\n  Nenhum bloqueio registrado.",
    logs_pane_title: " Logs do Serviço (journalctl -u vmbot-rs) ",
    toast_prefix: "Status",
    toast_ready: "Pronto: [m] modo grupo · [g] modo global · [l] idioma · [w] assistente",
    key_select: "Grupo",
    key_scope: "Escopo",
    key_group_mode: "ModoGrp",
    key_global_mode: "ModoGlb",
    key_public: "Público",
    key_lang: "Idioma",
    key_restart: "Reiniciar",
    key_start_stop: "Iniciar/Parar",
    key_wizard: "Assistente",
    key_help: "Ajuda",
    key_quit: "Sair",
    help_title: " Atalhos do vmbot-rs TUI ",
    help_close_hint: "  Pressione Enter / Esc / ? para fechar",
    help_lines: &[
        "  ↑/↓ ou j/k   Selecionar grupo na tabela",
        "  Tab          Alternar estatísticas (Global <-> Grupo selecionado)",
        "  m            Alternar modo do grupo (Herdar -> delete -> mute -> ban)",
        "  g            Alternar PUNISH_ACTION global no .env",
        "  p            Alternar PUBLIC_MODE no .env",
        "  l            Trocar idioma em tempo real (EN/ZH/RU/ES/JA/KO/PT/DE)",
        "  r / s        Reiniciar (r) ou Iniciar/Parar (s) serviço systemd",
        "  w            Abrir assistente interativo de 5 etapas",
        "  q / Esc      Sair do painel (serviço em segundo plano continua ativo)",
    ],
    rule_external_reply: "Citação externa",
    rule_sender_chat: "Canal não autorizado",
    rule_story: "Story externo",
    rule_cas: "Lista negra CAS",
    rule_bio_channel: "Spam Bio/Canal",
    rule_hidden_link: "Link oculto",
    rule_invite_link: "Link de convite",
    rule_ad_keyword: "Palavra de spam",
    rule_display_name_ad: "Nome com anúncio",
    rule_contact_card: "Cartão de contato",
    rule_inline_bot_card: "Cartão bot inline",
    rule_newcomer_media: "Bloqueio de mídia",
    rule_sticker_pack_ad: "Pacote de sticker spam",
    rule_handle_funnel: "Funil @usuário",
    rule_other: "Outra regra",
};

const TUI_DE: TuiStrings = TuiStrings {
    scope_public: " ÖFFENTLICH ",
    scope_private: " PRIVAT ",
    default_mode_prefix: "Standard",
    config_prefix: "Env",
    unbound_env: "(kein .env)",
    kpi_blocked_title: " Still Blockiert ",
    kpi_unbanned_prefix: "Freigegeben",
    kpi_trusted_title: " Vertrauensliste ",
    kpi_pending_prefix: "Prüfung",
    kpi_threshold_prefix: "Ziel",
    kpi_groups_title: " Geschützte Gruppen ",
    kpi_state_prefix: "Datei",
    kpi_last_title: " Letzte Aktion ",
    polling_direct: "Long Polling ohne Domain",
    no_record: "Keine Daten",
    groups_pane_title: " Gruppen & Richtlinien (↑/↓ Wahl · [m] Gruppenmodus) ",
    empty_groups_headline: "  Noch keine Gruppenaktivität erfasst.",
    empty_groups_step1: "  1. Bot als Administrator zur Telegram-Gruppe hinzufügen",
    empty_groups_step2: "  2. Rechte »Nachrichten löschen« und »Nutzer sperren« aktivieren",
    empty_groups_step3: "  3. /status in der Gruppe senden, um sie hier anzuzeigen",
    col_group: "Gruppe / Chat ID",
    col_blocked: "Block",
    col_trusted: "Vertr.",
    col_mode: "Modus",
    col_audit: "Audit",
    audit_silent: "Still",
    audit_global: "Global",
    audit_custom_prefix: "Chat",
    rules_pane_prefix: "Treffer nach Regel",
    rules_scope_global: "Gesamt",
    rules_scope_group: "Gruppe",
    rules_tab_hint: "[Tab]",
    rules_empty: "\n  Noch keine Blockierungen vorhanden.",
    logs_pane_title: " Dienstprotokoll (journalctl -u vmbot-rs) ",
    toast_prefix: "Info",
    toast_ready: "Bereit: [m] Gruppenmodus · [g] Globaler Modus · [l] Sprache · [w] Assistent",
    key_select: "Wahl",
    key_scope: "Fokus",
    key_group_mode: "GrpModus",
    key_global_mode: "GlbModus",
    key_public: "Public",
    key_lang: "Sprache",
    key_restart: "Neustart",
    key_start_stop: "Start/Stopp",
    key_wizard: "Assistent",
    key_help: "Hilfe",
    key_quit: "Ende",
    help_title: " vmbot-rs TUI Tastenkürzel ",
    help_close_hint: "  Enter / Esc / ? zum Schließen drücken",
    help_lines: &[
        "  ↑/↓ oder j/k  Gruppe in der linken Tabelle auswählen",
        "  Tab           Regelstatistik umschalten (Gesamt <-> Gruppe)",
        "  m             Gruppenmodus wechseln (SIGHUP Live-Reload)",
        "  g             Globalen PUNISH_ACTION in .env wechseln",
        "  p             Öffentlichen Modus PUBLIC_MODE umschalten",
        "  l             Sprache wechseln (EN/ZH/RU/ES/JA/KO/PT/DE)",
        "  r / s         systemd-Dienst neu starten (r) oder starten/stoppen (s)",
        "  w             5-Schritte-Einrichtungsassistent starten",
        "  q / Esc       Konsole schließen (Hintergrunddienst läuft weiter)",
    ],
    rule_external_reply: "Externes Zitat",
    rule_sender_chat: "Fremder Kanal",
    rule_story: "Story-Weiterleitung",
    rule_cas: "CAS-Sperrliste",
    rule_bio_channel: "Bio-/Kanal-Werbung",
    rule_hidden_link: "Versteckter Link",
    rule_invite_link: "Einladungslink",
    rule_ad_keyword: "Spam-Stichwort",
    rule_display_name_ad: "Werbe-Anzeigename",
    rule_contact_card: "Kontaktkarten-Spam",
    rule_inline_bot_card: "Inline-Bot-Karte",
    rule_newcomer_media: "Neulings-Mediensperre",
    rule_sticker_pack_ad: "Werbe-Stickerpaket",
    rule_handle_funnel: "@Handle-Werbung",
    rule_other: "Sonstige",
};

// =============================================================================
// 3. 5-Step Interactive Wizard Localized Strings (`vmbot-rs init`)
// =============================================================================

pub struct WizardStrings {
    pub banner_title: &'static str,
    pub banner_hint: &'static str,
    pub cancelled: &'static str,
    pub yes: &'static str,
    pub no: &'static str,
    pub step1_title: &'static str,
    pub step1_prompt_token: &'static str,
    pub step1_invalid_format: &'static str,
    pub step1_verifying: &'static str,
    pub step1_privacy_warn: &'static str,
    pub step1_privacy_recheck: &'static str,
    pub step1_privacy_skip: &'static str,
    pub step1_privacy_ok: &'static str,
    pub step2_title: &'static str,
    pub step2_open_link: &'static str,
    pub step2_waiting_hint: &'static str,
    pub step2_confirm_admin: &'static str,
    pub step2_dm_sent: &'static str,
    pub step2_manual_prompt: &'static str,
    pub step3_title: &'static str,
    pub step3_prompt: &'static str,
    pub step3_opt_observe: &'static str,
    pub step3_opt_ban: &'static str,
    pub step3_opt_public: &'static str,
    pub step3_opt_custom: &'static str,
    pub step4_title: &'static str,
    pub step4_prompt: &'static str,
    pub step4_opt_polling: &'static str,
    pub step4_opt_webhook: &'static str,
    pub step4_domain_prompt: &'static str,
    pub step4_addr_prompt: &'static str,
    pub step5_title: &'static str,
    pub step5_opt_systemd: &'static str,
    pub step5_opt_foreground: &'static str,
    pub step5_opt_save_only: &'static str,
    pub step5_open_tui_prompt: &'static str,
    pub step5_done: &'static str,
    pub checklist_title: &'static str,
    pub checklist_1: &'static str,
    pub checklist_2: &'static str,
    pub checklist_3: &'static str,
}

const WIZ_EN: WizardStrings = WizardStrings {
    banner_title: "5-Step Interactive Setup Wizard",
    banner_hint: "Use ↑/↓ arrows to choose, Enter to confirm, Esc or Ctrl+C to cancel safely",
    cancelled: "Setup wizard cancelled (no files or services were modified).",
    yes: "Yes",
    no: "No",
    step1_title: "Connect & Verify Telegram Bot (BOT_TOKEN)",
    step1_prompt_token: "Paste BOT_TOKEN from @BotFather (masked input)",
    step1_invalid_format: "Invalid token format (expected `123456789:ABC...`). Please try again.",
    step1_verifying: "Verifying bot identity with Telegram (getMe)...",
    step1_privacy_warn: "Group Privacy is still ENABLED in @BotFather — the bot won't see regular group spam!\n│    Open @BotFather -> send /setprivacy -> select your bot -> tap Disable",
    step1_privacy_recheck: "🔄 I disabled Group Privacy in @BotFather — re-check now (Recommended)",
    step1_privacy_skip: "⏭️ Skip for now",
    step1_privacy_ok: "Group Privacy check passed (Disabled — bot can inspect group messages)",
    step2_title: "Pair Admin & Private Audit Chat (Zero ID Lookup)",
    step2_open_link: "Open this link with your admin Telegram account and tap Start:",
    step2_waiting_hint: "Waiting for /start... [Press M for manual ID · S to skip · Esc to quit]",
    step2_confirm_admin: "Bind this account as primary admin & private audit receiver?",
    step2_dm_sent: "Sent pairing confirmation message to your Telegram DM!",
    step2_manual_prompt: "Enter numeric Telegram User ID (or negative group ID, 0 for silent)",
    step3_title: "Choose Protection Preset",
    step3_prompt: "Select enforcement preset (changeable anytime in `vmbot-rs tui`):",
    step3_opt_observe: "🌱 Safe Observation (Recommended first run: delete spam + DM card, no bans yet)",
    step3_opt_ban: "🛡️ Standard Auto-Ban (Promote after 5 clean msgs; silently delete & ban spam)",
    step3_opt_public: "🌐 Public Multi-Group Hosting (PUBLIC_MODE=true, zero chat logs for external groups)",
    step3_opt_custom: "⚙️ Custom Settings (punish action, threshold, mute duration, extra keywords)",
    step4_title: "Choose Network Transport",
    step4_prompt: "Select how vmbot-rs connects to Telegram:",
    step4_opt_polling: "⚡ Zero-Domain Long Polling (Recommended: no open ports, no domain or TLS needed)",
    step4_opt_webhook: "🔗 HTTPS Webhook (High-concurrency / public hosting: reverse proxy to local port)",
    step4_domain_prompt: "Public HTTPS domain pointing to this host (e.g. bot.example.com)",
    step4_addr_prompt: "Local HTTP listen address (WEBHOOK_ADDR)",
    step5_title: "Install & Launch",
    step5_opt_systemd: "🚀 1-Click Install & Start systemd Service (Auto-start on boot, 48M RAM sandbox)",
    step5_opt_foreground: "▶️ Save ./.env and start foreground daemon immediately",
    step5_opt_save_only: "💾 Save .env configuration file only",
    step5_open_tui_prompt: "Open full-screen ratatui operations console (`vmbot-rs tui`) now?",
    step5_done: "Setup complete! Run `vmbot-rs tui` anytime to monitor & manage groups.",
    checklist_title: "📌 Final Step in Telegram:",
    checklist_1: "1. Add your bot to the Telegram group and promote it to Administrator",
    checklist_2: "2. Enable 'Delete Messages' and 'Ban Users' admin permissions",
    checklist_3: "3. Send /status in the group or DM to verify live protection",
};

const WIZ_ZH: WizardStrings = WizardStrings {
    banner_title: "5 步交互式快速部署向导",
    banner_hint: "方向键 ↑/↓ 选择，回车确认，Esc 或 Ctrl+C 随时安全退出",
    cancelled: "已取消配置向导（未做任何磁盘或服务改动）。",
    yes: "是 (Yes)",
    no: "否 (No)",
    step1_title: "连接并验证 Telegram 机器人 (BOT_TOKEN)",
    step1_prompt_token: "请粘贴来自 @BotFather 的 BOT_TOKEN（输入自动掩码）",
    step1_invalid_format: "Token 格式不正确（应形如 `123456789:AAH...`），请重新输入。",
    step1_verifying: "正在连接 Telegram 验证机器人身份 (getMe)...",
    step1_privacy_warn: "检测到尚未关闭「群组隐私模式 (Group Privacy)」，拉进群后将收不到普通广告消息！\n│    请在 @BotFather 发送 /setprivacy → 选择你的机器人 → 点击 Disable",
    step1_privacy_recheck: "🔄 我已在 @BotFather 设为 Disable，立即重新检测（推荐）",
    step1_privacy_skip: "⏭️ 暂时跳过，稍后自行设置",
    step1_privacy_ok: "隐私模式检测通过：Group Privacy 已关闭（可正常检测群内消息）",
    step2_title: "绑定管理员与私聊审计通知窗口（免手查数字 ID）",
    step2_open_link: "请用你的管理员 Telegram 账号点开下方链接并点击「开始 / Start」：",
    step2_waiting_hint: "正在等待手机发送 /start ... [按 M 手动输入数字 ID · 按 S 跳过 · Esc 退出]",
    step2_confirm_admin: "确认将该账号设为主管理员并接收私聊拦截审计卡？",
    step2_dm_sent: "已向你的 Telegram 发送配对成功确认消息！",
    step2_manual_prompt: "请输入你的 Telegram 数字用户 ID（或审计群负数 ID，填 0 表示纯静默）",
    step3_title: "选择群组防护策略档位",
    step3_prompt: "请选择运行策略（后续随时可在 `vmbot-rs tui` 按键切换）：",
    step3_opt_observe: "🌱 新群灰度观察模式（推荐首次上线：静默秒删广告 + 私聊推恢复卡，暂不封人）",
    step3_opt_ban: "🛡️ 标准自动封禁模式（自用主力：发言满 5 条进白名单，新号发广告静默删封）",
    step3_opt_public: "🌐 多群公益托管模式（对外免费共享：开启 PUBLIC_MODE，第三方群零聊天日志留存）",
    step3_opt_custom: "⚙️ 自定义高级参数（手动设置处置动作 / 信任门槛 / 禁言时长 / 额外违禁词）",
    step4_title: "选择网络接入方式（长轮询 vs. HTTPS Webhook）",
    step4_prompt: "请选择与 Telegram 服务器的通信模式：",
    step4_opt_polling: "⚡ 免域名长轮询（Long Polling，默认推荐：零端口监听、无需域名和证书）",
    step4_opt_webhook: "🔗 HTTPS Webhook（高并发 / 多群公益托管推荐：需公网域名反代到本地端口）",
    step4_domain_prompt: "请输入绑定到本机的公网域名（如 vmbot.bestcheapvps.org）",
    step4_addr_prompt: "本地 HTTP 监听地址 (WEBHOOK_ADDR)",
    step5_title: "落地保存并启动运行",
    step5_opt_systemd: "🚀 一键安装并启动 systemd 系统服务（开机自启，48M 内存沙箱，推荐生产 VPS）",
    step5_opt_foreground: "▶️ 保存到当前目录 ./.env 并立即在前台启动",
    step5_opt_save_only: "💾 仅保存配置文件暂不启动",
    step5_open_tui_prompt: "是否立即打开 ratatui 全屏实时管理面板（查看状态/日志/群组档位）？",
    step5_done: "部署完成！日常随时可执行 `vmbot-rs tui` 打开管理面板。",
    checklist_title: "📌 最后一步（在 Telegram 群组内完成）：",
    checklist_1: "1. 将机器人拉入你的 Telegram 群组并设为管理员",
    checklist_2: "2. 管理员权限勾选「删除消息 (Delete Messages)」与「封禁用户 (Ban Users)」",
    checklist_3: "3. 在群内或私聊发送 /status 即可核验运行状态",
};

const WIZ_RU: WizardStrings = WizardStrings {
    banner_title: "Интерактивный мастер настройки (5 шагов)",
    banner_hint: "Стрелки ↑/↓ для выбора, Enter — подтвердить, Esc или Ctrl+C — выход",
    cancelled: "Настройка отменена (файлы и службы не изменены).",
    yes: "Да (Yes)",
    no: "Нет (No)",
    step1_title: "Подключение и проверка бота (BOT_TOKEN)",
    step1_prompt_token: "Вставьте BOT_TOKEN от @BotFather (ввод скрыт)",
    step1_invalid_format: "Неверный формат токена (ожидается `123456789:ABC...`).",
    step1_verifying: "Проверка токена через Telegram API (getMe)...",
    step1_privacy_warn: "Режим Group Privacy всё ещё ВКЛЮЧЁН в @BotFather — бот не увидит обычный спам!\n│    Откройте @BotFather -> /setprivacy -> выберите бота -> нажмите Disable",
    step1_privacy_recheck: "🔄 Я отключил Group Privacy в @BotFather — проверить снова",
    step1_privacy_skip: "⏭️ Пропустить сейчас",
    step1_privacy_ok: "Проверка Group Privacy пройдена (отключено)",
    step2_title: "Привязка администратора и чата аудита (в 1 клик)",
    step2_open_link: "Откройте ссылку с аккаунта администратора и нажмите Start:",
    step2_waiting_hint: "Ожидание /start... [M — ввод ID вручную · S — пропустить · Esc — выход]",
    step2_confirm_admin: "Назначить этот аккаунт главным админом и получателем карточек аудита?",
    step2_dm_sent: "Подтверждение отправлено вам в личные сообщения Telegram!",
    step2_manual_prompt: "Введите числовой Telegram ID (или 0 для тихого режима)",
    step3_title: "Выбор профиля защиты",
    step3_prompt: "Выберите режим работы (можно менять в `vmbot-rs tui`):",
    step3_opt_observe: "🌱 Наблюдение (рекомендуется для старта: удаление спама + карточка в ЛС, без бана)",
    step3_opt_ban: "🛡️ Авто-бан (белый список после 5 сообщений; тихое удаление и бан спама)",
    step3_opt_public: "🌐 Публичный мульти-хостинг (PUBLIC_MODE=true, без логов чужих групп)",
    step3_opt_custom: "⚙️ Ручная настройка параметров",
    step4_title: "Режим подключения к Telegram",
    step4_prompt: "Выберите способ получения обновлений:",
    step4_opt_polling: "⚡ Long Polling без домена (рекомендуется: без открытых портов и SSL)",
    step4_opt_webhook: "🔗 HTTPS Webhook (для высоких нагрузок: нужен домен и обратный прокси)",
    step4_domain_prompt: "Публичный HTTPS-домен (например, bot.example.com)",
    step4_addr_prompt: "Локальный адрес HTTP (WEBHOOK_ADDR)",
    step5_title: "Установка и запуск",
    step5_opt_systemd: "🚀 Установить и запустить службу systemd (автозапуск, лимит 48M RAM)",
    step5_opt_foreground: "▶️ Сохранить ./.env и запустить в текущем терминале",
    step5_opt_save_only: "💾 Только сохранить файл .env",
    step5_open_tui_prompt: "Открыть панель управления `vmbot-rs tui` прямо сейчас?",
    step5_done: "Готово! Запускайте `vmbot-rs tui` в любое время для управления.",
    checklist_title: "📌 Финальный шаг в Telegram:",
    checklist_1: "1. Добавьте бота в группу и назначьте администратором",
    checklist_2: "2. Включите права «Удаление сообщений» и «Блокировка пользователей»",
    checklist_3: "3. Отправьте /status для проверки",
};

const WIZ_ES: WizardStrings = WizardStrings {
    banner_title: "Asistente Interactivo de Configuración (5 pasos)",
    banner_hint: "Flechas ↑/↓ para elegir, Enter para confirmar, Esc o Ctrl+C para salir",
    cancelled: "Asistente cancelado (no se realizaron cambios).",
    yes: "Sí (Yes)",
    no: "No",
    step1_title: "Conectar y verificar bot de Telegram (BOT_TOKEN)",
    step1_prompt_token: "Pega el BOT_TOKEN de @BotFather (entrada oculta)",
    step1_invalid_format: "Formato de token no válido (ej. `123456789:ABC...`).",
    step1_verifying: "Verificando identidad del bot con Telegram (getMe)...",
    step1_privacy_warn: "Group Privacy sigue ACTIVADO en @BotFather — ¡el bot no verá mensajes normales!\n│    Abre @BotFather -> /setprivacy -> elige tu bot -> pulsa Disable",
    step1_privacy_recheck: "🔄 Ya pulsé Disable en @BotFather — volver a comprobar",
    step1_privacy_skip: "⏭️ Omitir por ahora",
    step1_privacy_ok: "Privacidad de grupo verificada (Disable activado)",
    step2_title: "Vincular administrador y chat privado de auditoría",
    step2_open_link: "Abre este enlace desde tu Telegram de administrador y pulsa Iniciar / Start:",
    step2_waiting_hint: "Esperando /start... [M ID manual · S omitir · Esc salir]",
    step2_confirm_admin: "¿Confirmar esta cuenta como administrador y chat de auditoría?",
    step2_dm_sent: "¡Mensaje de confirmación enviado a tu Telegram!",
    step2_manual_prompt: "Introduce tu ID numérico de Telegram (0 para modo silencioso)",
    step3_title: "Elegir perfil de protección",
    step3_prompt: "Selecciona la estrategia (cambiable en `vmbot-rs tui`):",
    step3_opt_observe: "🌱 Observación segura (Recomendado al inicio: borra spam + tarjeta DM, sin banear)",
    step3_opt_ban: "🛡️ Auto-Ban estándar (Lista blanca tras 5 mensajes; borrado silencioso y baneo)",
    step3_opt_public: "🌐 Hosting público multi-grupo (PUBLIC_MODE=true, privacidad aislada)",
    step3_opt_custom: "⚙️ Configuración personalizada",
    step4_title: "Modo de conexión de red",
    step4_prompt: "Elige cómo se conecta vmbot-rs a Telegram:",
    step4_opt_polling: "⚡ Long Polling sin dominio (Recomendado: sin puertos abiertos ni certificados)",
    step4_opt_webhook: "🔗 HTTPS Webhook (Alta concurrencia: requiere dominio y proxy inverso)",
    step4_domain_prompt: "Dominio público HTTPS (ej. bot.example.com)",
    step4_addr_prompt: "Dirección local HTTP (WEBHOOK_ADDR)",
    step5_title: "Instalar y arrancar",
    step5_opt_systemd: "🚀 Instalar e iniciar servicio systemd en 1 clic (autoarranque, límite 48M RAM)",
    step5_opt_foreground: "▶️ Guardar ./.env e iniciar ahora en primer plano",
    step5_opt_save_only: "💾 Guardar solo archivo .env",
    step5_open_tui_prompt: "¿Abrir ahora el panel en tiempo real `vmbot-rs tui`?",
    step5_done: "¡Instalación completada! Ejecuta `vmbot-rs tui` cuando quieras.",
    checklist_title: "📌 Último paso en Telegram:",
    checklist_1: "1. Añade el bot a tu grupo como Administrador",
    checklist_2: "2. Activa los permisos «Eliminar mensajes» y «Restringir usuarios»",
    checklist_3: "3. Envía /status para comprobar el estado",
};

const WIZ_JA: WizardStrings = WizardStrings {
    banner_title: "5ステップ対話型セットアップウィザード",
    banner_hint: "↑/↓ キーで選択、Enter で決定、Esc または Ctrl+C で安全に終了",
    cancelled: "セットアップをキャンセルしました（変更は行われていません）。",
    yes: "はい (Yes)",
    no: "いいえ (No)",
    step1_title: "Telegram ボットの接続と検証 (BOT_TOKEN)",
    step1_prompt_token: "@BotFather から取得した BOT_TOKEN を貼り付けてください（マスク表示）",
    step1_invalid_format: "トークン形式が正しくありません（例: `123456789:ABC...`）。",
    step1_verifying: "Telegram API (getMe) でボットを確認しています...",
    step1_privacy_warn: "@BotFather の Group Privacy が有効のままです（一般発言のスパムを検知できません）！\n│    @BotFather で /setprivacy を送信 → ボットを選択 → Disable をタップしてください",
    step1_privacy_recheck: "🔄 @BotFather で Disable に変更しました（今すぐ再検査・推奨）",
    step1_privacy_skip: "⏭️ 今はスキップする",
    step1_privacy_ok: "プライバシー設定チェックOK（Group Privacy 無効化済）",
    step2_title: "管理者と個別監査チャットのワンタップ連携（ID調査不要）",
    step2_open_link: "管理者の Telegram アカウントで下記リンクを開き「開始 / Start」を押してください：",
    step2_waiting_hint: "/start 待機中... [M 手動ID入力 · S スキップ · Esc 終了]",
    step2_confirm_admin: "このアカウントを主管理者および監査カード通知先に設定しますか？",
    step2_dm_sent: "Telegram にペアリング完了メッセージを送信しました！",
    step2_manual_prompt: "Telegram の数値ユーザーIDを入力してください（0 で完全サイレント）",
    step3_title: "防御プリセットの選択",
    step3_prompt: "運用モードを選択してください（後から `vmbot-rs tui` でいつでも切替可能）：",
    step3_opt_observe: "🌱 観察モード（初回推奨：スパムをサイレント削除＋DM通知、BANはしない）",
    step3_opt_ban: "🛡️ 標準自動BANモード（通常発言5回で信頼昇格、新規スパムは即削除＆BAN）",
    step3_opt_public: "🌐 マルチグループ公開ホスティング（PUBLIC_MODE=true、外部群ログ非保持）",
    step3_opt_custom: "⚙️ 詳細パラメータを個別設定する",
    step4_title: "通信モードの選択",
    step4_prompt: "Telegram サーバーとの接続方式を選択してください：",
    step4_opt_polling: "⚡ ドメイン不要 Long Polling（推奨：ポート開放・SSL証明書不要）",
    step4_opt_webhook: "🔗 HTTPS Webhook（高負荷・公開ホスト向け：公開ドメインとリバースプロキシが必要）",
    step4_domain_prompt: "公開 HTTPS ドメイン名（例: bot.example.com）",
    step4_addr_prompt: "ローカル待受アドレス (WEBHOOK_ADDR)",
    step5_title: "保存と起動",
    step5_opt_systemd: "🚀 systemd サービスをワンクリック導入・起動（自動起動・48Mメモリ制限）",
    step5_opt_foreground: "▶️ ./.env に保存してフォアグラウンドで即時起動",
    step5_opt_save_only: "💾 設定ファイル (.env) の保存のみ",
    step5_open_tui_prompt: "今すぐ `ratatui` リアルタイム管理パネル (`vmbot-rs tui`) を開きますか？",
    step5_done: "セットアップ完了！いつでも `vmbot-rs tui` で管理パネルを開けます。",
    checklist_title: "📌 Telegram 側での最終ステップ：",
    checklist_1: "1. ボットを Telegram グループに追加して「管理者」に設定",
    checklist_2: "2.「メッセージの削除」と「ユーザーのBAN」権限をオンにする",
    checklist_3: "3. グループまたはDMで /status を送信して稼働を確認",
};

const WIZ_KO: WizardStrings = WizardStrings {
    banner_title: "5단계 대화형 빠른 설치 마법사",
    banner_hint: "방향키 ↑/↓ 선택, Enter 확인, Esc 또는 Ctrl+C 취소",
    cancelled: "설치 마법사를 취소했습니다 (변경 사항 없음).",
    yes: "예 (Yes)",
    no: "아니오 (No)",
    step1_title: "Telegram 봇 연결 및 검증 (BOT_TOKEN)",
    step1_prompt_token: "@BotFather 에서 받은 BOT_TOKEN 을 붙여넣으세요 (마스킹 입력)",
    step1_invalid_format: "토큰 형식이 올바르지 않습니다 (예: `123456789:ABC...`).",
    step1_verifying: "Telegram 서버에서 봇 정보를 확인하는 중 (getMe)...",
    step1_privacy_warn: "@BotFather 에서 그룹 프라이버시 모드가 아직 켜져 있어 일반 스팸 메시지를 볼 수 없습니다!\n│    @BotFather 열기 -> /setprivacy 전송 -> 봇 선택 -> Disable 클릭",
    step1_privacy_recheck: "🔄 @BotFather 에서 Disable 로 변경했습니다 — 다시 확인 (권장)",
    step1_privacy_skip: "⏭️ 일단 건너뛰기",
    step1_privacy_ok: "그룹 프라이버시 모드 확인 완료 (Disable 설정됨)",
    step2_title: "관리자 및 개인 감사 알림방 원클릭 연결",
    step2_open_link: "관리자 Telegram 계정으로 아래 링크를 열고「시작 / Start」를 눌러주세요:",
    step2_waiting_hint: "/start 대기 중... [M 수동 ID 입력 · S 건너뛰기 · Esc 종료]",
    step2_confirm_admin: "이 계정을 주 관리자 및 감사 카드 수신처로 등록할까요?",
    step2_dm_sent: "Telegram 으로 연결 완료 확인 메시지를 보냈습니다!",
    step2_manual_prompt: "Telegram 숫자 사용자 ID 를 입력하세요 (0 입력 시 무음 모드)",
    step3_title: "그룹 보호 프리셋 선택",
    step3_prompt: "운영 모드를 선택하세요 (`vmbot-rs tui` 에서 언제든 변경 가능):",
    step3_opt_observe: "🌱 관찰 모드 (첫 사용 권장: 광고 조용히 삭제 + DM 복구 카드, 차단은 안 함)",
    step3_opt_ban: "🛡️ 표준 자동 차단 (정상 대화 5회 후 화이트리스트, 신규 광고는 삭제 및 차단)",
    step3_opt_public: "🌐 다중 그룹 공익 호스팅 (PUBLIC_MODE=true, 외부 그룹 대화 미보관)",
    step3_opt_custom: "⚙️ 고급 설정 직접 입력",
    step4_title: "네트워크 연결 방식 선택",
    step4_prompt: "Telegram 서버와의 통신 방식을 선택하세요:",
    step4_opt_polling: "⚡ 무도메인 Long Polling (권장: 포트 개방·도메인·인증서 불필요)",
    step4_opt_webhook: "🔗 HTTPS Webhook (대규모/공익 호스팅 권장: 공인 도메인 및 리버스 프록시 필요)",
    step4_domain_prompt: "이 서버에 연결된 공인 도메인 (예: bot.example.com)",
    step4_addr_prompt: "로컬 HTTP 수신 주소 (WEBHOOK_ADDR)",
    step5_title: "설치 및 실행",
    step5_opt_systemd: "🚀 systemd 백그라운드 서비스 원클릭 설치 및 시작 (부팅 시 자동 시작)",
    step5_opt_foreground: "▶️ ./.env 저장 후 현재 터미널에서 바로 실행",
    step5_opt_save_only: "💾 설정 파일 (.env) 만 저장",
    step5_open_tui_prompt: "지금 바로 `ratatui` 실시간 관리 패널 (`vmbot-rs tui`) 을 여시겠습니까?",
    step5_done: "설치 완료! 언제든 `vmbot-rs tui` 명령으로 관리 패널을 열 수 있습니다.",
    checklist_title: "📌 Telegram 그룹 내 마지막 단계:",
    checklist_1: "1. 봇을 Telegram 그룹에 초대하고 관리자로 지정하세요",
    checklist_2: "2. '메시지 삭제' 및 '사용자 차단' 권한을 켜주세요",
    checklist_3: "3. /status 를 전송하여 작동 상태를 확인하세요",
};

const WIZ_PT: WizardStrings = WizardStrings {
    banner_title: "Assistente Interativo de Configuração (5 etapas)",
    banner_hint: "Setas ↑/↓ para escolher, Enter confirma, Esc ou Ctrl+C sai com segurança",
    cancelled: "Assistente cancelado (nenhum arquivo ou serviço alterado).",
    yes: "Sim (Yes)",
    no: "Não (No)",
    step1_title: "Conectar e verificar Bot do Telegram (BOT_TOKEN)",
    step1_prompt_token: "Cole o BOT_TOKEN do @BotFather (entrada oculta)",
    step1_invalid_format: "Formato de token inválido (ex: `123456789:ABC...`).",
    step1_verifying: "Verificando identidade do bot no Telegram (getMe)...",
    step1_privacy_warn: "Group Privacy ainda está ATIVADO no @BotFather — o bot não verá mensagens comuns!\n│    Abra @BotFather -> /setprivacy -> escolha seu bot -> toque em Disable",
    step1_privacy_recheck: "🔄 Já alterei para Disable no @BotFather — verificar novamente",
    step1_privacy_skip: "⏭️ Pular por enquanto",
    step1_privacy_ok: "Privacidade de grupo verificada (Disable ativo)",
    step2_title: "Vincular Administrador e Chat de Auditoria (sem buscar ID)",
    step2_open_link: "Abra o link abaixo na sua conta de admin do Telegram e toque em Começar / Start:",
    step2_waiting_hint: "Aguardando /start... [M ID manual · S pular · Esc sair]",
    step2_confirm_admin: "Confirmar esta conta como admin principal e destino de auditoria?",
    step2_dm_sent: "Mensagem de confirmação enviada para o seu Telegram!",
    step2_manual_prompt: "Digite seu ID numérico do Telegram (0 para modo silencioso)",
    step3_title: "Escolher Perfil de Proteção",
    step3_prompt: "Selecione o modo de proteção (alterável no `vmbot-rs tui`):",
    step3_opt_observe: "🌱 Observação Segura (Recomendado no início: apaga spam + cartão DM, sem banir)",
    step3_opt_ban: "🛡️ Banimento Automático Padrão (Confia após 5 msgs; apaga e bane spam)",
    step3_opt_public: "🌐 Hospedagem Pública Multi-Grupo (PUBLIC_MODE=true, sem logs de terceiros)",
    step3_opt_custom: "⚙️ Configurações personalizadas",
    step4_title: "Modo de Conexão",
    step4_prompt: "Escolha como o vmbot-rs se conecta ao Telegram:",
    step4_opt_polling: "⚡ Long Polling sem domínio (Recomendado: sem portas abertas nem SSL)",
    step4_opt_webhook: "🔗 HTTPS Webhook (Alta escala: exige domínio público e proxy reverso)",
    step4_domain_prompt: "Domínio HTTPS público (ex: bot.example.com)",
    step4_addr_prompt: "Endereço HTTP local (WEBHOOK_ADDR)",
    step5_title: "Instalar e Iniciar",
    step5_opt_systemd: "🚀 Instalar e iniciar serviço systemd em 1 clique (início automático, limite 48M)",
    step5_opt_foreground: "▶️ Salvar ./.env e iniciar agora em primeiro plano",
    step5_opt_save_only: "💾 Apenas salvar arquivo .env",
    step5_open_tui_prompt: "Abrir o painel em tempo real `vmbot-rs tui` agora?",
    step5_done: "Concluído! Execute `vmbot-rs tui` a qualquer momento para gerenciar.",
    checklist_title: "📌 Passo final no Telegram:",
    checklist_1: "1. Adicione o bot ao grupo como Administrador",
    checklist_2: "2. Ative as permissões «Apagar mensagens» e «Banir usuários»",
    checklist_3: "3. Envie /status para confirmar o funcionamento",
};

const WIZ_DE: WizardStrings = WizardStrings {
    banner_title: "Interaktiver 5-Schritte-Einrichtungsassistent",
    banner_hint: "Pfeiltasten ↑/↓ zur Auswahl, Enter bestätigt, Esc oder Ctrl+C bricht sicher ab",
    cancelled: "Einrichtung abgebrochen (keine Änderungen vorgenommen).",
    yes: "Ja (Yes)",
    no: "Nein (No)",
    step1_title: "Telegram-Bot verbinden & prüfen (BOT_TOKEN)",
    step1_prompt_token: "BOT_TOKEN von @BotFather einfügen (verdeckte Eingabe)",
    step1_invalid_format: "Ungültiges Token-Format (erwartet: `123456789:ABC...`).",
    step1_verifying: "Prüfe Bot-Identität bei Telegram (getMe)...",
    step1_privacy_warn: "Group Privacy ist bei @BotFather noch AKTIV — der Bot sieht normale Nachrichten nicht!\n│    @BotFather öffnen -> /setprivacy senden -> Bot wählen -> Disable tippen",
    step1_privacy_recheck: "🔄 Ich habe Disable bei @BotFather gewählt — jetzt erneut prüfen",
    step1_privacy_skip: "⏭️ Vorerst überspringen",
    step1_privacy_ok: "Group-Privacy-Prüfung bestanden (deaktiviert)",
    step2_title: "Admin & privaten Audit-Chat koppeln (ohne ID-Suche)",
    step2_open_link: "Öffne diesen Link mit deinem Admin-Account in Telegram und tippe auf Start:",
    step2_waiting_hint: "Warte auf /start... [M manuelle ID · S überspringen · Esc Ende]",
    step2_confirm_admin: "Diesen Account als Haupt-Admin und Audit-Empfänger speichern?",
    step2_dm_sent: "Bestätigungsnachricht an deinen Telegram-Chat gesendet!",
    step2_manual_prompt: "Numerische Telegram-User-ID eingeben (0 für stillen Modus)",
    step3_title: "Schutzprofil wählen",
    step3_prompt: "Wähle das Schutzprofil (jederzeit in `vmbot-rs tui` änderbar):",
    step3_opt_observe: "🌱 Beobachtungsmodus (Empfohlen zum Start: Spam löschen + DM-Karte, kein Bann)",
    step3_opt_ban: "🛡️ Standard Auto-Bann (Vertrauen nach 5 Nachrichten; Spam löschen & sperren)",
    step3_opt_public: "🌐 Öffentliches Multi-Gruppen-Hosting (PUBLIC_MODE=true, keine Fremdlogs)",
    step3_opt_custom: "⚙️ Benutzerdefinierte Einstellungen",
    step4_title: "Netzwerkmodus wählen",
    step4_prompt: "Wie soll sich vmbot-rs mit Telegram verbinden?",
    step4_opt_polling: "⚡ Long Polling ohne Domain (Empfohlen: keine offenen Ports, kein TLS nötig)",
    step4_opt_webhook: "🔗 HTTPS Webhook (Hohe Last: erfordert Domain & Reverse-Proxy)",
    step4_domain_prompt: "Öffentliche HTTPS-Domain (z. B. bot.example.com)",
    step4_addr_prompt: "Lokale HTTP-Adresse (WEBHOOK_ADDR)",
    step5_title: "Installieren & Starten",
    step5_opt_systemd: "🚀 systemd-Dienst per 1-Klick installieren & starten (Autostart, 48M RAM-Limit)",
    step5_opt_foreground: "▶️ ./.env speichern und sofort im Vordergrund starten",
    step5_opt_save_only: "💾 Nur .env-Konfigurationsdatei speichern",
    step5_open_tui_prompt: "Echtzeit-Konsole `vmbot-rs tui` jetzt öffnen?",
    step5_done: "Fertig! Starte jederzeit `vmbot-rs tui` zur Verwaltung.",
    checklist_title: "📌 Letzter Schritt in Telegram:",
    checklist_1: "1. Bot als Administrator zur Telegram-Gruppe hinzufügen",
    checklist_2: "2. Rechte »Nachrichten löschen« und »Nutzer sperren« einschalten",
    checklist_3: "3. /status senden, um den Schutz zu prüfen",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bcp47_and_posix_locales_across_all_8_languages() {
        assert_eq!(Lang::parse_tag("en_US.UTF-8"), Some(Lang::En));
        assert_eq!(Lang::parse_tag("zh-hans"), Some(Lang::Zh));
        assert_eq!(Lang::parse_tag("zh_TW.UTF-8"), Some(Lang::Zh));
        assert_eq!(Lang::parse_tag("ru-RU"), Some(Lang::Ru));
        assert_eq!(Lang::parse_tag("uk"), Some(Lang::Ru));
        assert_eq!(Lang::parse_tag("es-419"), Some(Lang::Es));
        assert_eq!(Lang::parse_tag("ja_JP.UTF-8"), Some(Lang::Ja));
        assert_eq!(Lang::parse_tag("ko-KR"), Some(Lang::Ko));
        assert_eq!(Lang::parse_tag("pt_BR"), Some(Lang::Pt));
        assert_eq!(Lang::parse_tag("de-AT"), Some(Lang::De));
        assert_eq!(Lang::parse_tag("C.UTF-8"), None);
    }

    #[test]
    fn cycles_through_all_8_languages_and_returns_non_empty_bundles() {
        let mut cur = Lang::En;
        for _ in 0..Lang::ALL.len() {
            assert!(!cur.bot().start_html.is_empty());
            assert!(!cur.tui().groups_pane_title.is_empty());
            assert!(!cur.wizard().banner_title.is_empty());
            assert!(!cur.format_ago(125).is_empty());
            cur = cur.next_cycle();
        }
        assert_eq!(cur, Lang::En);
    }
}
