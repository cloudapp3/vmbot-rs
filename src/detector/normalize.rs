//! Single-pass Unicode obfuscation stripper, Traditional-to-Simplified CJK spam
//! folding, and keyword compaction (zero regex backtracking).

/// Strip zero-width / format obfuscation code points, convert full-width ASCII
/// (`ＵＳＤＴ`, `Ｔ.ｍｅ`) to standard ASCII, fold high-frequency Traditional Chinese
/// grey-industry characters (`萬->万`, `賺->赚`, `點->点`, `簡->简`, `鈔->钞`) to Simplified,
/// collapse whitespace, and lowercase.
pub fn normalize_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len());
    let mut last_space = true;

    for mut ch in input.chars() {
        if is_invisible_obfuscation_char(ch) {
            continue;
        }
        // Full-width ASCII [0xFF01..=0xFF5E] -> standard ASCII [0x21..=0x7E].
        let code = ch as u32;
        if (0xFF01..=0xFF5E).contains(&code)
            && let Some(ascii) = char::from_u32(code - 0xFEE0)
        {
            ch = ascii;
        }
        ch = fold_cjk_variant(ch);

        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }

        last_space = false;
        for lower in ch.to_lowercase() {
            out.push(lower);
        }
    }

    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Remove spaces, punctuation, and symbol separators inserted between characters
/// (for example `"看·我·简·介"` -> `"看我简介"`).
pub fn compact_text(normalized: &str) -> String {
    let mut out = String::with_capacity(normalized.len());
    for ch in normalized.chars() {
        if ch.is_alphanumeric() {
            out.push(ch);
        }
    }
    out
}

/// O(1) folding of Traditional Chinese characters commonly used by Telegram spam
/// gangs to evade Simplified Chinese keyword rules.
const fn fold_cjk_variant(ch: char) -> char {
    match ch {
        '萬' => '万',
        '億' => '亿',
        '賺' => '赚',
        '錢' => '钱',
        '幣' => '币',
        '鈔' => '钞',
        '貼' => '贴',
        '紙' => '纸',
        '碼' => '码',
        '幹' => '干',
        '結' => '结',
        '閒' => '闲',
        '塊' => '块',
        '財' => '财',
        '資' => '资',
        '費' => '费',
        '價' => '价',
        '賞' => '赏',
        '賠' => '赔',
        '贏' => '赢',
        '虧' => '亏',
        '進' => '进',
        '來' => '来',
        '過' => '过',
        '遞' => '递',
        '驗' => '验',
        '點' => '点',
        '擊' => '击',
        '簡' => '简',
        '頁' => '页',
        '頂' => '顶',
        '頭' => '头',
        '發' => '发',
        '號' => '号',
        '頻' => '频',
        '導' => '导',
        '聯' => '联',
        '繫' | '係' => '系',
        '訊' => '讯',
        '領' => '领',
        '禮' => '礼',
        '專' => '专',
        '屬' => '属',
        '諮' => '咨',
        '詢' => '询',
        '報' => '报',
        '賭' => '赌',
        '樂' => '乐',
        '娛' => '娱',
        '莊' => '庄',
        '開' => '开',
        '獎' => '奖',
        '單' => '单',
        '帶' => '带',
        '穩' => '稳',
        '職' => '职',
        '實' => '实',
        '認' => '认',
        '證' => '证',
        '偽' | '僞' => '伪',
        '製' => '制',
        '檔' => '档',
        '盜' => '盗',
        '難' => '难',
        '護' => '护',
        '簽' => '签',
        '槍' => '枪',
        '彈' => '弹',
        '聽' => '听',
        '約' => '约',
        '藥' => '药',
        '黃' => '黄',
        '網' => '网',
        '鏈' => '链',
        '門' => '门',
        '車' => '车',
        '隊' => '队',
        '業' => '业',
        '務' => '务',
        '產' => '产',
        '項' => '项',
        '無' => '无',
        '腦' => '脑',
        '變' => '变',
        '現' => '现',
        '轉' => '转',
        '帳' | '賬' => '账',
        '戶' => '户',
        '銀' => '银',
        '電' => '电',
        '話' => '话',
        '機' => '机',
        '場' => '场',
        '買' => '买',
        '賣' => '卖',
        _ => ch,
    }
}

fn is_invisible_obfuscation_char(ch: char) -> bool {
    let u = ch as u32;
    matches!(
        u,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F
            | 0x1160
            | 0x17B4
            | 0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFB
            | 0xE0000..=0xE007F
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_zero_width_folds_fullwidth_traditional_cjk_and_compacts_separators() {
        let raw = "  看\u{200B}·我\u{200D}·簡\u{FEFF}·介  Ｔ.ｍｅ/+AbC123  ＵＳＤＴ ";
        let norm = normalize_text(raw);
        assert_eq!(norm, "看·我·简·介 t.me/+abc123 usdt");
        assert_eq!(compact_text(&norm), "看我简介tmeabc123usdt");

        let join_spam_name = "赚麻了🔥跑进来👍日入1萬";
        let join_norm = normalize_text(join_spam_name);
        assert_eq!(compact_text(&join_norm), "赚麻了跑进来日入1万");

        let contact_contraband = "一手假鈔🔥可快遞面交可過機";
        assert_eq!(
            compact_text(&normalize_text(contact_contraband)),
            "一手假钞可快递面交可过机"
        );

        let mule_trad = "幹活一天賺八千 拿碼來收就行 @Ksaao8";
        assert_eq!(
            compact_text(&normalize_text(mule_trad)),
            "干活一天赚八千拿码来收就行ksaao8"
        );
    }
}
