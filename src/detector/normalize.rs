//! Single-pass Unicode obfuscation stripper and keyword compaction (zero regex backtracking).

/// Strip zero-width / format obfuscation code points, convert full-width ASCII
/// (`ＵＳＤＴ`, `Ｔ.ｍｅ`) to standard ASCII, collapse whitespace, and lowercase.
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
    fn strips_zero_width_folds_fullwidth_and_compacts_separators() {
        let raw = "  看\u{200B}·我\u{200D}·简\u{FEFF}·介  Ｔ.ｍｅ/+AbC123  ＵＳＤＴ ";
        let norm = normalize_text(raw);
        assert_eq!(norm, "看·我·简·介 t.me/+abc123 usdt");
        assert_eq!(compact_text(&norm), "看我简介tmeabc123usdt");
    }
}
