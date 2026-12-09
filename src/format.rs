//! HTML escaping helper for Telegram `parse_mode = "HTML"` messages.

/// Escape user-controlled text for safe embedding inside Telegram HTML messages.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_all_html_metacharacters() {
        assert_eq!(
            escape_html("<script>alert(\"a&b\")</script>"),
            "&lt;script&gt;alert(&quot;a&amp;b&quot;)&lt;/script&gt;"
        );
    }
}
