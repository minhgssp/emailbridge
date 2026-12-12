use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use regex::Regex;
use std::sync::LazyLock;

const UNRESERVED_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

static EN_WROTE_SINGLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^on\s+.+\bwrote:\s*$").expect("valid en quote regex"));
static EN_WROTE_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^on\s+.+$").expect("valid en head regex"));
static VI_WROTE_SINGLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^v[àa]o\s+.+(?:đã|da)\s+vi[ếe]t:\s*$").expect("valid vi quote regex")
});
static VI_WROTE_HEAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^v[àa]o\s+.+$").expect("valid vi head regex"));

fn map_vn_char(ch: char) -> Option<char> {
    match ch {
        'à' | 'á' | 'ả' | 'ã' | 'ạ' | 'ă' | 'ằ' | 'ắ' | 'ẳ' | 'ẵ' | 'ặ' | 'â' | 'ầ' | 'ấ'
        | 'ẩ' | 'ẫ' | 'ậ' | 'À' | 'Á' | 'Ả' | 'Ã' | 'Ạ' | 'Ă' | 'Ằ' | 'Ắ' | 'Ẳ' | 'Ẵ'
        | 'Ặ' | 'Â' | 'Ầ' | 'Ấ' | 'Ẩ' | 'Ẫ' | 'Ậ' => Some('a'),
        'đ' | 'Đ' => Some('d'),
        'è' | 'é' | 'ẻ' | 'ẽ' | 'ẹ' | 'ê' | 'ề' | 'ế' | 'ể' | 'ễ' | 'ệ' | 'È' | 'É' | 'Ẻ'
        | 'Ẽ' | 'Ẹ' | 'Ê' | 'Ề' | 'Ế' | 'Ể' | 'Ễ' | 'Ệ' => Some('e'),
        'ì' | 'í' | 'ỉ' | 'ĩ' | 'ị' | 'Ì' | 'Í' | 'Ỉ' | 'Ĩ' | 'Ị' => Some('i'),
        'ò' | 'ó' | 'ỏ' | 'õ' | 'ọ' | 'ô' | 'ồ' | 'ố' | 'ổ' | 'ỗ' | 'ộ' | 'ơ' | 'ờ' | 'ớ'
        | 'ở' | 'ỡ' | 'ợ' | 'Ò' | 'Ó' | 'Ỏ' | 'Õ' | 'Ọ' | 'Ô' | 'Ồ' | 'Ố' | 'Ổ' | 'Ỗ'
        | 'Ộ' | 'Ơ' | 'Ờ' | 'Ớ' | 'Ở' | 'Ỡ' | 'Ợ' => Some('o'),
        'ù' | 'ú' | 'ủ' | 'ũ' | 'ụ' | 'ư' | 'ừ' | 'ứ' | 'ử' | 'ữ' | 'ự' | 'Ù' | 'Ú' | 'Ủ'
        | 'Ũ' | 'Ụ' | 'Ư' | 'Ừ' | 'Ứ' | 'Ử' | 'Ữ' | 'Ự' => Some('u'),
        'ỳ' | 'ý' | 'ỷ' | 'ỹ' | 'ỵ' | 'Ỳ' | 'Ý' | 'Ỷ' | 'Ỹ' | 'Ỵ' => Some('y'),
        _ => None,
    }
}

fn is_combining_mark(ch: char) -> bool {
    matches!(ch, '\u{0300}'..='\u{036f}' | '\u{1ab0}'..='\u{1aff}' | '\u{fe20}'..='\u{fe2f}')
}

/// Folds Vietnamese diacritics (`đ`/`Đ` -> `d`, vowels -> ASCII), lowercases, and collapses whitespace.
pub fn vn_fold(s: &str) -> String {
    let mut folded = String::with_capacity(s.len());
    for ch in s.chars() {
        if is_combining_mark(ch) {
            continue;
        }
        if let Some(mapped) = map_vn_char(ch) {
            folded.push(mapped);
        } else {
            for lower in ch.to_lowercase() {
                folded.push(lower);
            }
        }
    }
    folded.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Neutralizes FTS5 syntax characters (`"`, `*`, `:`, `-`, `+`, `(`, `)`, `^`) and boolean keywords.
pub fn escape_fts5_query(q: &str) -> String {
    let mut cleaned = String::with_capacity(q.len());
    for ch in q.chars() {
        match ch {
            '"' | '*' | ':' | '-' | '+' | '(' | ')' | '^' | '{' | '}' | '[' | ']' => {
                cleaned.push(' ')
            }
            _ => cleaned.push(ch),
        }
    }
    cleaned
        .split_whitespace()
        .map(|tok| match tok {
            "AND" | "OR" | "NOT" | "NEAR" => tok.to_ascii_lowercase(),
            _ => tok.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_quote_boundary(lines: &[&str], idx: usize) -> bool {
    let line = lines[idx].trim();
    if line.is_empty() {
        return false;
    }
    if line.starts_with('>') {
        return true;
    }
    if EN_WROTE_SINGLE_RE.is_match(line) || VI_WROTE_SINGLE_RE.is_match(line) {
        return true;
    }
    if idx + 1 < lines.len() {
        let next = lines[idx + 1].trim();
        let next_lower = next.to_ascii_lowercase();
        if EN_WROTE_HEAD_RE.is_match(line) && next_lower.ends_with("wrote:") {
            return true;
        }
        if VI_WROTE_HEAD_RE.is_match(line)
            && (next_lower.ends_with("đã viết:") || next_lower.ends_with("da viet:"))
        {
            return true;
        }
    }
    line.eq_ignore_ascii_case("-----Original Message-----")
        || line.eq_ignore_ascii_case("---------- Forwarded message ---------")
}

/// Splits an email body into `(latest_text, quoted_text)` at English/Vietnamese reply headers or `>` blocks.
pub fn split_latest_quoted(body: &str) -> (String, String) {
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.split('\n').collect();

    if let Some(split_idx) = (0..lines.len()).find(|&idx| is_quote_boundary(&lines, idx)) {
        let latest = lines[..split_idx].join("\n").trim().to_string();
        let quoted = lines[split_idx..].join("\n").trim().to_string();
        return (latest, quoted);
    }

    (normalized.trim().to_string(), String::new())
}

/// Builds a Gmail Web UI thread URL with percent-encoded account email and thread ID.
pub fn build_gmail_web_url(email: &str, gmail_thread_id: &str) -> String {
    let encoded_email = utf8_percent_encode(email.trim(), UNRESERVED_SEGMENT).to_string();
    let encoded_thread =
        utf8_percent_encode(gmail_thread_id.trim(), UNRESERVED_SEGMENT).to_string();
    format!("https://mail.google.com/mail/u/{encoded_email}/#all/{encoded_thread}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tdd_u03_vn_fold_and_fts5_escape() {
        assert_eq!(vn_fold("Đơn hàng"), "don hang");
        assert_eq!(vn_fold("  ĐẶNG   Phương   Thảo  "), "dang phuong thao");
        // NFD decomposed Vietnamese ("Đơn hàng")
        assert_eq!(vn_fold("Đo\u{031b}n ha\u{0300}ng"), "don hang");

        let escaped = escape_fts5_query(r#"subject:"Đơn*hàng":PO-2026+(test)^2 NOT OR"#);
        for forbidden in ['"', '*', ':', '-', '+', '(', ')', '^'] {
            assert!(
                !escaped.contains(forbidden),
                "escaped still contained {forbidden}: {escaped}"
            );
        }
        assert_eq!(escaped, "subject Đơn hàng PO 2026 test 2 not or");
    }

    #[test]
    fn tdd_u04_split_latest_quoted_en_vi_and_angle() {
        let en = "Hi team,\nPlease approve PO-2026-0891.\n\nOn Mon, Dec 11, 2026 at 9:00 AM Alice <a@b.com> wrote:\n> Previous line\n> Second line";
        let (latest_en, quoted_en) = split_latest_quoted(en);
        assert_eq!(latest_en, "Hi team,\nPlease approve PO-2026-0891.");
        assert!(quoted_en.starts_with("On Mon, Dec 11, 2026"));

        let vi = "Em gửi lại báo giá ạ.\n\nVào Th 2, 11 thg 12, 2026 vào lúc 10:00 CEO <ceo@c.com> đã viết:\n> Cho anh xin báo giá mới.";
        let (latest_vi, quoted_vi) = split_latest_quoted(vi);
        assert_eq!(latest_vi, "Em gửi lại báo giá ạ.");
        assert!(quoted_vi.contains("đã viết:"));

        let angle_only = "Đã xác nhận thanh toán.\n> Nội dung cũ từ hệ thống";
        let (latest_a, quoted_a) = split_latest_quoted(angle_only);
        assert_eq!(latest_a, "Đã xác nhận thanh toán.");
        assert_eq!(quoted_a, "> Nội dung cũ từ hệ thống");
    }

    #[test]
    fn tdd_u05_short_body_without_quote_markers_intact() {
        let short_body = "Chào anh,\nEm đã nhận được đơn hàng INV12345.\nCảm ơn anh,\nMinh";
        let (latest, quoted) = split_latest_quoted(short_body);
        assert_eq!(latest, short_body);
        assert!(quoted.is_empty());
    }

    #[test]
    fn tdd_u06_build_gmail_web_url_encoded() {
        assert_eq!(
            build_gmail_web_url("ceo+ops@company.com", "18f123abc456"),
            "https://mail.google.com/mail/u/ceo%2Bops%40company.com/#all/18f123abc456"
        );
    }
}
