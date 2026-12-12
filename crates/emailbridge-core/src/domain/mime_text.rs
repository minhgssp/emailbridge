use crate::domain::normalize::split_latest_quoted;
use crate::domain::types::{AppError, AttachmentMetaInput, DraftBodyFormat, DraftPayload, ParsedTextMessage};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use pulldown_cmark::{html as cmark_html, Options as CmarkOptions, Parser as CmarkParser};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::LazyLock;
use url::Url;

pub const MAX_GMAIL_FULL_JSON_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DRAFT_ATTACHMENT_COUNT: usize = 5;
pub const MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES: usize = 10 * 1024 * 1024;
pub const METADATA_FALLBACK_NOTICE: &str =
    "[Nội dung vượt ngưỡng 4 MiB — bấm Mở trên Gmail ↗ để xem chi tiết]";

const FREEMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "icloud.com",
];

static STYLE_SCRIPT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<(?:style|script)\b[^>]*>.*?</(?:style|script)>")
        .expect("valid style/script regex")
});
static BLOCK_BREAK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)</?(?:br|p|div|tr|li|h[1-6]|blockquote)\b[^>]*>")
        .expect("valid block break regex")
});
static HTML_TAG_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<[^>]+>").expect("valid html tag regex"));

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailMessagePayload {
    id: String,
    thread_id: String,
    #[serde(default)]
    label_ids: Vec<String>,
    #[serde(default)]
    snippet: String,
    #[serde(default)]
    size_estimate: i64,
    internal_date: Option<String>,
    payload: Option<GmailPart>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailPart {
    #[serde(default)]
    mime_type: String,
    #[serde(default)]
    filename: String,
    #[serde(default)]
    headers: Vec<GmailHeader>,
    body: Option<GmailPartBody>,
    #[serde(default)]
    parts: Vec<GmailPart>,
}

#[derive(Debug, Deserialize)]
struct GmailHeader {
    name: String,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GmailPartBody {
    attachment_id: Option<String>,
    #[serde(default)]
    size: i64,
    data: Option<String>,
}

struct ExtractedHeaders {
    subject: String,
    from_addr: String,
    reply_to_addr: Option<String>,
    to_addrs: Vec<String>,
    cc_addrs: Vec<String>,
    rfc_message_id: Option<String>,
}

fn extract_headers(headers: &[GmailHeader]) -> ExtractedHeaders {
    let mut out = ExtractedHeaders {
        subject: String::new(),
        from_addr: String::new(),
        reply_to_addr: None,
        to_addrs: Vec::new(),
        cc_addrs: Vec::new(),
        rfc_message_id: None,
    };

    for h in headers {
        if h.name.eq_ignore_ascii_case("Subject") {
            out.subject = h.value.trim().to_string();
        } else if h.name.eq_ignore_ascii_case("From") {
            out.from_addr = h.value.trim().to_string();
        } else if h.name.eq_ignore_ascii_case("Reply-To") {
            let trimmed = h.value.trim();
            if !trimmed.is_empty() {
                out.reply_to_addr = Some(trimmed.to_string());
            }
        } else if h.name.eq_ignore_ascii_case("To") {
            out.to_addrs = split_address_list(&h.value);
        } else if h.name.eq_ignore_ascii_case("Cc") {
            out.cc_addrs = split_address_list(&h.value);
        } else if h.name.eq_ignore_ascii_case("Message-ID") {
            let trimmed = h.value.trim();
            if !trimmed.is_empty() {
                out.rfc_message_id = Some(trimmed.to_string());
            }
        }
    }
    out
}

fn split_address_list(raw: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                cur.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ',' if !in_quotes => {
                let trimmed = cur.trim();
                if !trimmed.is_empty() {
                    items.push(trimmed.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let trimmed = cur.trim();
    if !trimmed.is_empty() {
        items.push(trimmed.to_string());
    }
    items
}

fn decode_base64url_utf8(encoded: &str) -> Option<String> {
    let cleaned: String = encoded
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '=')
        .collect();
    if cleaned.is_empty() {
        return Some(String::new());
    }
    let bytes = URL_SAFE_NO_PAD.decode(cleaned.as_bytes()).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn strip_html_to_text(html: &str) -> String {
    let no_scripts = STYLE_SCRIPT_RE.replace_all(html, "");
    let with_breaks = BLOCK_BREAK_RE.replace_all(&no_scripts, "\n");
    let stripped = HTML_TAG_RE.replace_all(&with_breaks, "");
    stripped
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
}

fn part_is_inline(headers: &[GmailHeader]) -> bool {
    let mut has_content_id = false;
    for h in headers {
        if h.name.eq_ignore_ascii_case("Content-Disposition") {
            let val = h.value.trim().to_ascii_lowercase();
            if val.starts_with("inline") {
                return true;
            }
            if val.starts_with("attachment") {
                return false;
            }
        } else if h.name.eq_ignore_ascii_case("Content-ID") && !h.value.trim().is_empty() {
            has_content_id = true;
        }
    }
    has_content_id
}

fn collect_parts(
    part: &GmailPart,
    plain_parts: &mut Vec<String>,
    html_parts: &mut Vec<String>,
    attachments: &mut Vec<AttachmentMetaInput>,
) {
    let att_id = part
        .body
        .as_ref()
        .and_then(|b| b.attachment_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(gmail_att_id) = att_id {
        attachments.push(AttachmentMetaInput {
            gmail_att_id: gmail_att_id.to_string(),
            filename: if part.filename.trim().is_empty() {
                "attachment".to_string()
            } else {
                part.filename.trim().to_string()
            },
            mime_type: if part.mime_type.trim().is_empty() {
                "application/octet-stream".to_string()
            } else {
                part.mime_type.trim().to_string()
            },
            size_bytes: part.body.as_ref().map(|b| b.size).unwrap_or(0),
            is_inline: part_is_inline(&part.headers),
        });
    } else if part.mime_type.eq_ignore_ascii_case("text/plain") && part.filename.trim().is_empty()
    {
        if let Some(data) = part.body.as_ref().and_then(|b| b.data.as_deref()) {
            if let Some(decoded) = decode_base64url_utf8(data) {
                if !decoded.is_empty() {
                    plain_parts.push(decoded);
                }
            }
        }
    } else if part.mime_type.eq_ignore_ascii_case("text/html") && part.filename.trim().is_empty()
    {
        if let Some(data) = part.body.as_ref().and_then(|b| b.data.as_deref()) {
            if let Some(decoded) = decode_base64url_utf8(data) {
                if !decoded.is_empty() {
                    html_parts.push(decoded);
                }
            }
        }
    }

    for child in &part.parts {
        collect_parts(child, plain_parts, html_parts, attachments);
    }
}

fn parse_sent_at(internal_date: Option<&str>) -> i64 {
    internal_date
        .and_then(|s| s.trim().parse::<i64>().ok())
        .map(|ms| ms / 1000)
        .unwrap_or(0)
}

/// Parses a Gmail `format=full` JSON payload (`<= 4 MiB`) using strongly-typed `serde`.
pub fn parse_gmail_full_json(bytes: &[u8]) -> Result<ParsedTextMessage, AppError> {
    if bytes.len() > MAX_GMAIL_FULL_JSON_BYTES {
        return Err(AppError::Validation(format!(
            "gmail full json payload {} bytes exceeds {} byte cap",
            bytes.len(),
            MAX_GMAIL_FULL_JSON_BYTES
        )));
    }

    let msg: GmailMessagePayload = serde_json::from_slice(bytes).map_err(|e| {
        AppError::Validation(format!("invalid gmail full json payload: {e}"))
    })?;

    let mut plain_parts = Vec::new();
    let mut html_parts = Vec::new();
    let mut attachments = Vec::new();

    let headers = if let Some(ref root) = msg.payload {
        collect_parts(root, &mut plain_parts, &mut html_parts, &mut attachments);
        extract_headers(&root.headers)
    } else {
        extract_headers(&[])
    };

    let raw_body = if !plain_parts.is_empty() {
        plain_parts.join("\n")
    } else if !html_parts.is_empty() {
        strip_html_to_text(&html_parts.join("\n"))
    } else {
        String::new()
    };

    let (latest_text, quoted_text) = split_latest_quoted(&raw_body);

    Ok(ParsedTextMessage {
        gmail_msg_id: msg.id,
        gmail_thread_id: msg.thread_id,
        rfc_message_id: headers.rfc_message_id,
        subject: headers.subject,
        snippet: msg.snippet,
        from_addr: headers.from_addr,
        reply_to_addr: headers.reply_to_addr,
        to_addrs: headers.to_addrs,
        cc_addrs: headers.cc_addrs,
        sent_at: parse_sent_at(msg.internal_date.as_deref()),
        latest_text,
        quoted_text,
        raw_size_bytes: msg.size_estimate,
        label_ids: msg.label_ids,
        attachments,
    })
}

/// Parses a Gmail `format=metadata` fallback payload when `format=full` exceeds 4 MiB.
pub fn parse_gmail_metadata_json(
    bytes: &[u8],
    actual_raw_size_bytes: i64,
) -> Result<ParsedTextMessage, AppError> {
    if bytes.len() > MAX_GMAIL_FULL_JSON_BYTES {
        return Err(AppError::Validation(format!(
            "gmail metadata json payload {} bytes exceeds {} byte cap",
            bytes.len(),
            MAX_GMAIL_FULL_JSON_BYTES
        )));
    }

    let msg: GmailMessagePayload = serde_json::from_slice(bytes).map_err(|e| {
        AppError::Validation(format!("invalid gmail metadata json payload: {e}"))
    })?;

    let headers = if let Some(ref root) = msg.payload {
        extract_headers(&root.headers)
    } else {
        extract_headers(&[])
    };

    Ok(ParsedTextMessage {
        gmail_msg_id: msg.id,
        gmail_thread_id: msg.thread_id,
        rfc_message_id: headers.rfc_message_id,
        subject: headers.subject,
        snippet: msg.snippet,
        from_addr: headers.from_addr,
        reply_to_addr: headers.reply_to_addr,
        to_addrs: headers.to_addrs,
        cc_addrs: headers.cc_addrs,
        sent_at: parse_sent_at(msg.internal_date.as_deref()),
        latest_text: METADATA_FALLBACK_NOTICE.to_string(),
        quoted_text: String::new(),
        raw_size_bytes: actual_raw_size_bytes.max(msg.size_estimate),
        label_ids: msg.label_ids,
        attachments: Vec::new(),
    })
}

/// Rejects CR (`\r`), LF (`\n`), and NUL (`\0`) in draft headers (`422 Validation`).
pub fn validate_draft_headers(
    subject: &str,
    to_addrs: &[String],
    cc_addrs: &[String],
) -> Result<(), AppError> {
    let has_ctrl = |s: &str| s.contains('\r') || s.contains('\n') || s.contains('\0');

    if has_ctrl(subject) {
        return Err(AppError::Validation(
            "subject contains forbidden control characters".to_string(),
        ));
    }
    for addr in to_addrs.iter().chain(cc_addrs.iter()) {
        if has_ctrl(addr) {
            return Err(AppError::Validation(
                "recipient header contains forbidden control characters".to_string(),
            ));
        }
    }
    Ok(())
}

/// Extracts and lowercases the bare email address from `"Display Name <user@host>"` or `"user@host"`.
pub fn extract_email_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if let (Some(open), Some(close)) = (trimmed.rfind('<'), trimmed.rfind('>')) {
        if open < close {
            return trimmed[open + 1..close].trim().to_ascii_lowercase();
        }
    }
    trimmed.to_ascii_lowercase()
}

pub fn email_domain(addr: &str) -> &str {
    addr.rsplit_once('@').map(|(_, dom)| dom).unwrap_or("")
}

pub fn extract_email_and_domain(raw: &str) -> (String, String) {
    let email = extract_email_addr(raw);
    let domain = email_domain(&email).to_string();
    (email, domain)
}

/// Normalizes Gmail / Googlemail addresses (`dots` ignored and `+tag` stripped in local-part).
pub fn normalize_gmail_identity(raw: &str) -> String {
    let email = extract_email_addr(raw);
    let Some((local, dom)) = email.rsplit_once('@') else {
        return email;
    };
    if dom == "gmail.com" || dom == "googlemail.com" {
        let base_local = local.split('+').next().unwrap_or(local).replace('.', "");
        format!("{base_local}@gmail.com")
    } else {
        email
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGmailUrl {
    pub account_hint: Option<String>,
    pub thread_or_msg_token: String,
    pub is_web_token: bool,
}

/// Parses Gmail Web UI URLs (`.../mail/u/0/#inbox/FMfcgz...`, `.../mail/u/user%40dom/#all/18f...`).
pub fn parse_gmail_web_url(raw_url: &str) -> Result<ParsedGmailUrl, AppError> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed)
        .map_err(|e| AppError::Validation(format!("invalid gmail url: {e}")))?;
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if host != "mail.google.com" {
        return Err(AppError::Validation(format!(
            "unsupported host '{host}': expected mail.google.com"
        )));
    }

    let mut account_hint: Option<String> = None;
    let segments: Vec<&str> = parsed
        .path_segments()
        .map(|s| s.collect())
        .unwrap_or_default();
    if let Some(u_idx) = segments.iter().position(|&seg| seg == "u") {
        if let Some(raw_user) = segments.get(u_idx + 1) {
            let decoded = percent_decode_str(raw_user).decode_utf8_lossy().to_string();
            let norm = extract_email_addr(&decoded);
            if norm.contains('@') {
                account_hint = Some(norm);
            }
        }
    }

    let frag = parsed
        .fragment()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Validation("gmail url missing thread fragment".to_string()))?;

    let token_raw = frag
        .split('?')
        .next()
        .unwrap_or(frag)
        .rsplit('/')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Validation("gmail url missing thread token".to_string()))?;
    let token = percent_decode_str(token_raw).decode_utf8_lossy().to_string();

    if token.len() < 6 || token.len() > 128 || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(AppError::Validation(format!(
            "invalid gmail web url thread token: {token}"
        )));
    }

    let is_hex16 = token.len() == 16 && token.chars().all(|c| c.is_ascii_hexdigit());
    let is_web_token = !is_hex16 && (token.starts_with("FMfcg") || token.starts_with("Msg-"));

    Ok(ParsedGmailUrl {
        account_hint,
        thread_or_msg_token: token,
        is_web_token,
    })
}

static FORBIDDEN_HTML_TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<\s*(?:script|iframe|object|embed|form)\b").expect("valid forbidden html tag regex")
});
static FORBIDDEN_EVENT_ATTR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<(?:"[^"]*"|'[^']*'|[^'">])*\bon[a-z]{2,}\s*="#)
        .expect("valid forbidden event attr regex")
});
static FORBIDDEN_JS_URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)javascript\s*:").expect("valid forbidden js uri regex")
});

/// Validates rich draft content against forbidden active payloads (`422`), renders Markdown if requested,
/// and purifies HTML with an explicit `ammonia` whitelist.
pub fn compile_markdown_safe_html(
    body: &str,
    format: DraftBodyFormat,
) -> Result<(String, Option<String>), AppError> {
    if format == DraftBodyFormat::Plain {
        return Ok((body.to_string(), None));
    }

    if FORBIDDEN_HTML_TAG_RE.is_match(body)
        || FORBIDDEN_EVENT_ATTR_RE.is_match(body)
        || FORBIDDEN_JS_URI_RE.is_match(body)
    {
        return Err(AppError::Validation(
            "forbidden active HTML or javascript: URI rejected in draft body".to_string(),
        ));
    }

    let raw_html = match format {
        DraftBodyFormat::Markdown => {
            let mut opts = CmarkOptions::empty();
            opts.insert(CmarkOptions::ENABLE_TABLES);
            opts.insert(CmarkOptions::ENABLE_STRIKETHROUGH);
            opts.insert(CmarkOptions::ENABLE_TASKLISTS);
            let parser = CmarkParser::new_ext(body, opts);
            let mut rendered = String::new();
            cmark_html::push_html(&mut rendered, parser);
            rendered
        }
        DraftBodyFormat::Html => body.to_string(),
        DraftBodyFormat::Plain => unreachable!(),
    };

    let allowed_tags: HashSet<&'static str> = HashSet::from([
        "p",
        "br",
        "b",
        "strong",
        "i",
        "em",
        "u",
        "a",
        "ul",
        "ol",
        "li",
        "blockquote",
        "pre",
        "code",
        "table",
        "thead",
        "tbody",
        "tr",
        "th",
        "td",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
    ]);

    let clean_html = ammonia::Builder::new()
        .tags(allowed_tags)
        .add_tag_attributes("a", &["href"])
        .link_rel(Some("noopener noreferrer"))
        .clean(&raw_html)
        .to_string();

    let plain_text = match format {
        DraftBodyFormat::Markdown => body.to_string(),
        DraftBodyFormat::Html => {
            let stripped = strip_html_to_text(&clean_html).trim().to_string();
            if stripped.is_empty() {
                "[HTML Draft]".to_string()
            } else {
                stripped
            }
        }
        DraftBodyFormat::Plain => unreachable!(),
    };

    Ok((plain_text, Some(clean_html)))
}

/// Checks whether any recipient in `to_addrs` or `cc_addrs` is external to the account/thread.
pub fn has_external_recipient(
    account_email: &str,
    trusted_internal_emails: &[String],
    thread_participant_emails: Option<&[String]>,
    to_addrs: &[String],
    cc_addrs: &[String],
) -> bool {
    let account_norm = extract_email_addr(account_email);
    let account_domain = email_domain(&account_norm);

    let trusted_set: HashSet<String> = trusted_internal_emails
        .iter()
        .map(|e| extract_email_addr(e))
        .filter(|e| !e.is_empty())
        .collect();

    let participant_set: Option<HashSet<String>> = thread_participant_emails.map(|list| {
        list.iter()
            .map(|e| extract_email_addr(e))
            .filter(|e| !e.is_empty())
            .collect()
    });

    for raw in to_addrs.iter().chain(cc_addrs.iter()) {
        let addr = extract_email_addr(raw);
        if addr.is_empty() {
            continue;
        }
        if addr == account_norm || trusted_set.contains(&addr) {
            continue;
        }
        if let Some(ref participants) = participant_set {
            if !participants.contains(&addr) {
                return true;
            }
        } else {
            let domain = email_domain(&addr);
            if FREEMAIL_DOMAINS.contains(&domain) {
                return true;
            }
            if domain.is_empty() || domain != account_domain {
                return true;
            }
        }
    }
    false
}

#[derive(Serialize)]
struct CanonicalSendPayload<'a> {
    account_id: &'a str,
    thread_pk: Option<i64>,
    subject: &'a str,
    to_addrs: Vec<String>,
    cc_addrs: Vec<String>,
    body_text: &'a str,
}

#[derive(Serialize)]
struct CanonicalSendRichPayload<'a> {
    account_id: &'a str,
    thread_pk: Option<i64>,
    subject: &'a str,
    to_addrs: Vec<String>,
    cc_addrs: Vec<String>,
    body_text: &'a str,
    body_format: DraftBodyFormat,
    body_html: Option<&'a str>,
    attachment_sha256s: Vec<String>,
}

/// Computes deterministic SHA-256 over canonical send content with sorted `to_addrs` and `cc_addrs`.
pub fn canonical_send_request_sha256(
    account_id: &str,
    thread_pk: Option<i64>,
    subject: &str,
    to_addrs: &[String],
    cc_addrs: &[String],
    body_text: &str,
) -> String {
    let mut sorted_to: Vec<String> = to_addrs.iter().map(|s| s.trim().to_string()).collect();
    sorted_to.sort();
    let mut sorted_cc: Vec<String> = cc_addrs.iter().map(|s| s.trim().to_string()).collect();
    sorted_cc.sort();

    let canonical = CanonicalSendPayload {
        account_id,
        thread_pk,
        subject,
        to_addrs: sorted_to,
        cc_addrs: sorted_cc,
        body_text,
    };
    let encoded = serde_json::to_vec(&canonical).expect("canonical send struct always serializes");
    let digest = Sha256::digest(&encoded);
    hex::encode(digest)
}

/// Computes canonical SHA-256 including `body_format`, `body_html`, and sorted attachment `sha256`s.
/// Delegates to `canonical_send_request_sha256` for legacy plain drafts with no attachments.
#[allow(clippy::too_many_arguments)]
pub fn canonical_send_request_sha256_rich(
    account_id: &str,
    thread_pk: Option<i64>,
    subject: &str,
    to_addrs: &[String],
    cc_addrs: &[String],
    body_text: &str,
    body_format: DraftBodyFormat,
    body_html: Option<&str>,
    attachment_sha256s: &[String],
) -> String {
    if body_format == DraftBodyFormat::Plain
        && body_html.is_none()
        && attachment_sha256s.is_empty()
    {
        return canonical_send_request_sha256(
            account_id,
            thread_pk,
            subject,
            to_addrs,
            cc_addrs,
            body_text,
        );
    }

    let mut sorted_to: Vec<String> = to_addrs.iter().map(|s| s.trim().to_string()).collect();
    sorted_to.sort();
    let mut sorted_cc: Vec<String> = cc_addrs.iter().map(|s| s.trim().to_string()).collect();
    sorted_cc.sort();
    let mut sorted_atts: Vec<String> = attachment_sha256s.to_vec();
    sorted_atts.sort();

    let canonical = CanonicalSendRichPayload {
        account_id,
        thread_pk,
        subject,
        to_addrs: sorted_to,
        cc_addrs: sorted_cc,
        body_text,
        body_format,
        body_html,
        attachment_sha256s: sorted_atts,
    };
    let encoded = serde_json::to_vec(&canonical).expect("canonical rich send struct serializes");
    hex::encode(Sha256::digest(&encoded))
}

fn encode_rfc2047_word(value: &str) -> String {
    if value.is_ascii() {
        value.to_string()
    } else {
        format!("=?UTF-8?B?{}?=", BASE64_STD.encode(value.as_bytes()))
    }
}

fn wrap_base64_76(bytes: &[u8]) -> String {
    let raw = BASE64_STD.encode(bytes);
    let mut out = String::with_capacity(raw.len() + (raw.len() / 76) * 2 + 2);
    for chunk in raw.as_bytes().chunks(76) {
        if !out.is_empty() {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
    }
    out
}

/// Builds a standards-compliant RFC-2822 MIME message supporting `plain`, `multipart/alternative`
/// (plain + sanitized HTML), and `multipart/mixed` with up to 5 attachments (`<= 10 MiB` decoded).
pub fn build_rich_rfc2822_message(
    req: &DraftPayload,
    loaded_attachments: &[(String, String, Vec<u8>)],
) -> Result<Vec<u8>, AppError> {
    validate_draft_headers(&req.subject, &req.to_addrs, &req.cc_addrs)?;
    if let Some(ref reply_id) = req.in_reply_to {
        if reply_id.contains('\r') || reply_id.contains('\n') || reply_id.contains('\0') {
            return Err(AppError::Validation(
                "in_reply_to contains forbidden control characters".to_string(),
            ));
        }
    }
    if loaded_attachments.len() > MAX_DRAFT_ATTACHMENT_COUNT {
        return Err(AppError::Validation(format!(
            "too many attachments: {} exceeds cap {}",
            loaded_attachments.len(),
            MAX_DRAFT_ATTACHMENT_COUNT
        )));
    }
    let total_att_bytes: usize = loaded_attachments.iter().map(|(_, _, b)| b.len()).sum();
    if total_att_bytes > MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES {
        return Err(AppError::Validation(format!(
            "total attachment bytes {} exceeds cap {}",
            total_att_bytes, MAX_DRAFT_ATTACHMENTS_TOTAL_BYTES
        )));
    }

    let mut out = String::new();
    if !req.to_addrs.is_empty() {
        out.push_str(&format!("To: {}\r\n", req.to_addrs.join(", ")));
    }
    if !req.cc_addrs.is_empty() {
        out.push_str(&format!("Cc: {}\r\n", req.cc_addrs.join(", ")));
    }
    out.push_str(&format!("Subject: {}\r\n", encode_rfc2047_word(&req.subject)));
    if let Some(ref reply_id) = req.in_reply_to {
        let trimmed = reply_id.trim();
        if !trimmed.is_empty() {
            out.push_str(&format!("In-Reply-To: {trimmed}\r\n"));
            out.push_str(&format!("References: {trimmed}\r\n"));
        }
    }
    out.push_str("MIME-Version: 1.0\r\n");

    let push_body_part = |buf: &mut String| {
        if let Some(ref html) = req.body_html {
            let alt_boundary = format!("eb_alt_{}", uuid::Uuid::new_v4().simple());
            buf.push_str(&format!(
                "Content-Type: multipart/alternative; boundary=\"{alt_boundary}\"\r\n\r\n"
            ));
            buf.push_str(&format!("--{alt_boundary}\r\n"));
            buf.push_str("Content-Type: text/plain; charset=\"UTF-8\"\r\n");
            buf.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            buf.push_str(&wrap_base64_76(req.body_text.as_bytes()));
            buf.push_str("\r\n");
            buf.push_str(&format!("--{alt_boundary}\r\n"));
            buf.push_str("Content-Type: text/html; charset=\"UTF-8\"\r\n");
            buf.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            buf.push_str(&wrap_base64_76(html.as_bytes()));
            buf.push_str("\r\n");
            buf.push_str(&format!("--{alt_boundary}--\r\n"));
        } else {
            buf.push_str("Content-Type: text/plain; charset=\"UTF-8\"\r\n");
            buf.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            buf.push_str(&wrap_base64_76(req.body_text.as_bytes()));
            buf.push_str("\r\n");
        }
    };

    if loaded_attachments.is_empty() {
        push_body_part(&mut out);
    } else {
        let mixed_boundary = format!("eb_mix_{}", uuid::Uuid::new_v4().simple());
        out.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=\"{mixed_boundary}\"\r\n\r\n"
        ));
        out.push_str(&format!("--{mixed_boundary}\r\n"));
        push_body_part(&mut out);

        for (filename, mime_type, bytes) in loaded_attachments {
            let safe_name = filename.replace(['"', '\r', '\n', '\0'], "_");
            let safe_mime = if mime_type.contains('\r') || mime_type.contains('\n') || !mime_type.contains('/') {
                "application/octet-stream"
            } else {
                mime_type.as_str()
            };
            out.push_str(&format!("--{mixed_boundary}\r\n"));
            out.push_str(&format!(
                "Content-Type: {safe_mime}; name=\"{safe_name}\"\r\n"
            ));
            out.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{safe_name}\"\r\n"
            ));
            out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
            out.push_str(&wrap_base64_76(bytes));
            out.push_str("\r\n");
        }
        out.push_str(&format!("--{mixed_boundary}--\r\n"));
    }

    Ok(out.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tdd_u10_external_recipient_and_crlf_validation() {
        // 1. CRLF / NUL injection blocked with 422 Validation
        let err = validate_draft_headers("Re: PO\r\nBcc: evil@attacker.com", &[], &[]).unwrap_err();
        assert_eq!(err.http_status_code(), 422);
        let err_to = validate_draft_headers(
            "OK",
            &["alice@company.com\nBcc: spy@evil.com".to_string()],
            &[],
        )
        .unwrap_err();
        assert_eq!(err_to.http_status_code(), 422);
        let err_cc = validate_draft_headers("OK", &[], &["bad\0@x.com".to_string()]).unwrap_err();
        assert_eq!(err_cc.http_status_code(), 422);
        assert!(validate_draft_headers(
            "Valid Subject",
            &["a@company.com".to_string()],
            &["b@company.com".to_string()],
        )
        .is_ok());

        // 2. Existing thread: participant check on both to_addrs + cc_addrs
        let participants = vec!["client@partner.com".to_string()];
        assert!(!has_external_recipient(
            "ceo@company.com",
            &["ops@company.com".to_string()],
            Some(&participants),
            &["Client <client@partner.com>".to_string()],
            &["ops@company.com".to_string()],
        ));
        assert!(has_external_recipient(
            "ceo@company.com",
            &[],
            Some(&participants),
            &["client@partner.com".to_string()],
            &["outsider@other.com".to_string()],
        ));

        // 3. New thread (thread_pk IS NULL): freemail user sending to another @gmail.com is external
        assert!(has_external_recipient(
            "founder@gmail.com",
            &[],
            None,
            &["stranger@gmail.com".to_string()],
            &[],
        ));
        assert!(!has_external_recipient(
            "founder@gmail.com",
            &["trusted.partner@gmail.com".to_string()],
            None,
            &["trusted.partner@gmail.com".to_string()],
            &[],
        ));
        // Org domain: same org domain is internal, different domain is external
        assert!(!has_external_recipient(
            "ceo@company.com",
            &[],
            None,
            &["finance@company.com".to_string()],
            &[],
        ));
        assert!(has_external_recipient(
            "ceo@company.com",
            &[],
            None,
            &["finance@company.com".to_string()],
            &["vendor@gmail.com".to_string()],
        ));
    }

    #[test]
    fn tdd_u12_parse_gmail_full_json_and_4mib_metadata_fallback() {
        let body_plain = "Xin chào CEO,\nĐơn hàng INV12345 đã sẵn sàng.\n\nOn Mon, Dec 11, 2026 at 09:00 AM CEO <ceo@company.com> wrote:\n> Gửi anh cập nhật.";
        let encoded_body = URL_SAFE_NO_PAD.encode(body_plain.as_bytes());
        let json_payload = serde_json::json!({
            "id": "msg_001",
            "threadId": "thr_001",
            "labelIds": ["INBOX", "UNREAD"],
            "snippet": "Xin chào CEO...",
            "sizeEstimate": 2048,
            "internalDate": "1797000000000",
            "payload": {
                "mimeType": "multipart/mixed",
                "headers": [
                    { "name": "Subject", "value": "Báo giá INV12345" },
                    { "name": "From", "value": "Supplier <sales@supplier.com>" },
                    { "name": "Reply-To", "value": "orders@supplier.com" },
                    { "name": "To", "value": "\"CEO, Office\" <ceo@company.com>, ops@company.com" },
                    { "name": "Cc", "value": "audit@company.com" },
                    { "name": "Message-ID", "value": "<msg-001@supplier.com>" }
                ],
                "parts": [
                    {
                        "mimeType": "text/plain",
                        "body": { "size": 120, "data": encoded_body }
                    },
                    {
                        "mimeType": "application/pdf",
                        "filename": "INV12345.pdf",
                        "headers": [
                            { "name": "Content-Disposition", "value": "attachment; filename=\"INV12345.pdf\"" }
                        ],
                        "body": { "attachmentId": "att_abc", "size": 45000 }
                    }
                ]
            }
        });
        let raw_bytes = serde_json::to_vec(&json_payload).unwrap();
        let parsed = parse_gmail_full_json(&raw_bytes).unwrap();
        assert_eq!(parsed.gmail_msg_id, "msg_001");
        assert_eq!(parsed.gmail_thread_id, "thr_001");
        assert_eq!(parsed.subject, "Báo giá INV12345");
        assert_eq!(parsed.reply_to_addr.as_deref(), Some("orders@supplier.com"));
        assert_eq!(parsed.to_addrs.len(), 2);
        assert_eq!(parsed.cc_addrs, vec!["audit@company.com"]);
        assert_eq!(parsed.sent_at, 1_797_000_000);
        assert_eq!(
            parsed.latest_text,
            "Xin chào CEO,\nĐơn hàng INV12345 đã sẵn sàng."
        );
        assert!(parsed.quoted_text.starts_with("On Mon, Dec 11, 2026"));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "INV12345.pdf");
        assert!(!parsed.attachments[0].is_inline);

        // Over 4 MiB full JSON must be rejected so L2 falls back to format=metadata
        let oversized = vec![b' '; MAX_GMAIL_FULL_JSON_BYTES + 1];
        assert!(parse_gmail_full_json(&oversized).is_err());

        // Fallback format=metadata sets notice and preserves raw_size_bytes
        let meta_json = serde_json::json!({
            "id": "msg_big",
            "threadId": "thr_big",
            "labelIds": ["INBOX"],
            "snippet": "Big attachment...",
            "sizeEstimate": 5_500_000,
            "internalDate": "1797000100000",
            "payload": {
                "headers": [
                    { "name": "Subject", "value": "Large report" },
                    { "name": "From", "value": "finance@company.com" }
                ]
            }
        });
        let meta_parsed =
            parse_gmail_metadata_json(&serde_json::to_vec(&meta_json).unwrap(), 5_500_000)
                .unwrap();
        assert_eq!(meta_parsed.latest_text, METADATA_FALLBACK_NOTICE);
        assert_eq!(meta_parsed.raw_size_bytes, 5_500_000);
        assert!(meta_parsed.attachments.is_empty());

        // Canonical SHA-256 must be order-independent for to_addrs/cc_addrs
        let h1 = canonical_send_request_sha256(
            "acc-1",
            Some(42),
            "Subj",
            &["b@x.com".into(), "a@x.com".into()],
            &["d@x.com".into(), "c@x.com".into()],
            "Body",
        );
        let h2 = canonical_send_request_sha256(
            "acc-1",
            Some(42),
            "Subj",
            &["a@x.com".into(), "b@x.com".into()],
            &["c@x.com".into(), "d@x.com".into()],
            "Body",
        );
        assert_eq!(h1, h2);
    }
}
