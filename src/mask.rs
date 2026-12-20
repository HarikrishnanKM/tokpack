use regex::{Captures, Regex};
use std::sync::OnceLock;

const NEVER_MASK: &[&str] = &[
    "author",
    "authority",
    "keyboard",
    "maxtokens",
    "tokenendpoint",
    "tokentype",
    "connectiontimeout",
    "connector",
    "azuresubscription",
    "connectedservicename",
    "serviceconnection",
    "connectedservicenamearm",
    "secretref",
    "keyvaulturl",
];

const COMPOUND_NAMES: &[&str] = &[
    "apikey",
    "connectionstring",
    "accesskey",
    "privatekey",
    "clientsecret",
    "accountkey",
];

const TRIGGER_WORDS: &[&str] = &[
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "pass",
    "credential",
    "credentials",
    "apikey",
    "auth",
    "jwt",
    "cert",
    "sas",
    "signing",
];

const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";

struct Patterns {
    pem: Regex,
    url: Regex,
    var_ref: Regex,
    jwt: Regex,
    ghp: Regex,
    glpat: Regex,
    akia: Regex,
    bearer: Regex,
    inline_kv: Regex,
    flag_kv: Regex,
    guid: Regex,
    hex_run: Regex,
    random_token: Regex,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| Patterns {
        pem: Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid PEM regex"),
        url: Regex::new(r#"https?://[^\s"']+"#).expect("valid URL regex"),
        var_ref: Regex::new(r"\$(?:\(|\{\{|\{|\[|[A-Za-z_])").expect("valid var ref regex"),
        jwt: Regex::new(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
            .expect("valid JWT regex"),
        ghp: Regex::new(r"ghp_[A-Za-z0-9_]+").expect("valid ghp regex"),
        glpat: Regex::new(r"glpat-[A-Za-z0-9_\-]+").expect("valid glpat regex"),
        akia: Regex::new(r"AKIA[0-9A-Z]{16}").expect("valid AKIA regex"),
        bearer: Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]{8,}=*").expect("valid bearer regex"),
        inline_kv: Regex::new(
            r#"(^|[^A-Za-z0-9])([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*["']?)([^\s;&"',]+)"#,
        )
        .expect("valid inline kv regex"),
        flag_kv: Regex::new(r#"(^|[^A-Za-z0-9])(--?[A-Za-z_][A-Za-z0-9_-]*)(\s+["']?)([^\s;&"',]+)"#)
            .expect("valid flag kv regex"),
        guid: Regex::new(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
        )
        .expect("valid GUID regex"),
        hex_run: Regex::new(r"[0-9a-fA-F]+").expect("valid hex run regex"),
        random_token: Regex::new(r"^[A-Za-z0-9+/=_\-]{16,}$").expect("valid random token regex"),
    })
}

/// FNV-1a 64-bit hash returning 6 lowercase hex characters.
pub fn placeholder_id(value: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:06x}", hash & 0x00ff_ffff)
}

/// Returns true if the entire value is a variable/template reference.
pub fn is_whole_reference(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if let Some(rest) = t.strip_prefix("${{") {
        return has_single_double_brace_end(rest);
    }
    if let Some(rest) = t.strip_prefix("$(") {
        return has_balanced_end(rest, '(', ')');
    }
    if let Some(rest) = t.strip_prefix("$[") {
        return has_balanced_end(rest, '[', ']');
    }
    if let Some(rest) = t.strip_prefix("${") {
        if let Some(inner) = rest.strip_suffix('}') {
            return !inner.is_empty()
                && !inner.contains('{')
                && !inner.contains('}')
                && !inner.chars().any(char::is_whitespace);
        }
        return false;
    }
    if let Some(rest) = t.strip_prefix('$') {
        let mut chars = rest.chars();
        return match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' => {
                chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            }
            _ => false,
        };
    }
    false
}

fn has_single_double_brace_end(rest: &str) -> bool {
    let Some(inner) = rest.strip_suffix("}}") else {
        return false;
    };
    !inner.contains("}}")
}

fn has_balanced_end(rest: &str, open: char, close: char) -> bool {
    let mut depth = 1usize;
    let mut iter = rest.chars().peekable();
    while let Some(ch) = iter.next() {
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return iter.peek().is_none();
            }
        }
    }
    false
}

fn contains_var_reference(s: &str) -> bool {
    patterns().var_ref.is_match(s)
}

fn normalize_key(key: &str) -> String {
    key.chars()
        .filter(|c| *c != '_' && *c != '-' && *c != '.' && !c.is_whitespace())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

fn split_key_words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut words = Vec::new();
    let mut current = String::new();

    for i in 0..chars.len() {
        let c = chars[i];
        if c == '_' || c == '-' || c == '.' || c.is_whitespace() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            continue;
        }

        if i > 0 && c.is_ascii_uppercase() && !current.is_empty() {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase()
                || prev.is_ascii_digit()
                || (prev.is_ascii_uppercase() && next_is_lower)
            {
                words.push(std::mem::take(&mut current));
            }
        }

        for lc in c.to_lowercase() {
            current.push(lc);
        }
    }

    if !current.is_empty() {
        words.push(current);
    }

    words
}

/// Evaluates rule 3.3 (key-name redaction rule).
pub fn is_secret_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    if normalized.is_empty() {
        return false;
    }
    if NEVER_MASK.contains(&normalized.as_str()) {
        return false;
    }
    if COMPOUND_NAMES.contains(&normalized.as_str()) {
        return true;
    }

    let words = split_key_words(key);
    if words.iter().any(|w| TRIGGER_WORDS.contains(&w.as_str())) {
        return true;
    }
    words.last().is_some_and(|w| w == "key")
}

/// Returns true if a parent YAML key or HCL block type is a secret container
/// (e.g., `secrets:`, `secret { }`).
pub fn is_secret_container_key(key: &str) -> bool {
    let normalized = normalize_key(key);
    if normalized.is_empty() || NEVER_MASK.contains(&normalized.as_str()) {
        return false;
    }
    if is_secret_key(key) {
        return true;
    }
    let words = split_key_words(key);
    words.iter().any(|w| {
        TRIGGER_WORDS.contains(&w.as_str())
            || w.strip_suffix('s')
                .is_some_and(|singular| TRIGGER_WORDS.contains(&singular))
    })
}

/// Masks a value in a secret-only context (Kubernetes `Secret` data/stringData
/// or `value` inside a secret container), respecting empty strings and references.
pub fn mask_secret_field(value: &str) -> String {
    if value.is_empty() || is_whole_reference(value) {
        return value.to_string();
    }
    "<REDACTED>".to_string()
}

/// Masks a string value given its enclosing key/attribute name.
pub fn mask_value_for_key(key: &str, value: &str) -> String {
    if value.is_empty() || is_whole_reference(value) {
        return value.to_string();
    }
    if is_secret_key(key) {
        return "<REDACTED>".to_string();
    }
    mask_patterns(value)
}

/// Masks a string value with no enclosing key context.
pub fn mask_string(value: &str) -> String {
    if value.is_empty() || is_whole_reference(value) {
        return value.to_string();
    }
    mask_patterns(value)
}

/// Masks a literal fragment of an HCL template/heredoc that contains interpolations.
/// When `allow_url_whole` is false (e.g. fragment immediately precedes `${...}`),
/// URLs are left intact and only patterns 3–8 are applied.
pub fn mask_template_literal(value: &str, allow_url_whole: bool) -> String {
    if value.is_empty() || is_whole_reference(value) {
        return value.to_string();
    }
    let p = patterns();
    let after_pem = p.pem.replace_all(value, "<REDACTED:private-key>");
    if allow_url_whole {
        apply_urls_and_patterns(&after_pem, p)
    } else {
        apply_patterns_3_to_8(&after_pem, p)
    }
}

fn mask_patterns(value: &str) -> String {
    let p = patterns();
    let after_pem = p.pem.replace_all(value, "<REDACTED:private-key>");
    let out = apply_urls_and_patterns(&after_pem, p);
    if is_random_looking(&out, p) {
        "<REDACTED>".to_string()
    } else {
        out
    }
}

fn apply_urls_and_patterns(input: &str, p: &Patterns) -> String {
    let mut result = String::with_capacity(input.len());
    let mut last = 0usize;

    for m in p.url.find_iter(input) {
        if m.start() > last {
            let chunk = &input[last..m.start()];
            result.push_str(&apply_patterns_3_to_8(chunk, p));
        }

        let url = m.as_str();
        if contains_var_reference(url) {
            result.push_str(&apply_patterns_3_to_8(url, p));
        } else {
            result.push_str("<URL:");
            result.push_str(&placeholder_id(url));
            result.push('>');
        }
        last = m.end();
    }

    if last < input.len() {
        result.push_str(&apply_patterns_3_to_8(&input[last..], p));
    }

    result
}

fn is_placeholder(value: &str) -> bool {
    value == "<REDACTED>"
        || value == "<REDACTED:jwt>"
        || value == "<REDACTED:private-key>"
        || value.starts_with("<URL:") && value.ends_with('>')
        || value.starts_with("<GUID:") && value.ends_with('>')
        || value.starts_with("<HASH:") && value.ends_with('>')
}

fn apply_patterns_3_to_8(input: &str, p: &Patterns) -> String {
    // 3. JWT
    let s = p.jwt.replace_all(input, "<REDACTED:jwt>");

    // 4. Known tokens
    let s = p.ghp.replace_all(&s, "<REDACTED>");
    let s = p.glpat.replace_all(&s, "<REDACTED>");
    let s = p.akia.replace_all(&s, "<REDACTED>");
    let s = p.bearer.replace_all(&s, "${1}<REDACTED>");

    // 5. Inline NAME=value
    let s = p.inline_kv.replace_all(&s, |caps: &Captures<'_>| {
        let prefix = &caps[1];
        let name = &caps[2];
        let sep = &caps[3];
        let val = &caps[4];
        if is_secret_key(name)
            && !val.starts_with('$')
            && !val.starts_with('%')
            && !is_placeholder(val)
        {
            format!("{prefix}{name}{sep}<REDACTED>")
        } else {
            caps[0].to_string()
        }
    });

    // 6. Space-separated flags: --NAME value / -NAME value
    let s = p.flag_kv.replace_all(&s, |caps: &Captures<'_>| {
        let prefix = &caps[1];
        let flag = &caps[2];
        let sep = &caps[3];
        let val = &caps[4];
        let name = flag.trim_start_matches('-');
        if is_secret_key(name)
            && !val.starts_with('-')
            && !val.starts_with('$')
            && !is_placeholder(val)
        {
            format!("{prefix}{flag}{sep}<REDACTED>")
        } else {
            caps[0].to_string()
        }
    });

    // 7. GUIDs (hex-bounded, keep all-zero GUID)
    let s = replace_guids(&s, p);

    // 8. Hex hashes of length 32, 40, or 64 (strictly bounded by non-hex chars)
    let s = p.hex_run.replace_all(&s, |caps: &Captures<'_>| {
        let run = &caps[0];
        if matches!(run.len(), 32 | 40 | 64) {
            format!("<HASH:{}>", placeholder_id(run))
        } else {
            run.to_string()
        }
    });

    s.into_owned()
}

fn replace_guids(input: &str, p: &Patterns) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;

    for m in p.guid.find_iter(input) {
        let prev_is_hex = m.start() > 0 && bytes[m.start() - 1].is_ascii_hexdigit();
        let next_is_hex = m.end() < bytes.len() && bytes[m.end()].is_ascii_hexdigit();
        let matched = m.as_str();

        out.push_str(&input[last..m.start()]);
        if prev_is_hex || next_is_hex || matched == ZERO_GUID {
            out.push_str(matched);
        } else {
            out.push_str("<GUID:");
            out.push_str(&placeholder_id(matched));
            out.push('>');
        }
        last = m.end();
    }

    out.push_str(&input[last..]);
    out
}

fn is_random_looking(s: &str, p: &Patterns) -> bool {
    if !p.random_token.is_match(s) {
        return false;
    }
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    let slash_ok = !s.contains('/') || s.contains('+') || s.ends_with('=');
    has_upper && has_lower && has_digit && slash_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_regexes_compile() {
        let _ = patterns();
    }

    #[test]
    fn masks_secret_keys_and_values() {
        assert_eq!(mask_value_for_key("password", "abc123"), "<REDACTED>");
        assert_eq!(
            mask_value_for_key("API_TOKEN", "ghp_1234567890abcdef"),
            "<REDACTED>"
        );
        assert_eq!(mask_value_for_key("signingKey", "val"), "<REDACTED>");
        assert_eq!(mask_value_for_key("account_key", "val"), "<REDACTED>");
        assert_eq!(mask_value_for_key("API_KEY", "val"), "<REDACTED>");
        assert_eq!(mask_value_for_key("DBPassword", "val"), "<REDACTED>");
        assert_eq!(mask_value_for_key("connectionString", "val"), "<REDACTED>");
        assert_eq!(mask_value_for_key("client_secret", "val"), "<REDACTED>");
    }

    #[test]
    fn masks_inline_kv_flags_tokens_jwt_pem() {
        assert_eq!(
            mask_string("DB_PASSWORD=x"),
            "DB_PASSWORD=<REDACTED>"
        );
        assert_eq!(mask_string("--password=abc"), "--password=<REDACTED>");
        assert_eq!(mask_string("--password abc"), "--password <REDACTED>");
        assert_eq!(
            mask_string("AccountKey=abc==;EndpointSuffix=core.windows.net"),
            "AccountKey=<REDACTED>;EndpointSuffix=core.windows.net"
        );
        assert_eq!(
            mask_string("token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig_abc"),
            "token=<REDACTED:jwt>"
        );
        assert_eq!(
            mask_string("ghp_abcdef123456"),
            "<REDACTED>"
        );
        assert_eq!(
            mask_string("glpat-abc_123-XYZ"),
            "<REDACTED>"
        );
        assert_eq!(
            mask_string("AKIAIOSFODNN7EXAMPLE"),
            "<REDACTED>"
        );
        assert_eq!(
            mask_string("Bearer abcdefgh123456=="),
            "Bearer <REDACTED>"
        );
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        assert_eq!(mask_string(pem), "<REDACTED:private-key>");
    }

    #[test]
    fn masks_urls_guids_hashes_and_random_tokens() {
        let sas = "https://acct.blob.core.windows.net/c?sv=2023&sig=fakeSig";
        let masked_sas = mask_string(sas);
        assert!(masked_sas.starts_with("<URL:") && masked_sas.ends_with('>'));
        assert_eq!(masked_sas.len(), 12); // <URL:xxxxxx>

        let aad_url = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2";
        assert!(mask_string(aad_url).starts_with("<URL:"));

        let aad_var_url =
            "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2?x=$(env)";
        let masked_var_url = mask_string(aad_var_url);
        assert!(masked_var_url.starts_with("https://login.microsoftonline.com/<GUID:"));
        assert!(masked_var_url.ends_with("/oauth2?x=$(env)"));

        let guid = "11111111-2222-3333-4444-555555555555";
        let masked_guid_1 = mask_value_for_key("tenant_id", guid);
        let masked_guid_2 = mask_value_for_key("other_id", guid);
        assert!(masked_guid_1.starts_with("<GUID:") && masked_guid_1.ends_with('>'));
        assert_eq!(masked_guid_1, masked_guid_2);
        assert_eq!(mask_value_for_key("tenant_id", ZERO_GUID), ZERO_GUID);

        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let masked_hash = mask_string(&format!("sha256:{sha256}"));
        assert!(masked_hash.starts_with("sha256:<HASH:") && masked_hash.ends_with('>'));

        assert_eq!(mask_string("AbCdEf1234567890xY"), "<REDACTED>");
        assert_eq!(mask_string("AbCdEf1234567890/xY"), "AbCdEf1234567890/xY");
        assert_eq!(mask_string("AbCdEf1234567890+/x="), "<REDACTED>");
    }

    #[test]
    fn keeps_non_secrets_and_references() {
        assert_eq!(mask_value_for_key("author", "Jane Doe"), "Jane Doe");
        assert_eq!(
            mask_value_for_key("authority", "login.example.com"),
            "login.example.com"
        );
        assert_eq!(
            mask_value_for_key("token_endpoint", "internal-endpoint"),
            "internal-endpoint"
        );
        assert_eq!(mask_value_for_key("tokenType", "Bearer"), "Bearer");
        assert_eq!(
            mask_value_for_key("azureSubscription", "my-svc-conn"),
            "my-svc-conn"
        );
        assert_eq!(mask_value_for_key("keyVaultName", "my-kv"), "my-kv");
        assert_eq!(mask_value_for_key("key_vault_id", "kv-123"), "kv-123");
        assert_eq!(mask_value_for_key("secretRef", "my-secret"), "my-secret");
        assert_eq!(
            mask_value_for_key("password", "$(DbPassword)"),
            "$(DbPassword)"
        );
        assert_eq!(
            mask_value_for_key("token", "$CI_JOB_TOKEN"),
            "$CI_JOB_TOKEN"
        );
        assert_eq!(
            mask_value_for_key("secret", "${{ variables.env }}"),
            "${{ variables.env }}"
        );
        assert_eq!(
            mask_string("https://$(acrName).azurecr.io/app"),
            "https://$(acrName).azurecr.io/app"
        );
        assert_eq!(mask_string("0 2 * * *"), "0 2 * * *");
        assert_eq!(mask_string("**/*.csproj"), "**/*.csproj");
        assert_eq!(
            mask_value_for_key("image", "myacr.azurecr.io/api:1.2.3"),
            "myacr.azurecr.io/api:1.2.3"
        );
        assert_eq!(mask_value_for_key("password", ""), "");
        assert_eq!(mask_string("image.tag=1.0"), "image.tag=1.0");
    }

    #[test]
    fn mixed_script_line() {
        assert_eq!(
            mask_string("password=abc123 && token=$(Tok)"),
            "password=<REDACTED> && token=$(Tok)"
        );
    }

    #[test]
    fn secret_container_detection() {
        assert!(is_secret_container_key("secret"));
        assert!(is_secret_container_key("secrets"));
        assert!(!is_secret_container_key("secretRef"));
        assert!(!is_secret_container_key("env"));
    }
}
