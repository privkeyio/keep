// SPDX-FileCopyrightText: © 2026 PrivKey LLC
// SPDX-License-Identifier: MIT
use keep_core::relay::{
    normalize_relay_url, validate_relay_url, validate_relay_url_allow_internal,
    ALLOW_INTERNAL_HOSTS, MAX_RELAYS,
};
use nostr_sdk::prelude::*;
use zeroize::Zeroizing;

pub fn generate_bunker_url(
    pubkey: &PublicKey,
    relay_urls: &[String],
    secret: Option<&str>,
) -> String {
    let mut url = format!("bunker://{}", pubkey.to_hex());

    for (i, relay_url) in relay_urls.iter().enumerate() {
        // Emit the relay unencoded (`relay=wss://...`): it's the de facto
        // convention, and some clients (e.g. Amethyst Desktop) validate with a
        // literal `relay=wss://` substring match and reject a percent-encoded
        // one. The parser accepts both forms.
        let sep = if i == 0 { '?' } else { '&' };
        url.push_str(&format!("{sep}relay={relay_url}"));
    }

    if let Some(s) = secret {
        let sep = if relay_urls.is_empty() { '?' } else { '&' };
        let secret = urlencoding::encode(s);
        url.push_str(&format!("{sep}secret={secret}"));
    }

    url
}

/// `url`, made by [`generate_bunker_url`] with the bunker secret `old`,
/// carrying `new` in its place. That function appends the bunker secret
/// last, after every relay, so only that trailing parameter is replaced and
/// a relay's own query is left alone. A URL that does not end with `old` is
/// returned as it is.
pub fn replace_bunker_secret(url: &str, old: &str, new: &str) -> String {
    let tail = format!("secret={}", urlencoding::encode(old));
    let Some(base) = url.strip_suffix(tail.as_str()) else {
        return url.to_owned();
    };
    // `&` after a relay, or the query's own `?` when there is none.
    let appended =
        base.ends_with('&') || (base.ends_with('?') && url.find('?') == Some(base.len() - 1));
    if !appended {
        return url.to_owned();
    }
    format!("{base}secret={}", urlencoding::encode(new))
}

#[derive(Clone)]
pub struct NostrConnectRequest {
    pub client_pubkey: PublicKey,
    pub relays: Vec<String>,
    pub secret: Zeroizing<String>,
    pub name: Option<String>,
    pub url: Option<String>,
    pub image: Option<String>,
    pub perms: Option<String>,
}

impl std::fmt::Debug for NostrConnectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NostrConnectRequest")
            .field("client_pubkey", &self.client_pubkey)
            .field("relays", &self.relays)
            .field("secret", &"<redacted>")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("image", &self.image)
            .field("perms", &self.perms)
            .finish()
    }
}

const MAX_NOSTRCONNECT_RELAYS: usize = 10;
const MAX_DISPLAY_NAME_LEN: usize = 50;
const MAX_PERMS_LEN: usize = 512;
const MAX_SECRET_LEN: usize = 64;

const MAX_METADATA_URL_LEN: usize = 512;

/// A client's `url` or `image`: https only, without userinfo, and on a host a
/// relay could be on, so the app is never pointed at an internal one.
fn validate_metadata_url(
    value: &str,
    validate: fn(&str) -> Result<(), String>,
) -> Result<String, String> {
    if value.len() > MAX_METADATA_URL_LEN {
        return Err("URL too long".into());
    }
    let parsed = ::url::Url::parse(value).map_err(|e| format!("invalid URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("only https:// URLs are allowed".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("userinfo not allowed".into());
    }
    let host = parsed.host_str().ok_or("missing host")?;
    validate(&format!("wss://{host}"))?;
    let cleaned = parsed.to_string();
    if cleaned.len() > MAX_METADATA_URL_LEN {
        return Err("URL too long".into());
    }
    Ok(cleaned)
}

/// A `nostrconnect://` relay as it is dialed, or `None` when it is unusable.
/// One carrying a control character is refused rather than cleaned, and the
/// default port is dropped, so spellings of one relay compare equal. The
/// normalized form is validated too, since normalizing can lengthen it past
/// the limit the relays are checked against downstream.
fn nostrconnect_relay(value: &str, validate: fn(&str) -> Result<(), String>) -> Option<String> {
    if value.chars().any(char::is_control) || validate(value).is_err() {
        return None;
    }
    let normalized = normalize_relay_url(value);
    ::url::Url::parse(&normalized)
        .ok()
        .map(|url| url.to_string())
        .filter(|relay| validate(relay).is_ok())
}

/// `value` without control, zero-width, bidi or line and paragraph
/// separator characters, which could spoof or break the approval prompt.
fn strip_invisible(value: &str) -> impl Iterator<Item = char> + '_ {
    value.chars().filter(|c| {
        !c.is_control()
            && !matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{061C}'
                    | '\u{FEFF}'
            )
    })
}

fn sanitize_display_name(name: &str) -> String {
    strip_invisible(name).take(MAX_DISPLAY_NAME_LEN).collect()
}

pub fn parse_nostrconnect_uri(uri: &str) -> std::result::Result<NostrConnectRequest, String> {
    if !uri.starts_with("nostrconnect://") {
        return Err("must start with nostrconnect://".into());
    }

    let parsed = ::url::Url::parse(uri).map_err(|e| format!("invalid URL: {e}"))?;

    let pubkey_hex = parsed.host_str().ok_or("missing client pubkey")?;
    if pubkey_hex.len() != 64 || !pubkey_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid client pubkey".into());
    }
    let client_pubkey =
        PublicKey::from_hex(pubkey_hex).map_err(|e| format!("invalid client pubkey: {e}"))?;

    let mut relays = Vec::new();
    let mut secret = None;
    let mut name = None;
    let mut url_param = None;
    let mut image = None;
    let mut perms = None;

    let validate = if ALLOW_INTERNAL_HOSTS {
        validate_relay_url_allow_internal
    } else {
        validate_relay_url
    };

    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "relay" => {
                if relays.len() < MAX_NOSTRCONNECT_RELAYS {
                    if let Some(relay) = nostrconnect_relay(&value, validate) {
                        if !relays.contains(&relay) {
                            relays.push(relay);
                        }
                    }
                }
            }
            "secret" => secret = Some(Zeroizing::new(value.into_owned())),
            "name" => name = Some(sanitize_display_name(&value)),
            "url" => url_param = validate_metadata_url(&value, validate).ok(),
            "image" => image = validate_metadata_url(&value, validate).ok(),
            "perms" => {
                if value.len() <= MAX_PERMS_LEN {
                    perms = Some(strip_invisible(&value).collect());
                } else {
                    return Err("perms parameter too long".into());
                }
            }
            _ => {}
        }
    }

    if relays.is_empty() {
        return Err("at least one relay required".into());
    }

    let secret = secret.ok_or("secret is required")?;
    if secret.is_empty() || secret.chars().count() > MAX_SECRET_LEN {
        return Err(format!("secret must be 1-{MAX_SECRET_LEN} characters"));
    }

    Ok(NostrConnectRequest {
        client_pubkey,
        relays,
        secret,
        name,
        url: url_param,
        image,
        perms,
    })
}

pub fn parse_bunker_url(
    bunker_url: &str,
) -> std::result::Result<(PublicKey, Vec<String>, Option<String>), String> {
    if !bunker_url.starts_with("bunker://") {
        return Err("Invalid bunker URL: must start with bunker://".into());
    }

    let url = ::url::Url::parse(bunker_url).map_err(|e| format!("Invalid URL: {e}"))?;

    let pubkey_hex = url.host_str().ok_or("Missing pubkey in URL")?;
    let pubkey = PublicKey::from_hex(pubkey_hex).map_err(|e| format!("Invalid pubkey: {e}"))?;

    let mut relays = Vec::new();
    let mut secret = None;

    let validate = if ALLOW_INTERNAL_HOSTS {
        validate_relay_url_allow_internal
    } else {
        validate_relay_url
    };

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "relay" => {
                if relays.len() >= MAX_RELAYS {
                    continue;
                }
                validate(&value).map_err(|e| format!("Invalid relay URL '{value}': {e}"))?;
                relays.push(normalize_relay_url(&value));
            }
            "secret" => secret = Some(value.to_string()),
            _ => {}
        }
    }

    if relays.is_empty() {
        return Err("No relay URLs found in bunker URL".into());
    }

    Ok((pubkey, relays, secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_the_secret_keeps_the_rest_of_the_url() {
        let pubkey = Keys::generate().public_key();
        let relays = vec!["wss://a.example/".to_string(), "wss://b.example/".into()];
        let url = generate_bunker_url(&pubkey, &relays, Some("old secret"));
        assert_eq!(
            replace_bunker_secret(&url, "old secret", "new&secret"),
            generate_bunker_url(&pubkey, &relays, Some("new&secret"))
        );
        let bare = generate_bunker_url(&pubkey, &relays, None);
        assert_eq!(replace_bunker_secret(&bare, "old secret", "s"), bare);
    }

    // A relay carrying its own `secret` parameter keeps it: only the bunker
    // secret appended after every relay is replaced.
    #[test]
    fn replacing_the_secret_leaves_a_relays_own_secret() {
        let pubkey = Keys::generate().public_key();
        let relays = vec!["wss://r.example/?secret=relay-token".to_string()];
        let with = generate_bunker_url(&pubkey, &relays, Some("old"));
        assert_eq!(
            replace_bunker_secret(&with, "old", "new"),
            generate_bunker_url(&pubkey, &relays, Some("new"))
        );
        let without = generate_bunker_url(&pubkey, &relays, None);
        assert_eq!(
            replace_bunker_secret(&without, "relay-token", "new"),
            without
        );
        let alone = generate_bunker_url(&pubkey, &[], Some("old"));
        assert_eq!(
            replace_bunker_secret(&alone, "old", "new"),
            generate_bunker_url(&pubkey, &[], Some("new"))
        );
    }

    #[test]
    fn test_bunker_url_roundtrip() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let relays = vec!["wss://relay.damus.io/".to_string()];

        let url = generate_bunker_url(&pubkey, &relays, Some("mysecret"));
        let (parsed_pk, parsed_relays, secret) = parse_bunker_url(&url).unwrap();

        assert_eq!(pubkey, parsed_pk);
        assert_eq!(parsed_relays[0], relays[0]);
        assert_eq!(secret, Some("mysecret".into()));
    }

    #[test]
    fn test_bunker_url_relay_is_unencoded() {
        let keys = Keys::generate();
        let url = generate_bunker_url(
            &keys.public_key(),
            &["wss://bucket.coracle.social".to_string()],
            Some("abcdef0123456789"),
        );
        // Clients that do a literal `relay=wss://` check must find it.
        assert!(url.contains("relay=wss://bucket.coracle.social"));
        assert!(!url.contains("relay=wss%3A"));
    }

    #[test]
    fn test_bunker_url_multiple_relays() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let relays = vec![
            "wss://relay.damus.io/".to_string(),
            "wss://relay.primal.net/".to_string(),
        ];

        let url = generate_bunker_url(&pubkey, &relays, Some("mysecret"));
        let (parsed_pk, parsed_relays, secret) = parse_bunker_url(&url).unwrap();

        assert_eq!(pubkey, parsed_pk);
        assert_eq!(parsed_relays, relays);
        assert_eq!(secret, Some("mysecret".into()));
    }

    #[test]
    fn test_bunker_url_secret_with_special_chars() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let relays = vec!["wss://relay.damus.io/".to_string()];
        let secret = "pass&word=special chars+more";

        let url = generate_bunker_url(&pubkey, &relays, Some(secret));
        assert!(!url.contains("pass&word"));

        let (_, _, parsed_secret) = parse_bunker_url(&url).unwrap();
        assert_eq!(parsed_secret, Some(secret.into()));
    }

    #[test]
    fn test_parse_nostrconnect_basic() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.damus.io&secret=abcdef0123456789&name=My+Client",
            pubkey.to_hex()
        );

        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.client_pubkey, pubkey);
        assert_eq!(req.relays, vec!["wss://relay.damus.io/"]);
        assert_eq!(req.secret.as_str(), "abcdef0123456789");
        assert_eq!(req.name.as_deref(), Some("My Client"));
    }

    #[test]
    fn test_parse_nostrconnect_multiple_relays() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay1.example.com&relay=wss%3A%2F%2Frelay2.example.com&secret=abcdef0123456789",
            pubkey.to_hex()
        );

        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.relays.len(), 2);
        assert_eq!(req.secret.as_str(), "abcdef0123456789");
    }

    #[test]
    fn test_parse_nostrconnect_with_perms() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789&perms=sign_event%3A1%2Cnip44_encrypt",
            pubkey.to_hex()
        );

        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.perms.as_deref(), Some("sign_event:1,nip44_encrypt"));
    }

    #[test]
    fn test_parse_nostrconnect_perms_too_long() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let long_perms = "sign_event:1,".repeat(100);
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789&perms={}",
            pubkey.to_hex(),
            urlencoding::encode(&long_perms),
        );
        assert!(parse_nostrconnect_uri(&uri).is_err());
    }

    #[test]
    fn test_parse_nostrconnect_missing_secret() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com",
            pubkey.to_hex()
        );

        assert!(parse_nostrconnect_uri(&uri).is_err());
    }

    #[test]
    fn test_parse_nostrconnect_missing_relay() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!("nostrconnect://{}?secret=abcdef0123456789", pubkey.to_hex());

        assert!(parse_nostrconnect_uri(&uri).is_err());
    }

    #[test]
    fn test_parse_nostrconnect_wrong_scheme() {
        assert!(parse_nostrconnect_uri("bunker://abc?secret=x").is_err());
        assert!(parse_nostrconnect_uri("https://example.com").is_err());
    }

    #[test]
    fn test_parse_nostrconnect_invalid_pubkey() {
        let uri = "nostrconnect://notahexpubkey?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789";
        assert!(parse_nostrconnect_uri(uri).is_err());
    }

    #[test]
    fn test_parse_nostrconnect_rejects_non_wss_relay() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=ws%3A%2F%2Frelay.example.com&secret=abcdef0123456789",
            pubkey.to_hex()
        );
        let ws_allowed = keep_core::relay::validate_relay_url("ws://relay.example.com").is_ok();
        if ws_allowed {
            assert!(parse_nostrconnect_uri(&uri).is_ok());
        } else {
            assert!(parse_nostrconnect_uri(&uri).is_err());
        }
    }

    #[test]
    fn test_sanitize_display_name() {
        assert_eq!(sanitize_display_name("Good Name"), "Good Name");
        assert_eq!(sanitize_display_name("Has\x00null"), "Hasnull");
        assert_eq!(
            sanitize_display_name(&"x".repeat(100)),
            "x".repeat(MAX_DISPLAY_NAME_LEN)
        );
        assert_eq!(sanitize_display_name("A\u{200B}B"), "AB");
    }

    #[test]
    fn test_parse_nostrconnect_accepts_the_nip46_example_secret() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let secret = "0s8j2djs";
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret={}",
            pubkey.to_hex(),
            secret
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.secret.as_str(), secret);
    }

    #[test]
    fn test_parse_nostrconnect_rejects_an_empty_secret() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let secret = "";
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret={}",
            pubkey.to_hex(),
            secret
        );
        assert!(parse_nostrconnect_uri(&uri).is_err());
    }

    #[test]
    fn test_parse_nostrconnect_secret_exact_max_length() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let secret = "b".repeat(MAX_SECRET_LEN);
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret={}",
            pubkey.to_hex(),
            secret
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.secret.as_str(), secret);
    }

    #[test]
    fn test_parse_nostrconnect_secret_over_max() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let secret = "c".repeat(MAX_SECRET_LEN + 1);
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret={}",
            pubkey.to_hex(),
            secret
        );
        assert!(parse_nostrconnect_uri(&uri).is_err());
    }

    #[test]
    fn test_parse_nostrconnect_relay_limit() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let relays: Vec<String> = (0..15)
            .map(|i| format!("relay=wss%3A%2F%2Frelay{i}.example.com"))
            .collect();
        let uri = format!(
            "nostrconnect://{}?{}&secret=abcdef0123456789",
            pubkey.to_hex(),
            relays.join("&")
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.relays.len(), MAX_NOSTRCONNECT_RELAYS);
    }

    #[test]
    fn test_parse_nostrconnect_joins_one_relay_once() {
        let pubkey = Keys::generate().public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2FR.EXAMPLE.COM&relay=wss%3A%2F%2Fr.example.com%2F&relay=wss%3A%2F%2Fr.example.com%3A443%2F&secret=abcdef0123456789",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.relays, vec!["wss://r.example.com/"]);
    }

    #[test]
    fn test_parse_nostrconnect_drops_a_relay_with_control_chars() {
        let pubkey = Keys::generate().public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Fr.example.com%2F%00x&relay=wss%3A%2F%2Fr.example.com%2Fa%0Ab&relay=wss%3A%2F%2Fok.example.com&secret=abcdef0123456789",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.relays, vec!["wss://ok.example.com/"]);
    }

    #[test]
    fn test_parse_nostrconnect_keeps_a_relay_query_last() {
        let pubkey = Keys::generate().public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Fr.example.com%3Fauth%3D1&secret=abcdef0123456789",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.relays, vec!["wss://r.example.com/?auth=1"]);
    }

    #[test]
    fn test_parse_nostrconnect_drops_a_relay_normalizing_lengthens_past_the_limit() {
        let pubkey = Keys::generate().public_key();
        let long = format!("wss://r.example.com?x={}", "a".repeat(234));
        assert_eq!(long.len(), keep_core::relay::MAX_RELAY_URL_LENGTH);
        assert!(validate_relay_url(&long).is_ok());
        let uri = format!(
            "nostrconnect://{}?relay={}&relay=wss%3A%2F%2Fok.example.com&secret=abcdef0123456789",
            pubkey.to_hex(),
            urlencoding::encode(&long)
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.relays, vec!["wss://ok.example.com/"]);
        assert!(req.relays.iter().all(|r| validate_relay_url(r).is_ok()));
    }

    #[test]
    fn test_nostrconnect_request_debug_hides_the_secret() {
        let pubkey = Keys::generate().public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Fr.example.com&secret=abcdef0123456789",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert!(!format!("{req:?}").contains("abcdef0123456789"));
    }

    #[test]
    fn test_parse_nostrconnect_rejects_http_url() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789&url=http%3A%2F%2Fexample.com",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert!(req.url.is_none());
    }

    #[test]
    fn test_parse_nostrconnect_accepts_https_url() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789&url=https%3A%2F%2Fexample.com",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.url.as_deref(), Some("https://example.com/"));
    }

    #[test]
    fn test_parse_nostrconnect_rejects_http_image() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789&image=http%3A%2F%2Fexample.com%2Fimg.png",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert!(req.image.is_none());
    }

    #[test]
    fn test_parse_nostrconnect_ignores_unknown_params() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789&foo=bar&baz=qux",
            pubkey.to_hex()
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.secret.as_str(), "abcdef0123456789");
    }

    #[test]
    fn test_parse_nostrconnect_pubkey_wrong_length() {
        let uri =
            "nostrconnect://abcdef1234?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789";
        let err = parse_nostrconnect_uri(uri).unwrap_err();
        assert!(err.contains("invalid client pubkey"));
    }

    #[test]
    fn test_parse_nostrconnect_pubkey_right_length_but_invalid() {
        let fake_pubkey = "g".repeat(64);
        let uri = format!(
            "nostrconnect://{fake_pubkey}?relay=wss%3A%2F%2Frelay.example.com&secret=abcdef0123456789"
        );
        let err = parse_nostrconnect_uri(&uri).unwrap_err();
        assert!(err.contains("invalid client pubkey"));
    }

    #[test]
    fn test_parse_nostrconnect_empty_uri() {
        assert!(parse_nostrconnect_uri("").is_err());
    }

    #[test]
    fn test_parse_nostrconnect_scheme_only() {
        assert!(parse_nostrconnect_uri("nostrconnect://").is_err());
    }

    #[test]
    fn test_bunker_url_no_secret() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let relays = vec!["wss://relay.damus.io/".to_string()];

        let url = generate_bunker_url(&pubkey, &relays, None);
        assert!(!url.contains("secret="));

        let (parsed_pk, _, secret) = parse_bunker_url(&url).unwrap();
        assert_eq!(pubkey, parsed_pk);
        assert!(secret.is_none());
    }

    #[test]
    fn test_bunker_url_no_relays() {
        let keys = Keys::generate();
        let pubkey = keys.public_key();
        let url = generate_bunker_url(&pubkey, &[], Some("mysecret"));
        assert!(url.contains("?secret="));
        assert!(!url.contains("relay="));
    }

    #[test]
    fn test_parse_bunker_url_percent_encoded_relays() {
        let url = "bunker://bc52210b20d3fb89326463a3518674c7edde65794a7765c7f3a9119b20bfc6de?relay=wss%3A%2F%2Frelay.damus.io&relay=wss%3A%2F%2Frelay.nsec.app";
        let (pubkey, relays, secret) = parse_bunker_url(url).unwrap();
        assert_eq!(
            pubkey.to_hex(),
            "bc52210b20d3fb89326463a3518674c7edde65794a7765c7f3a9119b20bfc6de"
        );
        assert_eq!(relays.len(), 2);
        assert_eq!(relays[0], "wss://relay.damus.io/");
        assert_eq!(relays[1], "wss://relay.nsec.app/");
        assert!(secret.is_none());
    }

    #[test]
    fn test_parse_bunker_url_unencoded_relays() {
        let url = "bunker://bc52210b20d3fb89326463a3518674c7edde65794a7765c7f3a9119b20bfc6de?relay=wss://relay.damus.io&relay=wss://relay.nsec.app";
        let (_, relays, _) = parse_bunker_url(url).unwrap();
        assert_eq!(relays.len(), 2);
        assert_eq!(relays[0], "wss://relay.damus.io/");
        assert_eq!(relays[1], "wss://relay.nsec.app/");
    }

    #[test]
    fn test_parse_bunker_url_rejects_ws_relay() {
        let keys = Keys::generate();
        let url = format!(
            "bunker://{}?relay=ws%3A%2F%2Frelay.example.com",
            keys.public_key().to_hex()
        );
        let ws_allowed = keep_core::relay::validate_relay_url("ws://relay.example.com").is_ok();
        if ws_allowed {
            assert!(parse_bunker_url(&url).is_ok());
        } else {
            let err = parse_bunker_url(&url).unwrap_err();
            assert!(err.contains("Must use wss://"));
        }
    }

    #[test]
    fn test_parse_bunker_url_rejects_no_relays() {
        let keys = Keys::generate();
        let url = format!("bunker://{}?secret=abc123", keys.public_key().to_hex());
        let err = parse_bunker_url(&url).unwrap_err();
        assert!(err.contains("No relay URLs found"));
    }

    #[test]
    fn test_sanitize_display_name_bidi_override() {
        let name = "Admin\u{202E}nimda";
        let sanitized = sanitize_display_name(name);
        assert!(!sanitized.contains('\u{202E}'));
        assert_eq!(sanitized, "Adminnimda");
    }

    #[test]
    fn test_sanitize_display_name_empty() {
        assert_eq!(sanitize_display_name(""), "");
    }

    #[test]
    fn test_sanitize_display_name_all_control() {
        assert_eq!(sanitize_display_name("\x00\x01\x02"), "");
    }

    #[test]
    fn test_validate_metadata_url_javascript() {
        assert!(validate_metadata_url("javascript:alert(1)", validate_relay_url).is_err());
    }

    #[test]
    fn test_validate_metadata_url_data() {
        assert!(validate_metadata_url("data:text/html,<h1>X</h1>", validate_relay_url).is_err());
    }

    #[test]
    fn test_validate_metadata_url_ftp() {
        assert!(validate_metadata_url("ftp://example.com/file", validate_relay_url).is_err());
    }

    #[test]
    fn test_validate_metadata_url_refuses_userinfo_internal_hosts_and_long_urls() {
        for refused in [
            "https://user@example.com/",
            "https://user:pass@example.com/",
            "https://localhost/icon.png",
            "https://127.0.0.1/icon.png",
            "https://10.0.0.5/icon.png",
            "https://192.168.1.1/icon.png",
            "https://[::1]/icon.png",
            "https://printer.local/icon.png",
            "https://intranet/icon.png",
        ] {
            assert!(
                validate_metadata_url(refused, validate_relay_url).is_err(),
                "{refused}"
            );
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_METADATA_URL_LEN));
        assert!(validate_metadata_url(&long, validate_relay_url).is_err());
        let fits = format!("https://example.com/{}", "a".repeat(400));
        assert!(validate_metadata_url(&fits, validate_relay_url).is_ok());
    }

    #[test]
    fn test_parse_nostrconnect_strips_invisible_characters() {
        let uri = format!(
            "nostrconnect://{}?relay=wss%3A%2F%2Fr.example.com&secret=abcdef0123456789&name={}&perms={}",
            Keys::generate().public_key().to_hex(),
            urlencoding::encode("Ad\u{2028}m\u{2029}i\u{061C}n\u{202E}"),
            urlencoding::encode("sign_event\u{200B},nip44_\u{202E}encrypt\u{0007}\u{2029}")
        );
        let req = parse_nostrconnect_uri(&uri).unwrap();
        assert_eq!(req.name.as_deref(), Some("Admin"));
        assert_eq!(req.perms.as_deref(), Some("sign_event,nip44_encrypt"));
    }

    #[test]
    fn test_validate_metadata_url_valid_https() {
        let result = validate_metadata_url("https://example.com/image.png", validate_relay_url);
        assert!(result.is_ok());
    }
}
