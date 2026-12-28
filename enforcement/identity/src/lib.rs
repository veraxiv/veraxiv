//! Workload identity authority. Parsing alone never authenticates; the verifier
//! checks original JOSE bytes and the PostgreSQL store resolves enrollment and
//! commits durable replay/audit before constructing an opaque identity context.
//! Authentication is an identity fact, never an execution permission.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::Value;
use std::{collections::HashSet, fmt};

pub mod store;
mod continuity_transaction;
pub use veraxiv_continuity_client as continuity;
pub mod verification;
pub mod human_admin;
pub mod connection_administration;
mod channel_reviewer_administration;
#[cfg(test)]
mod channel_binding_auth_tests;
pub mod console_root_client;
mod console_access;
mod membership_invitation;
mod console_ownership;
mod runtime_configuration;
pub mod fleet_installation;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Encoding,
    Limit,
    Json,
    Header,
    Claims,
    Time,
    Clock,
    Signature,
    Trust,
    Storage,
    /// COMMIT was sent but its outcome was not acknowledged.
    CommitOutcomeUnknown,
    UnsupportedVersion,
    Unauthorized,
    Forbidden,
    NotFound,
    Conflict,
    Revoked,
    Replay,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
type Result<T> = std::result::Result<T, Error>;

/// Extracts one strictly framed bearer assertion from all Authorization header
/// values. The HTTP host must pass every occurrence, before header coalescing.
/// This only validates transport framing; it does not authenticate the token.
pub fn bearer_assertion<'a>(headers: &[&'a str]) -> Result<&'a str> {
    let [header] = headers else {
        return Err(Error::Header);
    };
    let (scheme, token) = header.split_once(' ').ok_or(Error::Header)?;
    if !scheme.eq_ignore_ascii_case("Bearer")
        || token.is_empty()
        || token.len() > 16_384
        || !token
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return Err(Error::Header);
    }
    Ok(token)
}

/// Server-owned policy, never populated from request claims.
pub struct Profile {
    issuer: String,
    audience: String,
    authorized_party: String,
    token_type: String,
    run_claim: String,
    maximum_lifetime: u64,
    future_skew: u64,
    clock_tolerance: u64,
}
impl Profile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        issuer: String,
        audience: String,
        authorized_party: String,
        token_type: String,
        run_claim: String,
        maximum_lifetime: u64,
        future_skew: u64,
        clock_tolerance: u64,
    ) -> Result<Self> {
        let reserved = ["iss", "sub", "aud", "azp", "iat", "exp", "nbf", "jti"];
        if [
            &issuer,
            &audience,
            &authorized_party,
            &token_type,
            &run_claim,
        ]
        .iter()
        .any(|s| s.is_empty() || s.len() > 2048)
            || reserved.contains(&run_claim.as_str())
            || maximum_lifetime == 0
            || maximum_lifetime > 9_007_199_254_740_991
            || future_skew > 9_007_199_254_740_991
            || clock_tolerance > 9_007_199_254_740_991
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            issuer,
            audience,
            authorized_party,
            token_type,
            run_claim,
            maximum_lifetime,
            future_skew,
            clock_tolerance,
        })
    }
}

/// Explicitly unverified claims. This type cannot represent permissions or an
/// authenticated tenant; raw signed fields remain claims until registry lookup.
pub struct ParsedAssertion {
    signing_input: Vec<u8>,
    signature: Vec<u8>,
    key_id: String,
    claims: Value,
}
impl ParsedAssertion {
    pub fn signing_input(&self) -> &[u8] {
        &self.signing_input
    }
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn unverified_claims(&self) -> &Value {
        &self.claims
    }
}

fn segment(encoded: &str, maximum: usize) -> Result<Vec<u8>> {
    if encoded.is_empty() || encoded.len() > maximum.div_ceil(3) * 4 {
        return Err(Error::Limit);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| Error::Encoding)?;
    if bytes.len() > maximum {
        return Err(Error::Limit);
    }
    if URL_SAFE_NO_PAD.encode(&bytes) != encoded {
        return Err(Error::Encoding);
    }
    Ok(bytes)
}
fn object(bytes: &[u8]) -> Result<Value> {
    let value = veraxiv_crypto::parse(bytes).map_err(|_| Error::Json)?;
    if !value.is_object() {
        return Err(Error::Json);
    }
    Ok(value)
}
fn text<'a>(value: &'a Value, name: &str, maximum: usize) -> Result<&'a str> {
    value[name]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= maximum)
        .ok_or(Error::Claims)
}
fn date(value: &Value, name: &str) -> Result<u64> {
    value[name]
        .as_u64()
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or(Error::Claims)
}
// An issuer-owned JOSE selector is not an application/principal identifier.
// Preserve bounded exact bytes for the pinned map; never normalize or fetch it.
fn jose_key_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}
// Configured human issuers may generate URL-safe session IDs with a leading
// hyphen/underscore. This is not the application/workload identifier grammar.
fn human_session_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && (s.as_bytes()[0].is_ascii_alphanumeric() || b"-_".contains(&s.as_bytes()[0]))
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}

/// Parses the original compact signing bytes and checks the configured claim
/// profile. Success is NOT authentication; even a forged signature can parse.
/// `now` and uncertainty must come from the trusted host clock, not the caller.
pub fn parse_assertion(
    token: &str,
    profile: &Profile,
    now: u64,
    clock_uncertainty: u64,
) -> Result<ParsedAssertion> {
    parse_assertion_with_session_policy(token, profile, now, clock_uncertainty, false)
}

pub(crate) fn parse_human_session_assertion(
    token: &str,
    profile: &Profile,
    now: u64,
    clock_uncertainty: u64,
) -> Result<ParsedAssertion> {
    parse_assertion_with_session_policy(token, profile, now, clock_uncertainty, true)
}

fn parse_assertion_with_session_policy(
    token: &str,
    profile: &Profile,
    now: u64,
    clock_uncertainty: u64,
    human_session: bool,
) -> Result<ParsedAssertion> {
    if clock_uncertainty > profile.clock_tolerance || now > 9_007_199_254_740_991 {
        return Err(Error::Clock);
    }
    if token.len() > 16_384 {
        return Err(Error::Limit);
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Encoding);
    }
    let header = object(&segment(parts[0], 2048)?)?;
    let allowed = ["alg", "kid", "typ"];
    if header
        .as_object()
        .unwrap()
        .keys()
        .any(|k| !allowed.contains(&k.as_str()))
        || header["alg"] != "RS256"
        || header["typ"] != profile.token_type
    {
        return Err(Error::Header);
    }
    let key_id = text(&header, "kid", 128)?.to_owned();
    if !jose_key_id(&key_id) {
        return Err(Error::Header);
    }
    let claims = object(&segment(parts[1], 8192)?)?;
    let signature = segment(parts[2], 1024)?;
    if signature.len() < 256 {
        return Err(Error::Encoding);
    }
    if text(&claims, "iss", 2048)? != profile.issuer {
        return Err(Error::Claims);
    }
    text(&claims, "sub", 2048)?;
    let run = text(&claims, &profile.run_claim, 128)?;
    let valid_run = if human_session {
        human_session_identifier(run)
    } else {
        identifier(run)
    };
    if !valid_run {
        return Err(Error::Claims);
    }
    if !identifier(text(&claims, "jti", 128)?) {
        return Err(Error::Claims);
    }
    let audiences: Vec<&str> = match &claims["aud"] {
        Value::String(s) if !s.is_empty() && s.len() <= 2048 => vec![s],
        Value::Array(items) if !items.is_empty() && items.len() <= 16 => items
            .iter()
            .map(|v| {
                v.as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 2048)
                    .ok_or(Error::Claims)
            })
            .collect::<Result<_>>()?,
        _ => return Err(Error::Claims),
    };
    if !audiences.contains(&profile.audience.as_str())
        || audiences.iter().copied().collect::<HashSet<_>>().len() != audiences.len()
        || (audiences.len() > 1 || claims.get("azp").is_some())
            && text(&claims, "azp", 2048)? != profile.authorized_party
    {
        return Err(Error::Claims);
    }
    let issued = date(&claims, "iat")?;
    let expires = date(&claims, "exp")?;
    if issued >= expires
        || expires - issued > profile.maximum_lifetime
        || now >= expires
        || issued > now.saturating_add(profile.future_skew)
    {
        return Err(Error::Time);
    }
    if claims.get("nbf").is_some() {
        let not_before = date(&claims, "nbf")?;
        if not_before >= expires || not_before > now {
            return Err(Error::Time);
        }
    }
    Ok(ParsedAssertion {
        signing_input: format!("{}.{}", parts[0], parts[1]).into_bytes(),
        signature,
        key_id,
        claims,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn profile() -> Profile {
        Profile::new(
            "https://issuer.example".into(),
            "workload".into(),
            "client".into(),
            "JWT".into(),
            "run".into(),
            60,
            2,
            1,
        )
        .unwrap()
    }
    fn token(header: &str, claims: &str) -> String {
        // Deliberately NOT a signature fixture. Parser success cannot authenticate.
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims),
            URL_SAFE_NO_PAD.encode([0u8; 256])
        )
    }
    const HEADER: &str = r#"{"alg":"RS256","kid":"key-1","typ":"JWT"}"#;
    const CLAIMS: &str = r#"{"iss":"https://issuer.example","sub":"host","aud":"workload","iat":100,"exp":150,"jti":"nonce-1","run":"run-1"}"#;
    fn rejected(header: &str, claims: &str, now: u64) {
        assert!(parse_assertion(&token(header, claims), &profile(), now, 0).is_err());
    }
    #[test]
    fn preserves_original_signing_bytes_without_authenticating() {
        let raw = token(HEADER, CLAIMS);
        let parsed = parse_assertion(&raw, &profile(), 110, 0).unwrap();
        assert_eq!(
            parsed.signing_input(),
            raw.rsplit_once('.').unwrap().0.as_bytes()
        );
        assert_eq!(parsed.signature(), &[0u8; 256]);
        assert_eq!(parsed.key_id(), "key-1");
    }
    #[test]
    fn rejects_algorithm_confusion_and_caller_key_sources() {
        for header in [
            HEADER.replace("RS256", "none"),
            HEADER.replace("RS256", "HS256"),
            HEADER.replace("JWT", "at+jwt"),
            HEADER.replace("}", r#", "jku":"https://attacker.example"}"#),
            HEADER.replace("}", r#", "crit":[]}"#),
        ] {
            rejected(&header, CLAIMS, 110);
        }
    }
    #[test]
    fn rejects_duplicate_escaped_keys_and_unsafe_dates() {
        rejected(
            HEADER,
            &CLAIMS.replace("\"exp\":150", r#""exp":150,"\u0065xp":200"#),
            110,
        );
        rejected(&HEADER.replace("}", r#", "alg":"RS256"}"#), CLAIMS, 110);
        for number in ["9007199254740992", "150.5", "-1", "\"150\""] {
            rejected(HEADER, &CLAIMS.replace("150", number), 110);
        }
    }
    #[test]
    fn issuer_audience_and_authorized_party_are_exact() {
        rejected(
            HEADER,
            &CLAIMS.replace("https://issuer.example", "https://issuer.example/"),
            110,
        );
        rejected(HEADER, &CLAIMS.replace("workload", "human"), 110);
        let multi = CLAIMS.replace("\"aud\":\"workload\"", r#""aud":["workload","other"]"#);
        rejected(HEADER, &multi, 110);
        let authorized = multi.replace("}", r#", "azp":"client"}"#);
        assert!(parse_assertion(&token(HEADER, &authorized), &profile(), 110, 0).is_ok());
        rejected(HEADER, &authorized.replace("client", "intruder"), 110);
        rejected(
            HEADER,
            &CLAIMS.replace("\"aud\":\"workload\"", r#""aud":["workload","workload"]"#),
            110,
        );
    }
    #[test]
    fn expiration_has_no_grace_and_future_time_is_bounded() {
        rejected(HEADER, CLAIMS, 150);
        rejected(HEADER, CLAIMS, 97);
        rejected(HEADER, &CLAIMS.replace("150", "161"), 110);
        rejected(HEADER, &CLAIMS.replace("}", ",\"nbf\":111}"), 110);
        assert!(parse_assertion(&token(HEADER, CLAIMS), &profile(), 149, 0).is_ok());
        assert!(parse_assertion(&token(HEADER, CLAIMS), &profile(), 110, 2).is_err());
    }
    #[test]
    fn replay_identifier_and_required_run_are_bounded() {
        for id in ["", "bad nonce", "_leading", "nonasciié"] {
            rejected(HEADER, &CLAIMS.replace("nonce-1", id), 110);
        }
        rejected(HEADER, &CLAIMS.replace(",\"run\":\"run-1\"", ""), 110);
        rejected(HEADER, &CLAIMS.replace("nonce-1", &"a".repeat(129)), 110);
    }
    #[test]
    fn compact_encoding_and_byte_limits_reject() {
        let raw = token(HEADER, CLAIMS);
        for malformed in [
            format!("{raw}.extra"),
            raw.replace('.', "=."),
            ".x.y".into(),
            "a".repeat(16385),
        ] {
            assert!(parse_assertion(&malformed, &profile(), 110, 0).is_err());
        }
        rejected(HEADER, &CLAIMS.replace("host", &"a".repeat(8192)), 110);
        rejected(&HEADER.replace("key-1", &"a".repeat(2048)), CLAIMS, 110);
    }
    #[test]
    fn configuration_cannot_alias_security_claims_or_omit_lifetime() {
        for (run, lifetime) in [("exp", 60), ("run", 0)] {
            assert!(
                Profile::new(
                    "issuer".into(),
                    "audience".into(),
                    "client".into(),
                    "JWT".into(),
                    run.into(),
                    lifetime,
                    0,
                    0
                )
                .is_err()
            );
        }
    }

    #[test]
    fn bearer_transport_rejects_ambiguous_or_alternate_credentials() {
        for headers in [vec![], vec!["Bearer a.b.c", "Bearer d.e.f"]] {
            assert!(bearer_assertion(&headers).is_err());
        }
        for header in [
            "Basic a.b.c",
            "Bearer",
            "Bearer ",
            "Bearer  a.b.c",
            " Bearer a.b.c",
            "Bearer\ta.b.c",
            "Bearer a.b.c, Bearer d.e.f",
            "Bearer a.b.c\r\nX: injected",
            "Bearer a.b.c=",
            "Bearer é.b.c",
        ] {
            assert!(bearer_assertion(&[header]).is_err());
        }
        assert_eq!(bearer_assertion(&["bEaReR a.b.c"]).unwrap(), "a.b.c");
        assert!(bearer_assertion(&[&format!("Bearer {}", "a".repeat(16385))]).is_err());
    }

    #[test]
    fn external_run_identifier_rejects_non_identifier_claims() {
        for run in ["", "bad run", "_leading", "é", "run/other"] {
            rejected(HEADER, &CLAIMS.replace("run-1", run), 110);
        }
    }

    #[test]
    fn clock_policy_rejects_unrepresentable_bounds() {
        for (skew, tolerance) in [(u64::MAX, 0), (0, u64::MAX)] {
            assert!(
                Profile::new(
                    "issuer".into(),
                    "audience".into(),
                    "client".into(),
                    "JWT".into(),
                    "run".into(),
                    60,
                    skew,
                    tolerance
                )
                .is_err()
            );
        }
    }
}

pub mod billing_account;

pub mod billing_portal;

pub mod billing_checkout;
mod billing_checkout_read;
mod billing_checkout_binding;

pub mod billing_checkout_resolution;

#[cfg(test)]
mod jose_key_id_tests;

#[cfg(test)]
mod community_grant_auth_tests;
