//! Typed JWT claim set and registered-claim validation (RFC 7519 §4).

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use crate::{IdentityError, Result};

use super::options::ValidationOptions;

/// Beyond this magnitude (2^53 seconds) a JSON number can no longer hold an
/// integer second exactly, so a crafted far-future `exp` could wrap into a
/// garbage timestamp that defeats the expiry check. Real epoch timestamps are
/// many orders of magnitude inside this bound. Mirrors `go/pkg/jwt`
/// `maxNumericDate`.
const MAX_NUMERIC_DATE: i64 = 1 << 53;

/// The JWT `aud` claim, which may be a single string or an array of strings
/// (RFC 7519 §4.1.3). It always resolves to a list of audiences.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Audience(pub Vec<String>);

impl Audience {
    /// Parses an `aud` value that is either a JSON string or an array of
    /// strings. A JSON `null` yields an empty audience rather than a slice
    /// holding one empty string; a `null` array element is rejected (not a
    /// string per RFC 7519 §4.1.3).
    fn from_value(value: &Value) -> Result<Self> {
        match value {
            Value::Null => Ok(Audience(Vec::new())),
            Value::String(s) => Ok(Audience(vec![s.clone()])),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Value::String(s) => out.push(s.clone()),
                        _ => {
                            return Err(malformed_claim("aud", "array must contain only strings"));
                        }
                    }
                }
                Ok(Audience(out))
            }
            _ => Err(malformed_claim(
                "aud",
                "must be a string or array of strings",
            )),
        }
    }

    /// Reports whether the audience includes `s`.
    pub fn contains(&self, s: &str) -> bool {
        self.0.iter().any(|v| v == s)
    }

    /// Returns the audience values.
    pub fn values(&self) -> &[String] {
        &self.0
    }
}

/// A validated set of JWT claims (RFC 7519 §4).
///
/// The registered claims are exposed as fields; any additional claims are
/// preserved in [`Claims::extra`] and reachable through [`Claims::get`] /
/// [`Claims::get_str`]. Presence of a claim (regardless of value) is queryable
/// with [`Claims::has`].
#[derive(Clone, Debug)]
pub struct Claims {
    /// `iss` — the issuer (RFC 7519 §4.1.1).
    pub issuer: Option<String>,
    /// `sub` — the subject (RFC 7519 §4.1.2).
    pub subject: Option<String>,
    /// `aud` — the audience(s) (RFC 7519 §4.1.3).
    pub audience: Audience,
    /// `exp` — expiry, seconds since the Unix epoch (RFC 7519 §4.1.4).
    pub expiry: Option<i64>,
    /// `nbf` — not-before, seconds since the Unix epoch (RFC 7519 §4.1.5).
    pub not_before: Option<i64>,
    /// `iat` — issued-at, seconds since the Unix epoch (RFC 7519 §4.1.6).
    pub issued_at: Option<i64>,
    /// `jti` — the token identifier (RFC 7519 §4.1.7).
    pub id: Option<String>,
    /// `nonce` — the OIDC nonce (OIDC Core 1.0 §3.1.3.7).
    pub nonce: Option<String>,
    /// `azp` — the authorized party the ID token was issued to
    /// (OIDC Core 1.0 §3.1.3.7).
    pub authorized_party: Option<String>,

    /// Claims not modelled above (e.g. `email`, `scope`, `groups`).
    pub extra: HashMap<String, Value>,

    /// Every top-level claim name present in the payload, so [`Claims::has`]
    /// can report presence for modelled and unmodelled claims alike.
    present: HashSet<String>,

    /// The subset of `present` whose value is meaningful — not JSON `null`, an
    /// empty string, or an empty array/object. `required_claims` enforcement
    /// consults this set so a claim carrying `null`/`""`/`[]`/`{}` does not
    /// silently satisfy a "required" check.
    meaningful: HashSet<String>,
}

/// The registered claim names decoded into named [`Claims`] fields; everything
/// else lands in [`Claims::extra`].
const MODELLED_CLAIMS: &[&str] = &[
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "nonce", "azp",
];

impl Claims {
    /// Builds a typed claim set from a decoded JWS payload object.
    ///
    /// # Errors
    ///
    /// [`IdentityError::MalformedToken`] when the payload is not a JSON object;
    /// [`IdentityError::MalformedClaim`] when a claim has the wrong JSON shape
    /// (e.g. a non-numeric `exp` or a malformed `aud`).
    pub(crate) fn from_value(value: Value) -> Result<Self> {
        let Value::Object(map) = value else {
            return Err(IdentityError::MalformedToken(
                "JWT claims payload is not a JSON object".to_string(),
            ));
        };
        Self::from_map(map)
    }

    /// Builds a typed claim set from an already-decoded JWT payload (a
    /// `serde_json` object), applying the same claim-shape checks as the
    /// signature-verifying path.
    ///
    /// Most callers obtain [`Claims`] from [`crate::validate_token`]; this is
    /// the entry point for enforcing the ID-Token profile
    /// ([`crate::validate_id_token_claims`]) against a claim set that was
    /// decoded elsewhere (e.g. the shared cross-language spec vectors),
    /// with no network or signature step.
    ///
    /// # Errors
    ///
    /// [`IdentityError::MalformedToken`] when `value` is not a JSON object;
    /// [`IdentityError::MalformedClaim`] when a claim has the wrong JSON shape.
    pub fn from_json(value: Value) -> Result<Self> {
        Self::from_value(value)
    }

    fn from_map(map: Map<String, Value>) -> Result<Self> {
        let present: HashSet<String> = map.keys().cloned().collect();
        let meaningful: HashSet<String> = map
            .iter()
            .filter(|(_, v)| is_meaningful_value(v))
            .map(|(k, _)| k.clone())
            .collect();

        let issuer = string_claim(&map, "iss")?;
        let subject = string_claim(&map, "sub")?;
        let audience = match map.get("aud") {
            Some(v) => Audience::from_value(v)?,
            None => Audience::default(),
        };
        let expiry = numeric_date_claim(&map, "exp")?;
        let not_before = numeric_date_claim(&map, "nbf")?;
        let issued_at = numeric_date_claim(&map, "iat")?;
        let id = string_claim(&map, "jti")?;
        let nonce = string_claim(&map, "nonce")?;
        let authorized_party = string_claim(&map, "azp")?;

        let modelled: HashSet<&str> = MODELLED_CLAIMS.iter().copied().collect();
        let extra: HashMap<String, Value> = map
            .into_iter()
            .filter(|(k, _)| !modelled.contains(k.as_str()))
            .collect();

        Ok(Claims {
            issuer,
            subject,
            audience,
            expiry,
            not_before,
            issued_at,
            id,
            nonce,
            authorized_party,
            extra,
            present,
            meaningful,
        })
    }

    /// Reports whether the named claim was present in the token payload,
    /// regardless of whether it is modelled as a field or held in
    /// [`Claims::extra`].
    pub fn has(&self, claim: &str) -> bool {
        self.present.contains(claim)
    }

    /// Reports whether the named claim is present with a *meaningful* value —
    /// not JSON `null`, an empty string, or an empty array/object. This is the
    /// exact presence notion the built-in `required_claims` check (JWT-012)
    /// enforces, exposed so the injectable `require_claims` validator (#603)
    /// shares one definition of "present" and a present-but-null claim (e.g.
    /// `aud: null`, which reconstructs to an empty audience) is not accepted via
    /// lossy typed-field reconstruction.
    pub(crate) fn has_meaningful(&self, claim: &str) -> bool {
        self.meaningful.contains(claim)
    }

    /// Returns the raw JSON value of an unmodelled claim, if present.
    pub fn get(&self, claim: &str) -> Option<&Value> {
        self.extra.get(claim)
    }

    /// Returns the named unmodelled claim decoded as a string, if present and a
    /// JSON string.
    pub fn get_str(&self, claim: &str) -> Option<&str> {
        self.extra.get(claim).and_then(Value::as_str)
    }

    /// Enforces the registered and configured claim rules against `now_unix`
    /// (seconds since the Unix epoch).
    ///
    /// `iat` and `exp` must always be present, and `exp` unexpired (RFC 9068
    /// §2.2, JWT-005, JWT-013, JWT-018); no option relaxes either. The
    /// remaining checks apply only when the matching option is configured.
    ///
    /// # Errors
    ///
    /// [`IdentityError::MissingClaim`] for an absent required claim (`iat`,
    /// `exp`, a required `nbf`, a `required_claims` entry);
    /// [`IdentityError::Expired`] / [`IdentityError::NotYetValid`] for a time
    /// claim outside the skew; [`IdentityError::IssuerMismatch`] /
    /// [`IdentityError::AudienceMismatch`] for an expected value the token does
    /// not carry. A `nonce` is an ID Token rule, never checked here.
    pub(crate) fn validate(&self, opts: &ValidationOptions, now_unix: i64) -> Result<()> {
        let skew = i64::try_from(opts.clock_skew.as_secs()).unwrap_or(i64::MAX);

        // iat MUST be present: RFC 9068 §2.2 makes it REQUIRED in a JWT access
        // token (JWT-002/JWT-013), though RFC 7519 §4.1.6 alone does not.
        if self.issued_at.is_none() {
            return Err(missing_claim("iat"));
        }

        // exp MUST be present (RFC 9068 §2.2, JWT-018) and not expired allowing
        // for clock skew (JWT-005/JWT-011, AC-6, RFC 7519 §4.1.4).
        match self.expiry {
            None => {
                return Err(missing_claim("exp"));
            }
            // AC-6: surface the exp value (and the reference now) so the
            // caller can see how far past expiry the token is.
            Some(exp) if now_unix.saturating_sub(skew) >= exp => {
                return Err(IdentityError::Expired { exp, now: now_unix });
            }
            _ => {}
        }

        // nbf is validated when present; with require_nbf it must also be
        // present (JWT-006, AC-3, RFC 7519 §4.1.5).
        match self.not_before {
            None if opts.require_nbf => {
                return Err(missing_claim("nbf"));
            }
            Some(nbf) if now_unix.saturating_add(skew) < nbf => {
                return Err(IdentityError::NotYetValid { nbf, now: now_unix });
            }
            _ => {}
        }

        // iss exact match when expected (JWT-007, RFC 7519 §4.1.1).
        if let Some(expected) = &opts.expected_issuer
            && self.issuer.as_deref().unwrap_or_default() != expected
        {
            return Err(IdentityError::IssuerMismatch {
                expected: expected.clone(),
                actual: self.issuer.clone(),
            });
        }

        // aud must contain the expected audience (JWT-008, AC-7, RFC 7519
        // §4.1.3). With none expected the recipient identifies with no aud
        // value, so a token that names an audience MUST be rejected (JWT-019,
        // RFC 8725 §3.9). An absent, null, "" or [] aud names none, as in the
        // reference; no option turns the check off.
        let names_audience = self.meaningful.contains("aud");
        let identified = match &opts.expected_audience {
            Some(expected) => self.audience.contains(expected),
            None => !names_audience,
        };
        if !identified {
            // AC-7: list both the expected value and the token's actual
            // audience(s) so the mismatch is diagnosable.
            return Err(IdentityError::AudienceMismatch {
                expected: opts.expected_audience.clone(),
                actual: self.audience.values().to_vec(),
            });
        }

        // Custom required claims must be present with a meaningful (non-null,
        // non-empty) value (JWT-012, RFC 7519 §4.1).
        for claim in &opts.required_claims {
            if !self.meaningful.contains(claim) {
                return Err(missing_claim(claim));
            }
        }

        Ok(())
    }
}

/// The error for an absent required claim.
pub(super) fn missing_claim(claim: &str) -> IdentityError {
    IdentityError::MissingClaim {
        claim: claim.to_string(),
    }
}

/// The error for a claim with the wrong JSON shape or an out-of-range value.
pub(super) fn malformed_claim(claim: &str, reason: &str) -> IdentityError {
    IdentityError::MalformedClaim {
        claim: claim.to_string(),
        reason: reason.to_string(),
    }
}

/// Extracts a string-valued registered claim, erroring on a wrong JSON type.
fn string_claim(map: &Map<String, Value>, name: &str) -> Result<Option<String>> {
    match map.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(malformed_claim(name, "must be a string")),
    }
}

/// Extracts a numeric-date registered claim (seconds since the epoch), erroring
/// on a wrong type or an out-of-range magnitude (RFC 7519 §2).
///
/// A JSON integer is read losslessly via [`Value::as_i64`] first, so a value
/// just above `2^53` is bounded on its exact magnitude rather than after an
/// f64 rounding step that could pull it back under the guard. Fractional
/// NumericDate values (RFC 7519 §2 permits them) fall back to the f64 path.
fn numeric_date_claim(map: &Map<String, Value>, name: &str) -> Result<Option<i64>> {
    let Some(value) = map.get(name) else {
        return Ok(None);
    };
    if let Some(secs) = value.as_i64() {
        if secs.unsigned_abs() > MAX_NUMERIC_DATE as u64 {
            return Err(malformed_claim(name, "numeric date is out of range"));
        }
        return Ok(Some(secs));
    }
    let Some(secs) = value.as_f64() else {
        return Err(malformed_claim(name, "must be a numeric date"));
    };
    if !secs.is_finite() || secs.abs() > MAX_NUMERIC_DATE as f64 {
        return Err(malformed_claim(name, "numeric date is out of range"));
    }
    Ok(Some(secs.trunc() as i64))
}

/// Reports whether a claim value is meaningful for a `required_claims` check —
/// i.e. not JSON `null`, an empty string, or an empty array/object. Numbers and
/// booleans are always meaningful.
fn is_meaningful_value(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const NOW: i64 = 1_700_000_000;

    /// Builds a claim set from a JSON object literal.
    fn claims(value: Value) -> Claims {
        Claims::from_value(value).expect("valid claims object")
    }

    // JWT-002: a token carrying iss/aud/exp/nbf/iat with the expected issuer and
    // audience passes all registered-claim checks.
    #[test]
    fn accepts_valid_registered_claims() {
        let c = claims(serde_json::json!({
            "iss": "https://issuer.example.com",
            "sub": "user-1",
            "aud": "test-client",
            "exp": NOW + 3600,
            "nbf": NOW - 10,
            "iat": NOW - 10,
        }));
        let opts = ValidationOptions::builder()
            .issuer("https://issuer.example.com")
            .audience("test-client")
            .build();
        c.validate(&opts, NOW).expect("valid token passes");
    }

    // JWT-013: a token without iat is rejected.
    #[test]
    fn rejects_missing_iat() {
        let c = claims(serde_json::json!({ "exp": NOW + 3600 }));
        let err = c
            .validate(&ValidationOptions::new(), NOW)
            .expect_err("missing iat rejected");
        assert_eq!(
            err,
            IdentityError::MissingClaim {
                claim: "iat".into()
            }
        );
    }

    // JWT-005: a token whose exp is in the past beyond the skew is expired.
    #[test]
    fn rejects_expired() {
        let c = claims(serde_json::json!({ "exp": NOW - 3600, "iat": NOW - 7200 }));
        let err = c
            .validate(&ValidationOptions::new(), NOW)
            .expect_err("expired rejected");
        assert_eq!(
            err,
            IdentityError::Expired {
                exp: NOW - 3600,
                now: NOW
            }
        );
    }

    // JWT-011: an exp marginally in the past is tolerated within the skew.
    #[test]
    fn tolerates_clock_skew() {
        let c = claims(serde_json::json!({ "exp": NOW - 30, "iat": NOW - 3600 }));
        let opts = ValidationOptions::builder()
            .clock_skew(Duration::from_secs(60))
            .build();
        c.validate(&opts, NOW).expect("within skew passes");
    }

    // JWT-006: a token whose nbf is in the future beyond the skew is not yet
    // valid.
    #[test]
    fn rejects_not_yet_valid() {
        let c = claims(serde_json::json!({
            "exp": NOW + 3600,
            "nbf": NOW + 3600,
            "iat": NOW,
        }));
        let err = c
            .validate(&ValidationOptions::new(), NOW)
            .expect_err("nbf in future rejected");
        assert_eq!(
            err,
            IdentityError::NotYetValid {
                nbf: NOW + 3600,
                now: NOW
            }
        );
    }

    // JWT-007: a token whose iss differs from the expected issuer is rejected.
    #[test]
    fn rejects_wrong_issuer() {
        let c = claims(serde_json::json!({
            "iss": "https://evil.example.com",
            "exp": NOW + 3600,
            "iat": NOW,
        }));
        let opts = ValidationOptions::builder()
            .issuer("https://issuer.example.com")
            .build();
        let err = c.validate(&opts, NOW).expect_err("wrong issuer rejected");
        assert_eq!(
            err,
            IdentityError::IssuerMismatch {
                expected: "https://issuer.example.com".into(),
                actual: Some("https://evil.example.com".into()),
            }
        );

        let absent = claims(serde_json::json!({ "exp": NOW + 3600, "iat": NOW }));
        let err = absent
            .validate(&opts, NOW)
            .expect_err("absent issuer rejected");
        assert_eq!(
            err,
            IdentityError::IssuerMismatch {
                expected: "https://issuer.example.com".into(),
                actual: None,
            }
        );
    }

    // JWT-008: a token whose aud lacks the expected audience is rejected, and an
    // absent aud is likewise rejected when an audience is expected.
    #[test]
    fn rejects_wrong_or_absent_audience() {
        let opts = ValidationOptions::builder().audience("test-client").build();

        let wrong = claims(serde_json::json!({
            "aud": ["other-client"],
            "exp": NOW + 3600,
            "iat": NOW,
        }));
        let err = wrong.validate(&opts, NOW).expect_err("wrong aud rejected");
        assert_eq!(
            err,
            IdentityError::AudienceMismatch {
                expected: Some("test-client".into()),
                actual: vec!["other-client".into()],
            }
        );

        let absent = claims(serde_json::json!({ "exp": NOW + 3600, "iat": NOW }));
        let err = absent
            .validate(&opts, NOW)
            .expect_err("absent aud rejected when expected");
        assert_eq!(
            err,
            IdentityError::AudienceMismatch {
                expected: Some("test-client".into()),
                actual: Vec::new(),
            }
        );
    }

    // JWT-019: with no expected audience, a token whose aud names an audience
    // (a non-empty string or array, [""] included) is rejected (RFC 7519
    // §4.1.3); an absent, null, "" or [] aud names none and passes.
    #[test]
    fn rejects_an_audience_when_none_is_expected() {
        let opts = ValidationOptions::new();
        let rejected = [
            (
                "string",
                serde_json::json!("test-client"),
                vec!["test-client"],
            ),
            ("array", serde_json::json!(["a", "b"]), vec!["a", "b"]),
            ("array of empty string", serde_json::json!([""]), vec![""]),
        ];
        for (label, aud, actual) in rejected {
            let c = claims(serde_json::json!({ "aud": aud, "exp": NOW + 3600, "iat": NOW }));
            let err = c
                .validate(&opts, NOW)
                .expect_err("an audience with none expected is rejected");
            assert_eq!(
                err,
                IdentityError::AudienceMismatch {
                    expected: None,
                    actual: actual.into_iter().map(String::from).collect(),
                },
                "{label}"
            );
        }

        let accepted = [
            ("null", serde_json::json!(null)),
            ("empty string", serde_json::json!("")),
            ("empty array", serde_json::json!([])),
        ];
        for (label, aud) in accepted {
            let c = claims(serde_json::json!({ "aud": aud, "exp": NOW + 3600, "iat": NOW }));
            c.validate(&opts, NOW)
                .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        }
        let absent = claims(serde_json::json!({ "exp": NOW + 3600, "iat": NOW }));
        absent.validate(&opts, NOW).expect("absent aud passes");
    }

    // A nonce is an ID Token rule (`validate_id_token_claims`), not a base
    // option: base validation exposes the claim and never checks it.
    #[test]
    fn base_validation_does_not_check_nonce() {
        let c = claims(serde_json::json!({
            "nonce": "n-123",
            "exp": NOW + 3600,
            "iat": NOW,
        }));
        c.validate(&ValidationOptions::new(), NOW)
            .expect("a token carrying a nonce passes base validation");
        assert_eq!(c.nonce.as_deref(), Some("n-123"));
    }

    // azp belongs to the ID-token profile (OIDC Core 1.0 §3.1.3.7 steps 4-6,
    // `id_token::validate_id_token_claims`), not to base JWT validation: an
    // access token for a resource server may list several audiences and name
    // the client that requested it in `azp`. Base validation checks the
    // expected audience only and leaves azp alone, matching Python and Go.
    #[test]
    fn base_validation_ignores_azp() {
        let opts = ValidationOptions::builder().audience("api").build();
        let cases = [
            (
                "multi-aud access token naming the requesting client",
                serde_json::json!({ "aud": ["api", "https://idp.example/userinfo"], "azp": "spa-client" }),
            ),
            (
                "multi-aud without azp",
                serde_json::json!({ "aud": ["api", "other-api"] }),
            ),
            (
                "single-aud with azp other than the audience",
                serde_json::json!({ "aud": "api", "azp": "spa-client" }),
            ),
        ];
        for (name, mut value) in cases {
            value["exp"] = serde_json::json!(NOW + 3600);
            value["iat"] = serde_json::json!(NOW);
            let expected_azp = value.get("azp").and_then(Value::as_str).map(str::to_owned);
            let c = claims(value);
            c.validate(&opts, NOW)
                .unwrap_or_else(|err| panic!("{name}: base validation rejected azp: {err}"));
            assert_eq!(c.authorized_party, expected_azp, "{name}: azp still parsed");
        }
    }

    // JWT-012: a token missing a claim named in required_claims is rejected,
    // identifying the missing claim.
    #[test]
    fn enforces_custom_required_claims() {
        let c = claims(serde_json::json!({ "exp": NOW + 3600, "iat": NOW }));
        let opts = ValidationOptions::builder()
            .required_claims(["scope"])
            .build();
        let err = c
            .validate(&opts, NOW)
            .expect_err("missing required claim rejected");
        assert_eq!(
            err,
            IdentityError::MissingClaim {
                claim: "scope".into()
            }
        );

        // Present required claim passes.
        let with = claims(serde_json::json!({
            "exp": NOW + 3600,
            "iat": NOW,
            "scope": "openid",
        }));
        with.validate(&opts, NOW).expect("present required claim");
    }

    // aud accepts either a single string or an array of strings (RFC 7519
    // §4.1.3); extra claims land in `extra` and stay queryable.
    #[test]
    fn parses_audience_forms_and_extra_claims() {
        let single = claims(serde_json::json!({ "aud": "a", "iat": NOW, "exp": NOW + 1 }));
        assert_eq!(single.audience.values(), ["a"]);

        let many = claims(serde_json::json!({
            "aud": ["a", "b"],
            "iat": NOW,
            "exp": NOW + 1,
            "email": "user@example.com",
        }));
        assert!(many.audience.contains("b"));
        assert_eq!(many.get_str("email"), Some("user@example.com"));
        assert!(many.has("email") && many.has("aud"));
        assert!(!many.has("groups"));
    }

    // A null aud array element is rejected rather than coerced (RFC 7519 §4.1.3).
    #[test]
    fn rejects_null_audience_element() {
        let err =
            Claims::from_value(serde_json::json!({ "aud": ["a", null] })).expect_err("null aud");
        assert!(
            matches!(&err, IdentityError::MalformedClaim { claim, .. } if claim == "aud"),
            "{err:?}"
        );
    }

    // A far-future exp beyond the safe numeric-date bound is rejected as
    // out-of-range rather than silently wrapping.
    #[test]
    fn rejects_out_of_range_numeric_date() {
        let huge = (MAX_NUMERIC_DATE as f64) * 2.0;
        let err = Claims::from_value(serde_json::json!({ "exp": huge, "iat": NOW }))
            .expect_err("out-of-range exp");
        assert!(
            matches!(&err, IdentityError::MalformedClaim { claim, .. } if claim == "exp"),
            "{err:?}"
        );
    }

    // An integer exp just above 2^53 is bounded on its exact value, not after a
    // lossy f64 round that would pull it back under the guard.
    #[test]
    fn rejects_large_integer_numeric_date_precisely() {
        let just_over = MAX_NUMERIC_DATE + 1;
        let err = Claims::from_value(serde_json::json!({ "exp": just_over, "iat": NOW }))
            .expect_err("out-of-range integer exp");
        assert!(
            matches!(&err, IdentityError::MalformedClaim { claim, .. } if claim == "exp"),
            "{err:?}"
        );
    }

    // RFC 9068 §2.2: exp and iat are REQUIRED in a JWT access token, and no
    // option relaxes either (JWT-013, JWT-018). A present exp is still checked
    // for expiry.
    #[test]
    fn exp_and_iat_required_whatever_the_options() {
        let option_sets = [
            ("default", ValidationOptions::new()),
            (
                "every knob set",
                ValidationOptions::builder()
                    .require_nbf(false)
                    .required_claims(["sub"])
                    .clock_skew(std::time::Duration::from_secs(3600))
                    .build(),
            ),
        ];
        for (label, opts) in option_sets {
            let no_exp = claims(serde_json::json!({ "iat": NOW, "sub": "s" }));
            assert_eq!(
                no_exp.validate(&opts, NOW).expect_err(label),
                IdentityError::MissingClaim {
                    claim: "exp".into()
                },
                "{label}"
            );

            let no_iat = claims(serde_json::json!({ "exp": NOW + 60, "sub": "s" }));
            assert_eq!(
                no_iat.validate(&opts, NOW).expect_err(label),
                IdentityError::MissingClaim {
                    claim: "iat".into()
                },
                "{label}"
            );
        }

        let expired = claims(serde_json::json!({ "exp": NOW - 3600, "iat": NOW - 7200 }));
        assert_eq!(
            expired
                .validate(&ValidationOptions::new(), NOW)
                .expect_err("expired"),
            IdentityError::Expired {
                exp: NOW - 3600,
                now: NOW
            }
        );
    }

    // AC-3: with require_nbf(true), a token lacking nbf is rejected.
    #[test]
    fn require_nbf_true_rejects_missing_nbf() {
        let opts = ValidationOptions::builder().require_nbf(true).build();
        let c = claims(serde_json::json!({ "exp": NOW + 3600, "iat": NOW }));
        let err = c.validate(&opts, NOW).expect_err("missing nbf rejected");
        assert_eq!(
            err,
            IdentityError::MissingClaim {
                claim: "nbf".into()
            }
        );
    }

    // A wrongly typed claim is a malformed claim naming it, not a missing one.
    #[test]
    fn rejects_mistyped_claims() {
        for (name, value) in [
            ("iss", serde_json::json!({ "iss": 7 })),
            ("exp", serde_json::json!({ "exp": "soon" })),
            ("aud", serde_json::json!({ "aud": 7 })),
        ] {
            let err = Claims::from_value(value).expect_err("mistyped claim rejected");
            assert!(
                matches!(&err, IdentityError::MalformedClaim { claim, .. } if claim == name),
                "{name}: {err:?}"
            );
        }
    }

    // Boundaries: a token whose nbf is exactly now is valid (RFC 7519 §4.1.5:
    // not accepted *before* nbf), with no skew configured.
    #[test]
    fn nbf_equal_to_now_is_valid() {
        let c = claims(serde_json::json!({ "exp": NOW + 3600, "nbf": NOW, "iat": NOW }));
        c.validate(&ValidationOptions::new(), NOW)
            .expect("nbf == now is valid");
    }

    // Boundaries: a NumericDate of exactly 2^53, integer or float, is in
    // range; a fractional one is truncated rather than rejected.
    #[test]
    fn numeric_date_bound_is_inclusive_and_fractions_truncate() {
        let at_bound = Claims::from_value(serde_json::json!({ "exp": MAX_NUMERIC_DATE }))
            .expect("integer 2^53 in range");
        assert_eq!(at_bound.expiry, Some(MAX_NUMERIC_DATE));

        let float_bound = Claims::from_value(serde_json::json!({ "exp": MAX_NUMERIC_DATE as f64 }))
            .expect("float 2^53 in range");
        assert_eq!(float_bound.expiry, Some(MAX_NUMERIC_DATE));

        let fractional = Claims::from_value(serde_json::json!({ "iat": 1_700_000_000.75 }))
            .expect("fractional NumericDate accepted");
        assert_eq!(fractional.issued_at, Some(1_700_000_000));
    }

    // A payload that is not a JSON object is a malformed token.
    #[test]
    fn rejects_non_object_payload() {
        let err = Claims::from_value(serde_json::json!(["iss"])).expect_err("array payload");
        assert!(matches!(err, IdentityError::MalformedToken(_)), "{err:?}");
    }

    // Blind: a required claim carrying null or an empty value does not satisfy
    // the presence check.
    #[test]
    fn required_claim_rejects_null_or_empty_value() {
        let opts = ValidationOptions::builder()
            .required_claims(["scope"])
            .build();

        for empty in [
            serde_json::json!(null),
            serde_json::json!(""),
            serde_json::json!([]),
            serde_json::json!({}),
        ] {
            let c = claims(serde_json::json!({
                "exp": NOW + 3600,
                "iat": NOW,
                "scope": empty,
            }));
            let err = c
                .validate(&opts, NOW)
                .expect_err("null/empty required claim rejected");
            assert_eq!(
                err,
                IdentityError::MissingClaim {
                    claim: "scope".into()
                }
            );
        }
    }
}
