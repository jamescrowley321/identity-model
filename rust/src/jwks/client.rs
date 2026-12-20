//! Async JWKS client: fetch, cache, and resolve JSON Web Keys by `kid`.

use std::time::Duration;

use reqwest::Client as HttpClient;
use reqwest::header::ACCEPT;

use crate::{IdentityError, Result};

use super::cache::Cache;
use super::key::{JsonWebKey, JsonWebKeySet, check_declared_alg};

/// Default lifetime of a cached JWK Set.
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// Default per-request timeout so a hung server cannot block indefinitely.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Default minimum interval between automatic forced refreshes for a given
/// `jwks_uri`. Because `kid` is taken from an untrusted token header, an
/// attacker presenting tokens with random `kid` values would otherwise drive an
/// unbounded number of outbound JWKS fetches (request amplification / DoS).
/// Within the cooldown a `kid` miss returns [`IdentityError::KeyNotFound`]
/// without re-fetching. Mirrors `go/pkg/jwks` `defaultRefreshCooldown`.
const DEFAULT_REFRESH_COOLDOWN: Duration = Duration::from_secs(5);

/// Caps the JWKS response read into memory. A key set is a small JSON object;
/// this guards against a provider streaming an unbounded body
/// (memory-exhaustion DoS).
const MAX_BODY_BYTES: usize = 1 << 20; // 1 MiB

/// Default maximum number of distinct `jwks_uri` entries the cache retains. The
/// cache is keyed by `jwks_uri`; without a bound it grows one entry per distinct
/// URI forever, so a multi-tenant gateway or attacker-steered resolution could
/// accumulate entries until the process exhausts memory (unbounded-growth DoS).
/// 64 covers any realistic multi-IdP deployment while keeping worst-case memory
/// bounded. Mirrors the Python reference's `DEFAULT_MAX_CACHE_ENTRIES`.
const DEFAULT_MAX_CACHE_ENTRIES: usize = 64;

/// Environment variable overriding [`DEFAULT_MAX_CACHE_ENTRIES`]. A value of `0`
/// disables the bound (explicit unbounded escape hatch); garbage falls back to
/// the default.
const MAX_CACHE_ENTRIES_ENV: &str = "JWKS_CACHE_MAX_ENTRIES";

/// An async client that fetches, validates, caches, and resolves JSON Web Keys.
///
/// Construct one with [`JwksClient::new`] for the defaults (24h cache TTL, 30s
/// request timeout, HTTPS-only URIs) or [`JwksClient::builder`] to customise
/// them. A single client should be reused across calls so its cache and the
/// underlying connection pool are shared.
///
/// ```no_run
/// # async fn run() -> rs_identity_model::Result<()> {
/// use rs_identity_model::JwksClient;
///
/// let client = JwksClient::new();
/// let key_set = client.fetch("https://accounts.example.com/jwks").await?;
/// let key = key_set.resolve_key("rsa-sig-key")?;
/// println!("alg = {}", key.alg);
/// # Ok(())
/// # }
/// ```
pub struct JwksClient {
    http: HttpClient,
    cache: Cache,
    cache_ttl: Duration,
    timeout: Duration,
    allow_http: bool,
    refresh_cooldown: Duration,
}

impl JwksClient {
    /// Returns a client with the default configuration.
    pub fn new() -> Self {
        Self::builder().build()
    }

    /// Returns a builder for customising the client's cache TTL, request
    /// timeout, HTTP client, and HTTPS enforcement.
    pub fn builder() -> JwksClientBuilder {
        JwksClientBuilder::new()
    }

    /// Fetches, validates, and caches the JWK Set at `jwks_uri` (JWKS-001).
    ///
    /// A fresh cache entry is served without any HTTP request (JWKS-005); the
    /// entry is refreshed once its TTL elapses. The URI scheme must be `https`
    /// unless [`JwksClientBuilder::allow_http`] was set.
    ///
    /// # Errors
    ///
    /// - [`IdentityError::Validation`] — an empty or non-HTTPS `jwks_uri`, or a
    ///   key set with no usable key (JWKS-007). Individual unusable keys are
    ///   skipped (JWKS-008).
    /// - [`IdentityError::Http`] — a transport failure or a non-2xx response.
    /// - [`IdentityError::Deserialization`] — a body that is not a valid JWK Set
    ///   (JWKS-007).
    pub async fn fetch(&self, jwks_uri: &str) -> Result<JsonWebKeySet> {
        let uri = jwks_uri.trim().to_string();
        if uri.is_empty() {
            return Err(IdentityError::Validation("jwks_uri is empty".to_string()));
        }

        // JWKS-005: a fresh cache entry is served without any HTTP request.
        if let Some(key_set) = self.cache.get(&uri).await {
            return Ok(key_set);
        }

        // Require an https URI unless http was explicitly allowed (for local
        // development / integration against non-TLS providers). URL schemes are
        // case-insensitive (RFC 3986 §3.1), so compare on a lowercased copy.
        let scheme = uri.to_ascii_lowercase();
        let is_https = scheme.starts_with("https://");
        let scheme_ok = is_https || (self.allow_http && scheme.starts_with("http://"));
        if !scheme_ok {
            return Err(IdentityError::Validation(format!(
                "jwks_uri {uri:?} must use https (enable allow_http for development)"
            )));
        }

        // Single-flight: concurrent misses for the same `jwks_uri` collapse to a
        // single outbound fetch instead of each firing its own (mirrors the Go
        // reference's `singleflight`). The first caller holds the per-URI gate
        // while it fetches and populates the cache; waiters then re-check under
        // the gate and observe the populated entry rather than re-fetching. On a
        // fetch error the gate is released without a cache write, so a waiter
        // retries rather than sharing a transient failure — no worse than the
        // pre-single-flight behaviour and safer than caching an error.
        // `flight` is an RAII guard: it releases the per-URI gate from the
        // in-flight map when it drops, including if this future is cancelled at
        // any `await` below. `flight` is declared before `_flight` so it outlives
        // the lock guard and releases the gate last.
        let flight = self.cache.flight_gate(&uri);
        let _flight = flight.gate().lock().await;
        // Re-check under the flight: a concurrent winner may have populated
        // the cache while we waited on the gate.
        if let Some(key_set) = self.cache.get(&uri).await {
            return Ok(key_set);
        }
        let key_set = self.fetch_and_parse(&uri).await?;
        self.cache
            .put(uri.clone(), key_set.clone(), self.cache_ttl)
            .await;
        Ok(key_set)
    }

    /// Invalidates the cached set for `jwks_uri` and re-fetches it from the
    /// provider (JWKS-006), returning the fresh set. Callers invoke it after a
    /// signature verification failure that may indicate key rotation.
    ///
    /// An explicit `force_refresh` is never throttled, but it starts the
    /// cooldown window that gates subsequent automatic refreshes in
    /// [`JwksClient::resolve_key`].
    ///
    /// # Errors
    ///
    /// Propagates the errors of [`JwksClient::fetch`].
    pub async fn force_refresh(&self, jwks_uri: &str) -> Result<JsonWebKeySet> {
        let uri = jwks_uri.trim().to_string();
        self.cache.invalidate(&uri).await;
        let key_set = self.fetch(&uri).await?;
        self.cache.mark_refresh(&uri).await;
        Ok(key_set)
    }

    /// Resolves the key with `kid` at `jwks_uri`, forcing one refresh and
    /// retrying on a miss before erroring (JWKS-003/004). Returns a key
    /// whatever its `use`; to pick a key that verifies a signature, use
    /// [`JwksClient::resolve_signing_key`].
    ///
    /// This handles key rotation: a token signed with a freshly published key
    /// whose `kid` is not yet cached triggers a re-fetch. To resolve against an
    /// already-fetched set without a network round-trip, use
    /// [`JsonWebKeySet::resolve_key`].
    ///
    /// The automatic refresh is rate-limited per `jwks_uri` by the refresh
    /// cooldown (see [`JwksClientBuilder::refresh_cooldown`]): because `kid`
    /// comes from an untrusted token header, an attacker presenting tokens with
    /// random `kid` values would otherwise drive unbounded outbound fetches.
    /// Within the cooldown a miss returns [`IdentityError::KeyNotFound`] without
    /// re-fetching.
    ///
    /// # Errors
    ///
    /// - [`IdentityError::KeyNotFound`] — no key with `kid` even after a refresh.
    /// - The fetch errors of [`JwksClient::fetch`].
    pub async fn resolve_key(&self, jwks_uri: &str, kid: &str) -> Result<JsonWebKey> {
        self.resolve_key_where(jwks_uri, kid, |set| set.find(kid).cloned())
            .await
    }

    /// Resolves the key `find` returns for `kid`, with the throttled forced
    /// refresh on a miss described on [`JwksClient::resolve_key`].
    async fn resolve_key_where(
        &self,
        jwks_uri: &str,
        kid: &str,
        find: impl Fn(&JsonWebKeySet) -> Option<JsonWebKey>,
    ) -> Result<JsonWebKey> {
        let key_set = self.fetch(jwks_uri).await?;
        if let Some(key) = find(&key_set) {
            return Ok(key);
        }
        // JWKS-004: the kid may belong to a freshly rotated key, so force one
        // refresh and retry. Throttle the automatic refresh per jwks_uri
        // (keyed on the trimmed URI, matching the cache key) so random unknown
        // kids cannot amplify traffic against the provider.
        let uri = jwks_uri.trim();
        if self
            .cache
            .refresh_throttled(uri, self.refresh_cooldown)
            .await
        {
            return Err(IdentityError::KeyNotFound(kid.to_string()));
        }
        let refreshed = self.force_refresh(uri).await?;
        find(&refreshed).ok_or_else(|| IdentityError::KeyNotFound(kid.to_string()))
    }

    /// Resolves the key at `jwks_uri` that verifies a token whose JOSE header
    /// carries `kid` and `alg`.
    ///
    /// Only signing keys are candidates (`use` `sig` or absent, RFC 7517
    /// §4.2); a `use` `enc` key is never returned (JWKS-011). With a `kid` it
    /// is [`JwksClient::resolve_key`] over the signing keys, forced refresh on
    /// a miss included: a `kid` naming only an `enc` key is a miss. Among
    /// signing keys sharing the `kid` the one fitting `alg` is chosen, as
    /// [`JsonWebKeySet::resolve_signing_key`] does. With no
    /// `kid` it selects the key as [`JsonWebKeySet::resolve_signing_key`]
    /// does, from the cached set and with no forced refresh (JWKS-009).
    /// Callers must reject `alg` `none` first.
    ///
    /// # Errors
    ///
    /// - [`IdentityError::AmbiguousKey`] — no `kid` and more than one key
    ///   could verify the token.
    /// - [`IdentityError::KeyNotFound`] — no signing key has `kid` even after
    ///   a refresh, or (with an empty `kid`) no `kid` and no signing key.
    /// - [`IdentityError::KeyAlgorithmMismatch`] — the resolved key declares
    ///   an `alg` other than `alg` (JWKS-010).
    /// - The fetch errors of [`JwksClient::fetch`].
    pub async fn resolve_signing_key(
        &self,
        jwks_uri: &str,
        kid: &str,
        alg: &str,
    ) -> Result<JsonWebKey> {
        if !kid.is_empty() {
            let key = self
                .resolve_key_where(jwks_uri, kid, |set| set.find_signing(kid, alg).cloned())
                .await?;
            check_declared_alg(&key, alg)?;
            return Ok(key);
        }
        let key_set = self.fetch(jwks_uri).await?;
        key_set.resolve_signing_key("", alg).cloned()
    }

    /// Binds `key`, which declares no `alg`, to `alg` for the life of the set
    /// cached for `jwks_uri`, or refuses `alg` when an earlier token bound it
    /// to another (RFC 8725 §3.1). A key that declares `alg` is not bound.
    /// Called once a token has validated, so a failed token binds nothing.
    ///
    /// # Errors
    ///
    /// [`IdentityError::KeyAlgorithmMismatch`] with `bound` set.
    pub(crate) async fn bind_algorithm(
        &self,
        jwks_uri: &str,
        key: &JsonWebKey,
        alg: &str,
    ) -> Result<()> {
        self.cache.bind_algorithm(jwks_uri.trim(), key, alg).await
    }

    /// Performs the HTTP request and parses the body. Contains no caching logic.
    async fn fetch_and_parse(&self, uri: &str) -> Result<JsonWebKeySet> {
        let mut response = self
            .http
            .get(uri)
            .header(ACCEPT, "application/json")
            .timeout(self.timeout)
            .send()
            .await
            .map_err(|e| IdentityError::Http(format!("fetch {uri}: {e}")))?;

        // A non-2xx response is a transport error carrying the status.
        let status = response.status();
        if !status.is_success() {
            return Err(IdentityError::Http(format!(
                "unexpected HTTP status {} from {uri}",
                status.as_u16()
            )));
        }

        // Read the body in chunks so an oversized response is rejected before it
        // is fully buffered, bounding memory regardless of Content-Length.
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| IdentityError::Http(format!("read body from {uri}: {e}")))?
        {
            if body.len() + chunk.len() > MAX_BODY_BYTES {
                return Err(IdentityError::Deserialization(format!(
                    "JWK Set from {uri} exceeds {MAX_BODY_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }

        JsonWebKeySet::parse(&body)
    }
}

impl Default for JwksClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Builder for [`JwksClient`]. Obtain one via [`JwksClient::builder`].
pub struct JwksClientBuilder {
    http: Option<HttpClient>,
    cache_ttl: Duration,
    timeout: Duration,
    allow_http: bool,
    refresh_cooldown: Duration,
    max_cache_entries: usize,
}

impl JwksClientBuilder {
    /// Returns a builder seeded with the default configuration. The cache bound
    /// defaults to [`DEFAULT_MAX_CACHE_ENTRIES`], overridable by the
    /// `JWKS_CACHE_MAX_ENTRIES` environment variable.
    fn new() -> Self {
        Self {
            http: None,
            cache_ttl: DEFAULT_CACHE_TTL,
            timeout: DEFAULT_TIMEOUT,
            allow_http: false,
            refresh_cooldown: DEFAULT_REFRESH_COOLDOWN,
            max_cache_entries: crate::env::max_cache_entries_from_env(
                MAX_CACHE_ENTRIES_ENV,
                DEFAULT_MAX_CACHE_ENTRIES,
            ),
        }
    }

    /// Sets how long a fetched key set is cached before the next call re-fetches
    /// it. A non-positive duration is ignored and the default (24h) is retained.
    pub fn cache_ttl(mut self, ttl: Duration) -> Self {
        if !ttl.is_zero() {
            self.cache_ttl = ttl;
        }
        self
    }

    /// Bounds each JWKS request with a per-request timeout. A non-positive
    /// duration is ignored and the default (30s) is retained.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        if !timeout.is_zero() {
            self.timeout = timeout;
        }
        self
    }

    /// Permits `http://` JWKS URIs, which are otherwise rejected. Intended for
    /// local development and integration tests against non-TLS providers; do not
    /// enable in production.
    pub fn allow_http(mut self, allow: bool) -> Self {
        self.allow_http = allow;
        self
    }

    /// Sets the minimum interval between automatic forced refreshes for a given
    /// `jwks_uri` in [`JwksClient::resolve_key`]. Within this window a `kid`
    /// miss returns [`IdentityError::KeyNotFound`] without a network re-fetch,
    /// bounding the rate at which an untrusted `kid` can trigger outbound
    /// traffic. A zero duration disables throttling (every miss refreshes);
    /// explicit [`JwksClient::force_refresh`] is never throttled.
    pub fn refresh_cooldown(mut self, cooldown: Duration) -> Self {
        self.refresh_cooldown = cooldown;
        self
    }

    /// Uses `client` for JWKS requests instead of a default [`reqwest::Client`],
    /// letting callers share a connection pool or supply custom transport
    /// configuration.
    pub fn http_client(mut self, client: HttpClient) -> Self {
        self.http = Some(client);
        self
    }

    /// Bounds the number of distinct `jwks_uri` entries the cache retains,
    /// evicting the least-recently-used entry once the bound is exceeded. The
    /// cache is keyed by `jwks_uri`, so without a bound it grows one entry per
    /// distinct URI forever (unbounded-growth DoS). Defaults to
    /// [`DEFAULT_MAX_CACHE_ENTRIES`] (overridable via `JWKS_CACHE_MAX_ENTRIES`).
    /// A value of `0` disables the bound (unbounded).
    pub fn max_cache_entries(mut self, max_entries: usize) -> Self {
        self.max_cache_entries = max_entries;
        self
    }

    /// Builds the [`JwksClient`].
    pub fn build(self) -> JwksClient {
        JwksClient {
            http: self.http.unwrap_or_else(crate::http::secure_client),
            cache: Cache::new(self.max_cache_entries),
            cache_ttl: self.cache_ttl,
            timeout: self.timeout,
            allow_http: self.allow_http,
            refresh_cooldown: self.refresh_cooldown,
        }
    }
}

impl Default for JwksClientBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// A JWK Set with one RSA and one EC signing key (mirrors
    /// `spec/test-fixtures/jwks/valid.json`).
    const VALID_SET: &str = r#"{
        "keys": [
            {"kty":"RSA","kid":"rsa-sig-key","use":"sig","alg":"RS256",
             "n":"0vx7agoebGcQ","e":"AQAB"},
            {"kty":"EC","kid":"ec-sig-key","use":"sig","alg":"ES256",
             "crv":"P-256","x":"f83OJ3D2xF1B","y":"x_FEzRu9m36H"}
        ]
    }"#;

    /// Mounts a single GET handler on `/jwks` returning `template`.
    async fn mount(server: &MockServer, template: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(template)
            .mount(server)
            .await;
    }

    fn jwks_uri(server: &MockServer) -> String {
        format!("{}/jwks", server.uri())
    }

    // JWKS-001 / JWKS-002: fetch a valid set; both RSA and EC keys parse with
    // their key-type parameters intact.
    #[tokio::test]
    async fn fetches_and_parses_valid_set() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let set = client.fetch(&jwks_uri(&server)).await.expect("fetch");

        assert_eq!(set.keys().len(), 2);
        let rsa = set.resolve_key("rsa-sig-key").expect("rsa present");
        assert_eq!(rsa.kty, "RSA");
        assert!(!rsa.n.is_empty() && !rsa.e.is_empty());
    }

    // JWKS-003 / AC6: an EC key resolves with kty == "EC" and curve parameters.
    #[tokio::test]
    async fn resolves_ec_key_by_kid() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let key = client
            .resolve_key(&jwks_uri(&server), "ec-sig-key")
            .await
            .expect("ec key resolves");

        assert_eq!(key.kty, "EC");
        assert_eq!(key.crv, "P-256");
    }

    // JWKS-004: a kid absent from the cached set triggers one forced refresh; the
    // provider now serves the rotated key and resolution succeeds on retry.
    #[tokio::test]
    async fn resolve_with_refresh_retries() {
        let server = MockServer::start().await;
        // First response lacks the rotated kid; the second (post-refresh) has it.
        let without = r#"{ "keys": [ {"kty":"RSA","kid":"old","n":"a","e":"AQAB"} ] }"#;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_string(without))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_string(VALID_SET))
            .mount(&server)
            .await;

        let client = JwksClient::builder().allow_http(true).build();
        let key = client
            .resolve_key(&jwks_uri(&server), "rsa-sig-key")
            .await
            .expect("rotated key resolves after refresh");

        assert_eq!(key.kid, "rsa-sig-key");
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 2, "one initial fetch + one forced refresh");
    }

    // JWKS-009: a token with no kid selects the single signing key — which has
    // a kid of its own — without forcing a refresh.
    #[tokio::test]
    async fn resolve_signing_key_without_kid_makes_no_refresh() {
        let server = MockServer::start().await;
        let single = r#"{ "keys": [
            {"kty":"RSA","kid":"rsa-sig-key","use":"sig","alg":"RS256","n":"a","e":"AQAB"}
        ] }"#;
        mount(&server, ResponseTemplate::new(200).set_body_string(single)).await;

        let client = JwksClient::builder().allow_http(true).build();
        let key = client
            .resolve_signing_key(&jwks_uri(&server), "", "RS256")
            .await
            .expect("single key selected");

        assert_eq!(key.kid, "rsa-sig-key");
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "no forced refresh");
    }

    // JWKS-009: an ambiguous kid-less token errors AmbiguousKey without a
    // refresh; a kid still resolves through the refresh path.
    #[tokio::test]
    async fn resolve_signing_key_without_kid_ambiguous_makes_no_refresh() {
        let server = MockServer::start().await;
        let two = r#"{ "keys": [
            {"kty":"RSA","kid":"a","use":"sig","n":"a","e":"AQAB"},
            {"kty":"RSA","kid":"b","use":"sig","n":"b","e":"AQAB"}
        ] }"#;
        mount(&server, ResponseTemplate::new(200).set_body_string(two)).await;

        let client = JwksClient::builder().allow_http(true).build();
        let err = client
            .resolve_signing_key(&jwks_uri(&server), "", "RS256")
            .await
            .expect_err("ambiguous");
        assert!(
            matches!(&err, IdentityError::AmbiguousKey { count: 2, .. }),
            "expected AmbiguousKey, got {err:?}"
        );
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "no forced refresh");

        let key = client
            .resolve_signing_key(&jwks_uri(&server), "b", "RS256")
            .await
            .expect("kid b");
        assert_eq!(key.kid, "b");
    }

    // JWKS-010: a key found by kid that declares another alg is not used, and
    // the mismatch is not answered with a refresh.
    #[tokio::test]
    async fn resolve_signing_key_with_kid_rejects_key_declaring_other_alg() {
        let server = MockServer::start().await;
        let single = r#"{ "keys": [
            {"kty":"RSA","kid":"rs384","use":"sig","alg":"RS384","n":"a","e":"AQAB"}
        ] }"#;
        mount(&server, ResponseTemplate::new(200).set_body_string(single)).await;

        let client = JwksClient::builder().allow_http(true).build();
        for kid in ["rs384", ""] {
            let err = client
                .resolve_signing_key(&jwks_uri(&server), kid, "RS256")
                .await
                .expect_err("key declares RS384");
            assert!(
                matches!(&err, IdentityError::KeyAlgorithmMismatch { kid, key_alg, alg, bound: false }
                    if kid == "rs384" && key_alg == "RS384" && alg == "RS256"),
                "kid {kid:?}: expected KeyAlgorithmMismatch, got {err:?}"
            );
        }
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "no forced refresh");
    }

    // #1153 (RFC 7517 §4.5): among signing keys sharing the token kid the
    // one whose kty fits the alg is chosen over an earlier decoy, from the
    // cached set with no forced refresh.
    #[tokio::test]
    async fn resolve_signing_key_same_kid_picks_kty_fitting_alg() {
        let server = MockServer::start().await;
        let shared = r#"{ "keys": [
            {"kty":"OKP","kid":"k","use":"sig","crv":"Ed25519","x":"a"},
            {"kty":"EC","kid":"k","use":"sig","crv":"P-256","x":"a","y":"a"}
        ] }"#;
        mount(&server, ResponseTemplate::new(200).set_body_string(shared)).await;

        let client = JwksClient::builder().allow_http(true).build();
        let key = client
            .resolve_signing_key(&jwks_uri(&server), "k", "ES256")
            .await
            .expect("EC key resolves");

        assert_eq!((key.kty.as_str(), key.crv.as_str()), ("EC", "P-256"));
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "no forced refresh");
    }

    // #1153: the alg-aware same-kid choice also applies to the set fetched by
    // the forced refresh on a kid miss: the OKP decoy listed first under the
    // rotated kid is passed over for the EC P-256 key.
    #[tokio::test]
    async fn resolve_signing_key_same_kid_after_forced_refresh_picks_kty_fitting_alg() {
        let server = MockServer::start().await;
        let before = r#"{ "keys": [
            {"kty":"EC","kid":"old","use":"sig","crv":"P-256","x":"a","y":"a"}
        ] }"#;
        let rotated = r#"{ "keys": [
            {"kty":"OKP","kid":"k","use":"sig","crv":"Ed25519","x":"a"},
            {"kty":"EC","kid":"k","use":"sig","crv":"P-256","x":"b","y":"b"}
        ] }"#;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_string(before))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        mount(&server, ResponseTemplate::new(200).set_body_string(rotated)).await;

        let client = JwksClient::builder().allow_http(true).build();
        let key = client
            .resolve_signing_key(&jwks_uri(&server), "k", "ES256")
            .await
            .expect("EC key resolves after refresh");

        assert_eq!(
            (key.kty.as_str(), key.crv.as_str(), key.x.as_str()),
            ("EC", "P-256", "b")
        );
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            2,
            "initial fetch + exactly one forced refresh"
        );
    }

    // RFC 7517 §4.2 (#888): a kid naming only a `use` `enc` key names no
    // signing key, so it is a miss: one forced refresh, then KeyNotFound. A
    // kid-less token against a set with no signing key is KeyNotFound with no
    // refresh. `resolve_key` stays a generic kid lookup.
    #[tokio::test]
    async fn resolve_signing_key_never_returns_enc_key() {
        let server = MockServer::start().await;
        let enc_only = r#"{ "keys": [
            {"kty":"RSA","kid":"enc","use":"enc","n":"a","e":"AQAB"}
        ] }"#;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(enc_only),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let err = client
            .resolve_signing_key(&jwks_uri(&server), "", "RS256")
            .await
            .expect_err("no signing key");
        assert!(
            matches!(&err, IdentityError::KeyNotFound(kid) if kid.is_empty()),
            "expected KeyNotFound(\"\"), got {err:?}"
        );
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            1,
            "no forced refresh"
        );

        let err = client
            .resolve_signing_key(&jwks_uri(&server), "enc", "RS256")
            .await
            .expect_err("kid names an enc key");
        assert!(
            matches!(&err, IdentityError::KeyNotFound(kid) if kid == "enc"),
            "expected KeyNotFound(enc), got {err:?}"
        );
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            2,
            "initial + forced refresh"
        );

        let key = client
            .resolve_key(&jwks_uri(&server), "enc")
            .await
            .expect("generic lookup");
        assert_eq!(key.use_, "enc");
    }

    // #888: the forced refresh a kid naming an enc key triggers picks up the
    // key once the provider relabels it for signing.
    #[tokio::test]
    async fn resolve_signing_key_enc_kid_resolves_after_relabel() {
        let server = MockServer::start().await;
        let enc = r#"{ "keys": [ {"kty":"RSA","kid":"k1","use":"enc","n":"a","e":"AQAB"} ] }"#;
        let sig = r#"{ "keys": [ {"kty":"RSA","kid":"k1","use":"sig","n":"a","e":"AQAB"} ] }"#;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_string(enc))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        mount(&server, ResponseTemplate::new(200).set_body_string(sig)).await;

        let client = JwksClient::builder().allow_http(true).build();
        client.fetch(&jwks_uri(&server)).await.expect("prime");
        let key = client
            .resolve_signing_key(&jwks_uri(&server), "k1", "RS256")
            .await
            .expect("relabelled key");
        assert_eq!(key.use_, "sig");
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            2,
            "initial + forced refresh"
        );
    }

    // JWKS-004: a kid that never appears errors KeyNotFound after the refresh.
    #[tokio::test]
    async fn resolve_absent_kid_errors_after_refresh() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let err = client
            .resolve_key(&jwks_uri(&server), "never")
            .await
            .expect_err("absent kid errors");

        assert!(
            matches!(&err, IdentityError::KeyNotFound(kid) if kid == "never"),
            "expected KeyNotFound(never), got {err:?}"
        );
    }

    // JWKS-004 (security): repeated unknown-kid resolutions are rate-limited by
    // the refresh cooldown, so a random kid cannot amplify traffic. The first
    // miss refreshes once (request 2); a second miss within the cooldown is
    // throttled and makes no further request. Mirrors go/pkg/jwks
    // TestResolveKeyWithRefresh_Throttled.
    #[tokio::test]
    async fn refresh_cooldown_throttles_repeated_misses() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder()
            .allow_http(true)
            .refresh_cooldown(Duration::from_secs(60))
            .build();
        let uri = jwks_uri(&server);

        // First unknown-kid resolution: cold fetch (req 1) + one forced refresh
        // (req 2), then KeyNotFound.
        client
            .resolve_key(&uri, "never")
            .await
            .expect_err("first miss errors");
        // Second unknown-kid resolution within the cooldown: throttled, no fetch.
        client
            .resolve_key(&uri, "never")
            .await
            .expect_err("second miss errors");

        let received = server.received_requests().await.unwrap();
        assert_eq!(
            received.len(),
            2,
            "second miss throttled within cooldown; no extra refresh"
        );
    }

    // A zero refresh_cooldown disables throttling: every unknown-kid miss forces
    // a refresh, so two misses issue two extra fetches.
    #[tokio::test]
    async fn zero_refresh_cooldown_refreshes_every_miss() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder()
            .allow_http(true)
            .refresh_cooldown(Duration::ZERO)
            .build();
        let uri = jwks_uri(&server);

        client
            .resolve_key(&uri, "never")
            .await
            .expect_err("first miss errors");
        client
            .resolve_key(&uri, "never")
            .await
            .expect_err("second miss errors");

        // req 1 = cold fetch; req 2 + req 3 = a forced refresh per miss.
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 3, "no throttling: each miss refreshes");
    }

    // JWKS-005: a second fetch() within the TTL makes no HTTP request.
    #[tokio::test]
    async fn caches_within_ttl() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let uri = jwks_uri(&server);
        client.fetch(&uri).await.expect("first fetch");
        client.fetch(&uri).await.expect("cache hit");

        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "second call served from cache");
    }

    // Single-flight: several concurrent cache-misses for the SAME jwks_uri
    // collapse to exactly one outbound fetch. The response is delayed so the
    // requests genuinely overlap on the gate; without single-flight each miss
    // would fire its own request. Mirrors go/pkg/jwks TestFetchKeySet
    // singleflight coverage.
    #[tokio::test]
    async fn single_flight_dedupes_concurrent_misses() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(VALID_SET)
                    .set_delay(Duration::from_millis(200)),
            )
            .mount(&server)
            .await;

        let client = JwksClient::builder().allow_http(true).build();
        let uri = jwks_uri(&server);

        // Drive four fetches concurrently; the first holds the gate through the
        // delayed fetch while the rest wait, then observe the populated cache.
        let (a, b, c, d) = tokio::join!(
            client.fetch(&uri),
            client.fetch(&uri),
            client.fetch(&uri),
            client.fetch(&uri),
        );
        a.expect("fetch a");
        b.expect("fetch b");
        c.expect("fetch c");
        d.expect("fetch d");

        let received = server.received_requests().await.unwrap();
        assert_eq!(
            received.len(),
            1,
            "concurrent misses for one uri collapse to a single fetch"
        );
    }

    // A fetch cancelled at an await (here via a timeout against a slow server)
    // must release its single-flight gate; otherwise issuer/URI rotation plus
    // mid-fetch cancellation would grow the in-flight map without bound
    // (Finding 1 regression guard).
    #[tokio::test]
    async fn cancelled_fetch_releases_flight_gate() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(VALID_SET)
                    .set_delay(Duration::from_secs(5)),
            )
            .mount(&server)
            .await;

        let client = JwksClient::builder().allow_http(true).build();
        let uri = jwks_uri(&server);

        // Cancel the fetch long before the 5s response by racing it against a
        // short timeout; the fetch future is dropped mid-`fetch_and_parse`.
        let cancelled = tokio::time::timeout(Duration::from_millis(100), client.fetch(&uri)).await;
        assert!(
            cancelled.is_err(),
            "fetch should be cancelled by the timeout"
        );

        assert_eq!(
            client.cache.flight_gate_count(),
            0,
            "a cancelled fetch must not strand its single-flight gate"
        );
    }

    // JWKS-006: force_refresh() invalidates the cache and re-fetches.
    #[tokio::test]
    async fn force_refresh_refetches() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let uri = jwks_uri(&server);
        client.fetch(&uri).await.expect("first fetch");
        let set = client.force_refresh(&uri).await.expect("force refresh");

        assert!(!set.keys().is_empty());
        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 2, "force_refresh bypasses the cache");
    }

    // JWKS-007: an empty key set from the endpoint is a validation error.
    #[tokio::test]
    async fn rejects_empty_key_set() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(r#"{ "keys": [] }"#),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let err = client
            .fetch(&jwks_uri(&server))
            .await
            .expect_err("empty errors");
        assert!(
            matches!(err, IdentityError::Validation(_)),
            "expected Validation, got {err:?}"
        );
    }

    // JWKS-007 / AC7: a non-JSON body is a deserialization error.
    #[tokio::test]
    async fn rejects_malformed_json() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string("not-json"),
        )
        .await;

        let client = JwksClient::builder().allow_http(true).build();
        let err = client
            .fetch(&jwks_uri(&server))
            .await
            .expect_err("malformed body errors");
        assert!(
            matches!(err, IdentityError::Deserialization(_)),
            "expected Deserialization, got {err:?}"
        );
    }

    // AC7: a non-2xx response is an HTTP error carrying the status.
    #[tokio::test]
    async fn maps_http_status_error() {
        let server = MockServer::start().await;
        mount(&server, ResponseTemplate::new(500)).await;

        let client = JwksClient::builder().allow_http(true).build();
        let err = client
            .fetch(&jwks_uri(&server))
            .await
            .expect_err("500 errors");
        match err {
            IdentityError::Http(msg) => assert!(msg.contains("500"), "{msg}"),
            other => panic!("expected Http, got {other:?}"),
        }
    }

    // An http:// URI is rejected by default and no HTTP request is made.
    #[tokio::test]
    async fn requires_https_by_default() {
        let client = JwksClient::new();
        let err = client
            .fetch("http://insecure.example.com/jwks")
            .await
            .expect_err("http uri rejected");
        match err {
            IdentityError::Validation(msg) => assert!(msg.contains("https"), "{msg}"),
            other => panic!("expected Validation, got {other:?}"),
        }
    }

    // An empty jwks_uri is a validation error.
    #[tokio::test]
    async fn rejects_empty_uri() {
        let client = JwksClient::new();
        let err = client.fetch("   ").await.expect_err("empty uri rejected");
        assert!(
            matches!(err, IdentityError::Validation(_)),
            "expected Validation, got {err:?}"
        );
    }

    // A very large TTL (`Duration::MAX`) must not overflow `Instant` and panic;
    // the entry is stored and served from cache (parity with discovery).
    #[tokio::test]
    async fn handles_max_ttl_without_panicking() {
        let server = MockServer::start().await;
        mount(
            &server,
            ResponseTemplate::new(200).set_body_string(VALID_SET),
        )
        .await;

        let client = JwksClient::builder()
            .allow_http(true)
            .cache_ttl(Duration::MAX)
            .build();
        let uri = jwks_uri(&server);
        client.fetch(&uri).await.expect("first fetch");
        client.fetch(&uri).await.expect("cache hit");

        let received = server.received_requests().await.unwrap();
        assert_eq!(received.len(), 1, "max-ttl entry stays cached");
    }
}
