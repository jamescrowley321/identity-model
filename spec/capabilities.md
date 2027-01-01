# identity-model — Capability Matrix

This is the **canonical, cross-language capability specification**. Every language’s library implements these capabilities idiomatically and proves behavioral parity by passing the machine-readable spec-vector definitions in [`vectors/`](vectors/) against the shared provider in [`../infra`](../infra).

Normative keywords (MUST / SHOULD / MAY) follow [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119).

## Status Legend

- `implemented` — passes all internal spec-vector tests for this capability
- `in-progress` — partially implemented
- `planned` — specified, not yet implemented
- `n/a` — intentionally not applicable to this language

## Tiers & Status

| Tier | Capability | Spec | Vectors | Python | Go | Rust |
|------|-----------|------|-------------|--------|----|----|
| Core | OIDC Discovery | OIDC Discovery 1.0 §3–4 | `discovery.json`¶ | implemented | implemented | implemented |
| Core | JWKS Retrieval + Caching | RFC 7517, RFC 7518 | `jwks.json`¶ | implemented¶ | implemented | implemented |
| Core | JWT Validation | RFC 7519, RFC 7515 | `validation.json`¶ | implemented | implemented | implemented |
| Core | ID Token Validation | OIDC Core 1.0 §3.1.3.7, §3.3.2.11 | `id-token.json`¶ | implemented | implemented | implemented |
| Core | Client Credentials | RFC 6749 §4.4 | `client-credentials.json`¶ | in-progress | implemented | implemented |
| Core | Authorization Code + PKCE | RFC 6749 §4.1, RFC 7636 | `authorization-code.json`¶ | in-progress¶ | implemented | implemented |
| Core | UserInfo | OIDC Core 1.0 §5.3 | `userinfo.json`¶ | in-progress¶ | implemented | implemented |
| Core | Configuration | [Configuration](config.md) | —† | implemented† | planned | planned |
| Extended | Refresh Token | RFC 6749 §6 | — | implemented | planned | planned |
| Extended | Token Introspection | RFC 7662 | `introspection.json`¶ | in-progress | implemented | implemented |
| Extended | Token Revocation | RFC 7009 | `revocation.json`¶ | in-progress | implemented | implemented |
| Extended | Token Exchange | RFC 8693 | `token-exchange.json`¶ | in-progress | implemented | implemented |
| Extended | Device Authorization | RFC 8628 | — | implemented | planned | planned |
| Extended | Dynamic Client Registration | RFC 7591, RFC 7592 | — | implemented | planned | planned |
| Extended | DPoP | RFC 9449 | `dpop.json`¶ | implemented | implemented | in-progress§ |
| Extended | Injectable claims validators | [#603](https://github.com/jamescrowley321/identity-model/issues/603) | `test-fixtures/claims-validation/vectors.json` | implemented | implemented | implemented |
| Advanced | mTLS + cert-bound tokens | RFC 8705 | — | implemented | planned | planned |
| Advanced | private_key_jwt client auth | RFC 7523 | — | implemented | planned | planned |
| Advanced | PAR | RFC 9126 | — | implemented | planned | planned |
| Advanced | JAR (request objects) | RFC 9101 | — | implemented | planned | planned |
| Advanced | JARM (signed) | OpenID JARM | — | implemented | planned | planned |
| Advanced | Authz-response `iss` | RFC 9207 | — | implemented | planned | planned |
| Advanced | Logout (RP-Initiated + Back-Channel) | OIDC RP-Init / BCL | — | implemented | planned | planned |
| Advanced | FAPI 2.0 request/config validators | FAPI 2.0 Security Profile | — | implemented | planned | planned |
| Advanced | RAR | RFC 9396 | — | in-progress | planned | planned |
| Advanced | CIBA | OpenID CIBA Core | — | planned | planned | planned |

> **`implemented` above means the capability is present in that language's source.** For rows marked ¶, presence is also enforced by each language executing the shared `spec/vectors` vectors (token vectors in its unit suite, HTTP vectors against the node-oidc fixture in its integration target) — `validation`, `id-token`, `revocation`, `userinfo`, `jwks`, `discovery`, `introspection`, `token-exchange`, `client-credentials`, `authorization-code`, `dpop` carry executable vectors (see ¶ below); the other `Vectors` files are prose contracts, so their rows are hand-verified; rows with `—` are code-present but **not yet covered by cross-language vectors** (adding those vectors is P0/P2 of the reconciliation plan). This status column is **hand-maintained and has drifted before** — it long marked Python `planned` for capabilities it already ships — so it should be **regenerated from the internal spec-vector runners**. See `identity-stack-planning` → `_bmad-output/planning-artifacts/identity-model-parity-report-2026-09-05.md` for the full diff and roadmap.
>
> ¶ **Vector-enforced capabilities and known Python gaps.** Each capability marked ¶ carries executable vectors in `spec/vectors` that every language that implements it executes in its unit or HTTP integration suite (see [`README.md`](README.md#current-coverage)). A vector a language does not meet yet is a strict expected failure in that language's runner, linked to its issue. Go and Rust skip `INTR-007` by case id (signed introspection responses, [#1030](https://github.com/jamescrowley321/identity-model/issues/1030)), `DISC-013` (the RFC 8414 metadata location, [#1155](https://github.com/jamescrowley321/identity-model/issues/1155)) and `UI-010` (the UserInfo access token in the form body, [#1397](https://github.com/jamescrowley321/identity-model/issues/1397)). Neither has other known gaps. Python's are:
>
> - **JWT Validation** and **ID Token Validation** — no known gaps.
> - **Token Revocation** — Python: `REV-005` (its discovery response has no `revocation_endpoint`, [#766](https://github.com/jamescrowley321/identity-model/issues/766)), `REV-003` and `REV-004` (the OAuth error is not parsed into a typed error, [#791](https://github.com/jamescrowley321/identity-model/issues/791)).
> - **UserInfo** — Python: `UI-001`, `UI-007` (its `UserInfoResponse` has no typed standard claims, [#768](https://github.com/jamescrowley321/identity-model/issues/768)) and `UI-004`…`UI-006` (it drops the `WWW-Authenticate` challenge, [#769](https://github.com/jamescrowley321/identity-model/issues/769)), so Python is `in-progress`.
> - **JWKS** (including the cache-hit, forced-refresh, kid-miss refresh and refresh-cooldown cases) — no known gaps.
> - **Token Introspection** — Python: `INTR-001` (its `TokenIntrospectionResponse` has no typed §2.2 members, [#772](https://github.com/jamescrowley321/identity-model/issues/772)), `INTR-001 missing-active` and `active-not-boolean` (it accepts a response whose REQUIRED `active` is missing or not a boolean, [#782](https://github.com/jamescrowley321/identity-model/issues/782)) and `INTR-005` (the OAuth error is not parsed into a typed error, [#791](https://github.com/jamescrowley321/identity-model/issues/791)).
> - **Token Exchange** (including the exact request form each exchange sends) — Python: `EXCH-001 impersonation` and `client-secret-post`, `EXCH-002` and `EXCH-005` (its `TokenExchangeResponse` has no typed token members, [#783](https://github.com/jamescrowley321/identity-model/issues/783)) and `EXCH-006` (the OAuth error is not parsed into a typed error, [#791](https://github.com/jamescrowley321/identity-model/issues/791); `invalid-request` also drops the OAuth `error_uri`, [#777](https://github.com/jamescrowley321/identity-model/issues/777)).
> - **Client Credentials** — Python: `CC-004` (the OAuth error is not parsed into a typed error, [#791](https://github.com/jamescrowley321/identity-model/issues/791)) and `CC-006 extra-params` (no extra form parameters, [#778](https://github.com/jamescrowley321/identity-model/issues/778)).
> - **Authorization Code + PKCE** (HTTP vectors for the code exchange, public and confidential clients and the OAuth error; data vectors for PKCE verifier generation and the RFC 7636 Appendix B S256 challenge) — Python: `ACG-001` and `ACG-004` (its `AuthorizationCodeTokenResponse` has no typed token members, [#783](https://github.com/jamescrowley321/identity-model/issues/783)) and `ACG-005` (the OAuth error is not parsed into a typed error, [#791](https://github.com/jamescrowley321/identity-model/issues/791)), so Python is `in-progress`.
> - **DPoP** (data vectors for proof building and `jti` uniqueness, `ath`, RFC 7638 key thumbprints, proof verification and rejection — `htm`/`htu`, signature, `typ`, `alg`, `jwk`, `iat` window, `ath` and `nonce` — and key generation; HTTP vectors for the token-request proof, the `use_dpop_nonce` retry and the `Authorization: DPoP` resource request) — Rust has no DPoP ([#675](https://github.com/jamescrowley321/identity-model/pull/675)), so its runners skip `dpop.json`.
>
> § **Rust DPoP is `in-progress`**: the key pairs, proof generation, and proof
> verification are implemented and proven against `DPOP-001`, `DPOP-002`,
> `DPOP-003`, `DPOP-005`, `DPOP-006` and `DPOP-007` (`rust/tests/it/internal/dpop.rs`, run and
> passing, driven from the shared `spec/test-fixtures/dpop/` documents), and
> against a live provider in `rust/tests/it/live/dpop.rs` — node-oidc-provider
> accepts the generated proof, issues `token_type: DPoP`, and returns a `cnf.jkt`
> equal to the thumbprint this crate computed, with a mismatched `htm`/`htu`
> refused as `invalid_dpop_proof`. What is missing is the HTTP half: `DPOP-004`
> (the `use_dpop_nonce` challenge and retry, with a per-host nonce cache) and
> `DPOP-008` (presenting a bound token with the `Authorization: DPoP` scheme —
> the live suite proves the `ath` binding over a provider-issued token and the
> resource-server verification of it, but the library still does not attach the
> header or set the scheme). A caller can satisfy both by hand today —
> `DpopKey::proof` returns the header value and `DpopProofOptions::nonce` carries a
> server nonce — but the library does not yet do it for them, which is what
> `go/pkg/dpop`'s `Transport` provides. It flips to `implemented` when the
> transport lands under
> [identity-model#573](https://github.com/jamescrowley321/identity-model/issues/573).
>
> † **Configuration** is the settings table in [`config.md`](config.md), with no vectors: the library reads no environment, so there is no resolution behavior to vector. Python defines the settings, and a Python unit test checks every default and range on that page against `HTTPConfig` and `CacheConfig`. Go and Rust flip to `implemented` when they have the same settings, defaults, ranges and cache rules, each checked by a unit test against the page ([#757](https://github.com/jamescrowley321/identity-model/issues/757), [#758](https://github.com/jamescrowley321/identity-model/issues/758)). TypeScript is not shown (the `node/` package is an unimplemented placeholder).
>
> **Known cross-language divergences.** None remain.
>
> Previously listed here and now resolved: `client_secret_post`, which Python gained with
> `ClientAuthMethod` ([#1056](https://github.com/jamescrowley321/identity-model/issues/1056)); id-token `nonce` validation and `azp`, both of which Python and
> Go gained with the id-token profile (#629–#632), and the RFC 8414 issuer-identifier match, which Python
> now enforces unconditionally (#574). All three languages check `azp` only in that profile,
> never on base token validation, and only when the caller opts in (Python `validate_azp=True`, Go
> `WithAZPValidation()`, Rust `.validate_azp(true)`): OIDC Core 1.0 errata set 2 makes neither `azp` rule a
> MUST (§3.1.3.7 steps 4-5), and §2 tells relying parties that use no extensions to ignore `azp`.
>
> **Mutation pressure (per-language CI gates).** Beyond vector coverage, every language's security surface carries a diff-scoped mutation gate in CI: mutants on the lines a PR changed must be killed by tests or waived as content-hashed equivalent mutants, fail-closed. Python — `security-gate` (mutmut, `py/tools/mutation_security.py`); Go — `go-mutation-gate` (go-gremlins, `tools/mutation_security_native.py`, surface `GO_SURFACE`); Rust — `rust-mutation-gate` (cargo-mutants, same driver, surface `RUST_SURFACE`). A PR that touches no in-scope line passes each gate vacuously.

## Capability Definitions (Core Tier)

### OIDC Discovery

- Implementations take the issuer, not a discovery URL, and MUST fetch `{issuer}/.well-known/openid-configuration` per [OIDC Discovery 1.0 §4.1](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationRequest), with any terminating `/` of the issuer removed first. An implementation MAY also offer the [RFC 8414 §3.1](https://www.rfc-editor.org/rfc/rfc8414#section-3.1) location, `/.well-known/oauth-authorization-server` inserted between the issuer's host and path (DISC-013).
- The response MUST contain the required metadata fields: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `response_types_supported`, `subject_types_supported`, `id_token_signing_alg_values_supported` ([§3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata)). A required string field that is null or `""`, or a required array field that is null or `[]`, counts as missing, and every missing field MUST be reported, in this order (DISC-008). How a required field of the wrong JSON type (e.g. `jwks_uri: []`) is classified is unspecified ([#890](https://github.com/jamescrowley321/identity-model/issues/890)). §3 makes `token_endpoint` REQUIRED "unless only the Implicit Flow is used"; requiring it unconditionally is deliberate library policy. No configuration option relaxes any of these fields.
- The `issuer` in the response MUST exactly match the requested issuer ([§4.3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderConfigurationValidation)), compared code point to code point with no normalization (§5), so a difference only in a trailing slash is a mismatch (DISC-011); a mismatch MUST error.
- Implementations MUST cache the parsed document with a configurable TTL. A cache hit MUST NOT make a network request; after TTL expiry the next call MUST re-fetch.
- Implementations MUST surface distinct, typed errors for transport failures, non-JSON bodies (including a JSON value that is not an object, DISC-007), and missing required fields. Unknown extra fields MUST be ignored, not rejected.

### JWKS Retrieval + Caching

- Implementations MUST fetch the JWK Set from `jwks_uri` and parse it per [RFC 7517 §5](https://www.rfc-editor.org/rfc/rfc7517#section-5).
- Each key MUST expose `kty`, `kid`, `use`, `alg`; RSA keys expose `n`/`e`, EC keys expose `crv`/`x`/`y` ([RFC 7517 §4](https://www.rfc-editor.org/rfc/rfc7517#section-4)).
- Resolving a `kid` not in the cached set MUST trigger a forced refresh and retry before returning a key-not-found error (supports key rotation).
- A key whose `use` is anything other than `sig` or absent, such as `enc`, MUST NOT be used to verify a signature, whether the token's `kid` names it or the token has no `kid` ([RFC 7517 §4.2](https://www.rfc-editor.org/rfc/rfc7517#section-4.2); [OIDC Core 1.0 §10.1.1](https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys) requires `use` on every key of a set that mixes signing and encryption keys so they are not confused). Only signing keys are candidates for verification. A `kid` that names no signing key, including one naming only an `enc` key, is a kid miss: forced refresh, then key-not-found. A token with no `kid` against a set with no signing key is key-not-found, with no forced refresh (JWKS-011). Lookups that are not for signature verification may still return any key.
- For a token with no `kid` (an OP MAY omit it when its set holds a single key, [OIDC Core 1.0 §10.1](https://openid.net/specs/openid-connect-core-1_0.html#Signing)), implementations MUST take the signing keys (`use` absent or `sig`, [RFC 7517 §4.2](https://www.rfc-editor.org/rfc/rfc7517#section-4.2)) and narrow them, while more than one remains, to keys whose `alg` is absent or equals the header `alg` ([§4.4](https://www.rfc-editor.org/rfc/rfc7517#section-4.4)), then to keys whose `kty` matches it. Each of those two steps applies only when it leaves at least one key; otherwise the set from the previous step is kept. Exactly one remaining key is used, with no forced refresh; more than one MUST be a typed ambiguous-key error, distinct from key-not-found (JWKS-009); none is key-not-found (JWKS-011). `alg: "none"` is rejected before key selection.
- When more than one signing key carries the token's `kid` ([RFC 7517 §4.5](https://www.rfc-editor.org/rfc/rfc7517#section-4.5) only says keys of different `kty` SHOULD differ in `kid`), implementations MUST use the first such key that fits the header `alg`: its `kty` is the one `alg` needs ([RFC 7518 §3.1](https://www.rfc-editor.org/rfc/rfc7518#section-3.1)), it declares no `alg` or that `alg` ([RFC 7517 §4.4](https://www.rfc-editor.org/rfc/rfc7517#section-4.4)), and for an ECDSA alg or a fully specified EdDSA alg (`Ed25519`, `Ed448`) its `crv` is the curve that alg is defined on ([RFC 7518 §3.4](https://www.rfc-editor.org/rfc/rfc7518#section-3.4), [RFC 8812 §3.2](https://www.rfc-editor.org/rfc/rfc8812#section-3.2), [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)); plain `EdDSA` names no curve. This applies to the cached set and to the set a kid-miss forced refresh fetches. When no same-`kid` key fits, the first same-`kid` signing key is the resolved key, so one declaring another `alg` is a key-alg-mismatch error (JWKS-012).
- Whether found by `kid` or selected without one, a key that declares an `alg` other than the token header `alg` MUST NOT be used ([RFC 7517 §4.4](https://www.rfc-editor.org/rfc/rfc7517#section-4.4)); resolution fails with a typed key-alg-mismatch error, distinct from key-not-found and ambiguous-key (JWKS-010).
- Each key MUST be used with exactly one algorithm ([RFC 8725 §3.1](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)). A key that declares no `alg` MUST be bound to the header `alg` of the first token it validates, and a later token with another `alg` and the same key MUST fail with the typed key-alg-mismatch error (JWKS-013). Only a token that passes every check of the validating entry point (signature, registered claims, a caller's claims validator, the sender constraint, the ID Token or Logout Token profile) binds a key, so a token any check refuses cannot bind it. A key is identified by its material (`kty`, `crv`, `n`, `e`, `x`, `y`, `k`), not its `kid` or certificate metadata. The binding is scoped to the cached key set (one `jwks_uri`, one fetch): a refetched key set (forced refresh, TTL expiry, cache clear) starts unbound. Python keeps the binding on the validation-cache entry, Go on the cache entry shared by every `JSONWebKeySet` handle served from it, Rust on the `JwksClient` cache entry. A key the caller passes directly (Python manual mode, Rust `validate_token`) has no key set to hold a binding and is not bound; declare `alg` on it, or pass one algorithm, to pin it.
- The key set MUST be cached with a configurable TTL; concurrent fetches for the same URI SHOULD be deduplicated.

### JWT Validation

- Implementations MUST verify the JWS signature using the key resolved by `kid` ([RFC 7515 §4.1](https://www.rfc-editor.org/rfc/rfc7515#section-4.1)).
- `alg: "none"` MUST be rejected unconditionally ([RFC 7519 §7.2](https://www.rfc-editor.org/rfc/rfc7519#section-7.2)).
- Registered claims MUST be checked: `iss` (exact match), `aud` (contains expected), `exp` (not expired, configurable clock skew), `nbf` (not before), `iat` (present) ([RFC 7519 §4.1](https://www.rfc-editor.org/rfc/rfc7519#section-4.1)).
- A present `exp`, `nbf` or `iat` MUST be a JSON number (NumericDate); a string, boolean or `null` value MUST be rejected with a claim error naming the claim, never coerced ([RFC 7519 §2, §4.1.4–4.1.6](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.4), [OIDC Core 1.0 §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken), JWT-020).
- With no expected audience configured, a token whose `aud` names an audience (a non-empty string or array) MUST be rejected with the audience error, since the recipient identifies with no `aud` value; an absent, `null`, `""` or `[]` `aud` names none and passes ([RFC 7519 §4.1.3](https://www.rfc-editor.org/rfc/rfc7519#section-4.1.3), [RFC 8725 §3.9](https://www.rfc-editor.org/rfc/rfc8725#section-3.9), JWT-019). No option turns the `aud` check off.
- An access token MUST carry both `exp` and `iat`; a token missing either is rejected, and no option relaxes this ([RFC 9068 §2.2](https://www.rfc-editor.org/rfc/rfc9068#section-2.2), JWT-013, JWT-018). Generic JWT decoding outside the access-token profile (RFC 7519 §4.1.4, §4.1.6) leaves both optional.
- Access-token validation MUST check the `typ` header ([RFC 9701 §8.1](https://www.rfc-editor.org/rfc/rfc9701#section-8.1)): a `typ` naming another JWT kind (`token-introspection+jwt`, `logout+jwt`, `secevent+jwt`, `dpop+jwt`, `oauth-authz-req+jwt`, `client-authentication+jwt`), compared case-insensitively and with or without the `application/` prefix, is rejected with a typed token-type error that names the kind, before any key resolution (JWT-016): Python `AccessTokenTypeError` (`AccessTokenTypeErrorKind`), Go `*jwt.AccessTokenTypeError` (`jwt.AccessTokenTypeKind`), Rust `IdentityError::AccessTokenType` (`AccessTokenTypeKind`). `at+jwt`, `JWT` and no `typ` pass. The check is on by default; Python `TokenValidationConfig.check_token_kind=False` turns it off, and Go and Rust have no switch.
- ID Token validation MUST refuse the other kinds of JWT the issuer signs ([RFC 8725 §3.12](https://www.rfc-editor.org/rfc/rfc8725#section-3.12)): a `typ` naming another kind (`at+jwt` and the six above), compared the same way, is rejected before any key resolution (`IDT-022`). A verified token whose `events` has the back-channel logout member is rejected too, whatever its `typ` (`IDT-021`). `JWT`, an unknown `typ` and none pass. Python raises `IdTokenValidationException` (`TokenValidationErrorKind.TOKEN_TYPE`); `validate_logout_token` refuses the same `typ` values except `logout+jwt`, and `validate_token` refuses a token with the back-channel logout event. All are on by default, under the same switch. Go and Rust do not meet this yet ([#1371](https://github.com/jamescrowley321/identity-model/issues/1371)).
- For a client that registered a MAC-based `id_token_signed_response_alg` (`HS256`, `HS384`, `HS512`), an implementation MAY verify the ID Token with the client secret, opt in ([OIDC Core 1.0 §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) step 8, [§10.1](https://openid.net/specs/openid-connect-core-1_0.html#Signing)). The key MUST be the octets of the UTF-8 `client_secret`, only the registered algorithm MUST be accepted, the OP's key set MUST NOT be consulted ([RFC 8725 §3.1](https://www.rfc-editor.org/rfc/rfc8725#section-3.1)), and a secret shorter than the hash output MUST be refused with a typed error before any token is checked ([RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518#section-3.2), JWT-021). Without the opt-in an `HS*` ID Token is rejected. Go and Rust do not implement it yet ([#1358](https://github.com/jamescrowley321/identity-model/issues/1358)).
- Every ID Token validation MUST take the nonce as one typed value with three cases: the nonce sent on the authorization request (the token's `nonce` MUST be present and equal it, compared in constant time; [OIDC Core 1.0 §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) step 11, `IDT-005`), none sent (a token carrying a `nonce` is rejected; [§2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken), `IDT-016`), or the original nonce of a refreshed ID Token (an absent `nonce` is accepted, a present one MUST equal it; [§12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse), `IDT-017`). Python `nonce=` (`str`, `None` or `RefreshNonce(original)`), Go `idtoken.SentNonce` / `NoNonce` / `RefreshNonce`, Rust `IdTokenNonce::{Sent, NotSent, Refresh}`. An empty nonce or refresh original MUST be a typed configuration error before any request (`IDT-018`, `CFG-010`): Python `ConfigurationException`, Go `idtoken.ErrNonceRequired`, Rust `IdentityError::IdTokenNonceRequired`. Base JWT validation never checks a nonce (`JWT-004` is retired).
- An ID Token MUST carry `exp` and `iat` ([OIDC Core 1.0 §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken)); the ID Token claim validators reject a token without either, `exp` first, before the profile rules (`IDT-019`): Python `IdTokenMissingClaimError`, Go `*jwt.ClaimValidationError`, Rust `IdentityError::MissingClaim`.
- ID Token validation MUST be bound to the client's `client_id`: `aud` MUST list it, and trusted additional audiences never stand in for it ([OIDC Core 1.0 §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation) step 3, `IDT-015`). Without a `client_id` the Go and Rust validators, the claim-level ones included, refuse with a typed configuration error before any claim is read (`IDT-020`): Go `idtoken.ErrClientIDRequired`, Rust `IdentityError::IdTokenClientIdRequired`. Python's claim-level helper is not public; Python `validate_id_token` takes the client id from `TokenValidationConfig.audience` ([#1070](https://github.com/jamescrowley321/identity-model/issues/1070)).

### Client Credentials / Authorization Code + PKCE

- Client Credentials MUST send `grant_type=client_credentials` and support `client_secret_basic` (default) and `client_secret_post` auth ([RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4), [§2.3](https://www.rfc-editor.org/rfc/rfc6749#section-2.3)).
- Client Credentials MUST authenticate the client: the grant is for confidential clients only ([RFC 6749 §4.4](https://www.rfc-editor.org/rfc/rfc6749#section-4.4), [§4.4.2](https://www.rfc-editor.org/rfc/rfc6749#section-4.4.2)). A request with no client credential, or an empty secret, MUST be a typed configuration error before any request, never sent as a public request (`CFG-006`). Python raises `ClientAuthMethodError` (`ClientAuthMethodErrorReason.MISSING_CREDENTIAL`), also for `client_auth_method=NONE`; Go returns `token.ErrClientSecretRequired`; Rust returns `IdentityError::Configuration` from `TokenClient::client_credentials`. The other grants keep their public-client form.
- The authorization request URL carries `client_id`, `redirect_uri`, `scope` (default `openid`) and `response_type` (default `code`), plus `state`, `nonce` and the PKCE `code_challenge`/`code_challenge_method` only when given, and caller extras ([RFC 6749 §4.1.1](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.1), [OIDC Core 1.0 §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest), [RFC 7636 §4.3](https://www.rfc-editor.org/rfc/rfc7636#section-4.3)) (`ACG-007`). Before anything is built (`ACG-008`, `CFG-004`): a `redirect_uri` or `resource` extra that is not an absolute URI, or that has a fragment, MUST be refused ([RFC 6749 §3.1.2](https://www.rfc-editor.org/rfc/rfc6749#section-3.1.2), [RFC 8707 §2](https://www.rfc-editor.org/rfc/rfc8707#section-2)) — Python `ProtocolParameterError`, Go `*token.ProtocolParameterError`, Rust `IdentityError::ProtocolParameter` (reason `not_absolute_uri` / `uri_has_fragment`); a blank endpoint, an extra naming a reserved parameter, an endpoint query that already names a reserved or extra parameter (a request parameter MUST NOT be included more than once, [RFC 6749 §3.1](https://www.rfc-editor.org/rfc/rfc6749#section-3.1)), or a PKCE challenge or method that is unpaired, empty or unknown is refused — Python `ValueError` ([#1123](https://github.com/jamescrowley321/identity-model/issues/1123)), Go `token.ErrInvalidAuthorizationRequest`, Rust `IdentityError::Configuration`. Entry points: Python `build_authorization_url`, Go `token.AuthorizationURL`, Rust `authorization_url(...).build()`.
- The callback `state` MUST be compared with the stored state in constant time; a missing or empty value on either side never matches ([RFC 6749 §10.12](https://www.rfc-editor.org/rfc/rfc6749#section-10.12)) (`ACG-009`): Python `validate_authorize_callback_state`, Go `token.ValidateState` (`ErrStateMissing`, `ErrStateMismatch`), Rust `validate_state` (`IdentityError::State`). Callback parsing and RFC 9207 `iss` validation are Python-only ([#1004](https://github.com/jamescrowley321/identity-model/issues/1004)).
- PKCE verifiers MUST be 43–128 unreserved characters; the S256 challenge MUST equal `BASE64URL(SHA256(verifier))` ([RFC 7636 §4.1–4.2](https://www.rfc-editor.org/rfc/rfc7636#section-4.1)). Implementations MUST pass the RFC 7636 Appendix B test vectors.
- Token endpoint errors MUST be parsed into a typed error with `error`, `error_description`, `error_uri` ([RFC 6749 §5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2)).
- An empty `code` or `client_id` MUST be a typed configuration error before any request, never sent as an empty parameter (`CFG-002`, `CFG-005`): a parameter sent without a value counts as omitted ([RFC 6749 §3.2](https://www.rfc-editor.org/rfc/rfc6749#section-3.2)), `code` is REQUIRED ([§4.1.3](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.3)) and so is the client identifier ([§2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)). Python raises `InvalidArgumentError` (`InvalidArgumentKind.MISSING`) for both, for `client_id` on every client-authenticating request; Go returns `token.ErrCodeRequired` / `token.ErrClientIDRequired` (and `ErrClientIDRequired` in the introspection and revocation packages); Rust returns `IdentityError::Configuration` from `exchange_code` and from the client builders.
- A PKCE round-trip against a live provider MUST succeed: a code obtained for the S256 challenge of a generated verifier is exchanged with that verifier ([RFC 7636 §4.6](https://www.rfc-editor.org/rfc/rfc7636#section-4.6)). This needs a real authorization server that checks the verifier against the stored challenge, so it has no vector (formerly `ACG-006`); it is covered by the integration tests Go `TestIntegration_AuthorizationCode_PKCE_EndToEnd` (`go/pkg/token/token_integration_test.go`), Rust `integration_authorization_code_pkce_end_to_end` (`rust/tests/token_client.rs`), and Python `TestLiveAuthCodePKCE::test_auth_code_pkce_public_client` / `test_auth_code_pkce_confidential_client` (`py/src/tests/integration/test_auth_code_pkce.py`).

### UserInfo

- By default, implementations MUST GET the `userinfo_endpoint` with `Authorization: Bearer {token}` and return typed standard claims plus an overflow map ([OIDC Core 1.0 §5.3](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo)).
- An implementation MAY let the caller send the access token as the form-encoded `access_token` parameter of a `POST` instead, opt in ([RFC 6750 §2.2](https://www.rfc-editor.org/rfc/rfc6750#section-2.2), [OIDC Core 1.0 §5.3.1](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoRequest)) (`UI-010`). That request MUST NOT carry an `Authorization` header ([RFC 6750 §2](https://www.rfc-editor.org/rfc/rfc6750#section-2)), the `sub` checks below are the same, and a DPoP-bound token MUST be refused with a typed error before any request, because it is sent in the header with the `DPoP` scheme ([RFC 9449 §7.1](https://www.rfc-editor.org/rfc/rfc9449#section-7.1)). Python: `UserInfoRequest.token_placement`. Go and Rust do not implement it yet ([#1397](https://github.com/jamescrowley321/identity-model/issues/1397)).
- Every UserInfo call MUST take a non-empty access token: Python `UserInfoRequest.token`, Go the `accessToken` argument of `userinfo.Fetch`, Rust the `access_token` argument of `UserInfoClient::fetch`. A missing or empty one MUST be a typed configuration error before any request (`CFG-017`; Python `InvalidArgumentError`, Go `ErrAccessTokenRequired`, Rust `IdentityError::Configuration`), since a Bearer `b64token` has at least one character ([RFC 6750 §2.1](https://www.rfc-editor.org/rfc/rfc6750#section-2.1)).
- Every UserInfo call MUST take the expected `sub` (the ID token `sub`): Python `UserInfoRequest.expected_sub`, Go the `expectedSub` argument of `userinfo.Fetch`, Rust the `expected_sub` argument of `UserInfoClient::fetch`. A missing or empty one MUST be a typed configuration error before any request (`CFG-016`). The UserInfo `sub` MUST exactly match it; a mismatch MUST error ([§5.3.2](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse), `UI-002`/`UI-003`).
- A response with no non-empty string `sub` MUST error (`UI-003`).
- A signed or encrypted (`application/jwt`) response MUST fail with the unverifiable kind rather than succeed with the `sub` unchecked, and MUST expose the JWT as received so the caller can verify it (`UI-009`): Python `UserInfoResponse.unverified_jwt`, Go `SubjectError.UnverifiedJWT`, Rust `UserInfoSubjectError::Unverifiable { unverified_jwt }`; formatted errors never print it. Verify a signed one with the language's own JWT validator (Python `validate_token`, Go `jwt.Validate`, Rust `validate_token_with_jwks`) against the issuer JWKS, with the client_id as audience and the OP issuer as `iss`, then compare its `sub`.
- The three `sub` failures are typed kinds in every language: Python `UserInfoErrorKind.MISSING_SUB` / `SUB_MISMATCH` / `UNVERIFIABLE_SUB`, Go `*SubjectError` with `Kind` `SubjectMissing` / `SubjectMismatch` / `SubjectUnverifiable`, Rust `IdentityError::UserInfoSubject(UserInfoSubjectError::Missing | Mismatch | Unverifiable)`.
- Implementations MUST let the caller supply the HTTP client and bound the request with a timeout. This is an API-shape contract with no vector (formerly `UI-008`); it is covered by Go `TestFetch_FunctionalOptions` (`go/pkg/userinfo/userinfo_test.go`), Rust `timeout_bounds_slow_endpoint` (`rust/src/userinfo/mod.rs`), and Python `TestSyncDI::test_userinfo_with_injected_client` / `TestAsyncDI::test_userinfo_with_injected_client` (`py/src/tests/unit/test_http_client_di.py`), which show only that `get_userinfo` accepts an injected `HTTPClient`, not that the request goes through it or that its timeout applies ([#775](https://github.com/jamescrowley321/identity-model/issues/775)).

## Capability Definitions (Extended Tier)

### Token Introspection

- Implementations MUST POST to the introspection endpoint as
  `application/x-www-form-urlencoded` with the `token` parameter (REQUIRED) and
  MAY include an optional `token_type_hint` (`access_token` or `refresh_token`)
  ([RFC 7662 §2.1](https://www.rfc-editor.org/rfc/rfc7662#section-2.1)). The
  server MAY use the hint to optimize lookup but MUST NOT fail if it is
  incorrect, so the request MUST still be sent (and accepted) with a wrong hint.
  An empty `token` MUST be a typed configuration error before any request,
  never sent as `token=` (`CFG-011`): Python `InvalidArgumentError`, Go
  `introspection.ErrTokenRequired`, Rust `IdentityError::Configuration`.
- The introspection endpoint is protected; implementations MUST authenticate the
  introspecting client and MUST support both `client_secret_basic`
  (HTTP Basic with URL-encoded `client_id:client_secret`) and
  `client_secret_post` (`client_id`/`client_secret` in the body)
  ([RFC 7662 §2.1](https://www.rfc-editor.org/rfc/rfc7662#section-2.1),
  [RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)).
  `client_secret_basic` MUST be the default.
- The introspection response is a JSON object whose only REQUIRED member is
  `active` (boolean). When `active` is `true` the response SHOULD, when
  applicable, carry `scope`, `client_id`, `username`, `token_type`, `exp`, `iat`,
  `nbf`, `sub`, `aud`, `iss`, and `jti`; when `active` is `false` no other member
  is guaranteed present. Implementations MUST model `active` and the standard
  members as typed fields and MUST preserve any additional members in an overflow
  map ([RFC 7662 §2.2](https://www.rfc-editor.org/rfc/rfc7662#section-2.2)). `aud`
  MAY be a single string or an array of strings.
- When the introspecting client fails authentication the endpoint returns HTTP
  401; implementations MUST surface a typed error carrying the OAuth `error`
  (e.g. `invalid_client`), `error_description`, and `error_uri` when present
  ([RFC 7662 §2.3](https://www.rfc-editor.org/rfc/rfc7662#section-2.3),
  [RFC 6749 §5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2)).
- The introspection endpoint URL SHOULD be obtained from the
  `introspection_endpoint` field of the Authorization Server Metadata / OIDC
  Discovery document rather than requiring manual configuration
  ([RFC 8414 §2](https://www.rfc-editor.org/rfc/rfc8414#section-2)).
- A client configured for signed responses MUST send
  `Accept: application/token-introspection+jwt` and MUST accept only an
  `application/token-introspection+jwt` response whose JWT has
  `typ: token-introspection+jwt`, an allowed asymmetric `alg` (the verify
  allowlist of [`config.md`](config.md#algorithm-allowlists) by default; a FAPI
  2.0 client passes PS256/ES256/EdDSA), a signature that verifies against the
  authorization server's keys, `iss` equal to its issuer, `aud` equal to the
  client's `client_id`, and an `iat`. The introspection response is the
  `token_introspection` claim, with the same `active` rule as above
  ([RFC 9701 §4–5](https://www.rfc-editor.org/rfc/rfc9701#section-5),
  FAPI 2.0 Message Signing §5.5.2). The discovery model carries
  `introspection_signing_alg_values_supported` (RFC 9701 §7).

**Worked example** — introspecting an active token with `client_secret_basic`
(`Authorization` is `Basic BASE64("s6BhdRkqt3" + ":" + "gX1fBat3bV")`):

```http
POST /introspect HTTP/1.1
Host: server.example.com
Accept: application/json
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

token=mF_9.B5f-4.1JqM&token_type_hint=access_token
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "active": true,
  "scope": "read write dolphin",
  "client_id": "l238j323ds-23ij4",
  "username": "jdoe",
  "token_type": "Bearer",
  "exp": 1419356238,
  "iat": 1419350238,
  "sub": "Z5O3upPC88QrAjx00dis",
  "aud": "https://protected.example.net/resource",
  "iss": "https://server.example.com/",
  "jti": "d3f5c9a1-2b7e-4c1a-9e8f-0a1b2c3d4e5f"
}
```

### Token Revocation

- Implementations MUST POST to the revocation endpoint as
  `application/x-www-form-urlencoded` with the `token` parameter (REQUIRED) and
  MAY include an optional `token_type_hint` (`access_token` or `refresh_token`)
  ([RFC 7009 §2.1](https://www.rfc-editor.org/rfc/rfc7009#section-2.1)). The
  server MAY use the hint to optimize lookup but MUST accept the request even if
  the hint is incorrect. An empty `token` MUST be a typed configuration error
  before any request (`CFG-012`): Python `InvalidArgumentError`, Go
  `revocation.ErrTokenRequired`, Rust `IdentityError::Configuration`.
- The revocation endpoint is protected; implementations MUST authenticate the
  revoking client and MUST support both `client_secret_basic`
  (HTTP Basic with URL-encoded `client_id:client_secret`) and
  `client_secret_post` (`client_id`/`client_secret` in the body)
  ([RFC 7009 §2.1](https://www.rfc-editor.org/rfc/rfc7009#section-2.1),
  [RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)).
  `client_secret_basic` MUST be the default.
- The server returns HTTP 200 regardless of whether the token was valid,
  expired, already revoked, or unknown, and MUST NOT differentiate between these
  cases; a client therefore cannot use revocation to probe token state (token
  scanning)
  ([RFC 7009 §2.1](https://www.rfc-editor.org/rfc/rfc7009#section-2.1),
  [RFC 7009 §2.2](https://www.rfc-editor.org/rfc/rfc7009#section-2.2)). A
  revocation success carries no response body, so implementations MUST treat any
  2xx response as success without requiring a body to parse.
- When the revoking client fails authentication the endpoint returns HTTP 401
  with `error=invalid_client`, and when it does not support revoking the
  presented token type it returns HTTP 400 with `error=unsupported_token_type`;
  implementations MUST surface a typed error carrying the OAuth `error`,
  `error_description`, and `error_uri` when present
  ([RFC 7009 §2.2.1](https://www.rfc-editor.org/rfc/rfc7009#section-2.2.1),
  [RFC 6749 §5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2)).
- The revocation endpoint URL SHOULD be obtained from the `revocation_endpoint`
  field of the Authorization Server Metadata / OIDC Discovery document rather
  than requiring manual configuration
  ([RFC 8414 §2](https://www.rfc-editor.org/rfc/rfc8414#section-2)).

**Worked example** — revoking a refresh token during logout with
`client_secret_basic` (`Authorization` is
`Basic BASE64("s6BhdRkqt3" + ":" + "gX1fBat3bV")`):

```http
POST /revoke HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

token=45ghiukldjahdnhzdauz&token_type_hint=refresh_token
```

```http
HTTP/1.1 200 OK
```

Revoking an access token uses the same request with
`token_type_hint=access_token`:

```http
POST /revoke HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

token=mF_9.B5f-4.1JqM&token_type_hint=access_token
```

```http
HTTP/1.1 200 OK
```

The same HTTP 200 is returned whether the presented token was still valid,
already expired, or previously revoked (RFC 7009 §2.1).

### Token Exchange

- Implementations MUST POST to the token endpoint as
  `application/x-www-form-urlencoded` with
  `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` and the token
  exchange parameters
  ([RFC 8693 §2.1](https://www.rfc-editor.org/rfc/rfc8693#section-2.1)):
  `subject_token` (REQUIRED) and `subject_token_type` (REQUIRED); the optional
  `actor_token` and its `actor_token_type` (REQUIRED when `actor_token` is
  present); and the optional `resource`, `audience`, `scope`, and
  `requested_token_type`. `resource` and `audience` MAY each appear more than
  once to name multiple targets.
- Impersonation vs. delegation semantics
  ([RFC 8693 §1.1](https://www.rfc-editor.org/rfc/rfc8693#section-1.1)):
  supplying only `subject_token` requests an **impersonation** token that
  represents the subject directly; supplying both `subject_token` and
  `actor_token` requests a **delegation** token that MAY carry an `act` claim
  identifying the acting party
  ([RFC 8693 §4.1](https://www.rfc-editor.org/rfc/rfc8693#section-4.1)).
- The type parameters carry one of the six token type identifier URIs
  ([RFC 8693 §3](https://www.rfc-editor.org/rfc/rfc8693#section-3)), which
  implementations MUST serialize verbatim:
  `urn:ietf:params:oauth:token-type:access_token`,
  `urn:ietf:params:oauth:token-type:refresh_token`,
  `urn:ietf:params:oauth:token-type:id_token`,
  `urn:ietf:params:oauth:token-type:saml1`,
  `urn:ietf:params:oauth:token-type:saml2`, and
  `urn:ietf:params:oauth:token-type:jwt`.
- The token endpoint is protected; implementations MUST authenticate the client
  and MUST support both `client_secret_basic` (the default) and
  `client_secret_post`
  ([RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)).
- A success response is an HTTP 200 JSON body
  ([RFC 8693 §2.2](https://www.rfc-editor.org/rfc/rfc8693#section-2.2)) carrying
  `access_token` (REQUIRED — the issued security token, regardless of its
  actual type), `issued_token_type` (REQUIRED — the URI of the issued token's
  type), and `token_type` (REQUIRED), plus the RECOMMENDED `expires_in` and the
  optional `scope` and `refresh_token`. `token_type` is `Bearer` for a bearer
  token or `N_A` when the issued token is not usable as a bearer token (e.g. a
  SAML assertion)
  ([RFC 8693 §2.2.1](https://www.rfc-editor.org/rfc/rfc8693#section-2.2.1)); the
  `issued_token_type` MAY differ from any `requested_token_type`.
- An error response is the standard OAuth token error
  ([RFC 8693 §2.2.2](https://www.rfc-editor.org/rfc/rfc8693#section-2.2.2),
  [RFC 6749 §5.2](https://www.rfc-editor.org/rfc/rfc6749#section-5.2)): the
  server returns HTTP 400 with `error` (e.g. `invalid_grant` for an expired
  `subject_token`, or `invalid_request` for a malformed request) plus optional
  `error_description` and `error_uri`; implementations MUST surface a typed
  error carrying these fields.

**Worked example** — an **impersonation** exchange trading a user access token
for a scoped-down access token targeting a downstream API, using
`client_secret_basic`:

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&subject_token=eyJhbGciOiJFUzI1NiJ9.subject.tok
&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
&audience=https%3A%2F%2Fapi.example.com
&scope=https%3A%2F%2Fapi.example.com%2Fread
```

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "access_token": "eyJhbGciOiJFUzI1NiJ9.impersonation.tok",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "https://api.example.com/read"
}
```

The `token_type=Bearer` marks the issued `access_token` as usable as a bearer
token (RFC 8693 §2.2.1).

A **delegation** exchange adds `actor_token` and its REQUIRED `actor_token_type`,
so the issued token can represent the actor acting on behalf of the subject
(RFC 8693 §1.1, §4.1):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded
Authorization: Basic czZCaGRSa3F0MzpnWDFmQmF0M2JW

grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange
&subject_token=eyJhbGciOiJFUzI1NiJ9.subject.tok
&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token
&actor_token=eyJhbGciOiJFUzI1NiJ9.actor.tok
&actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt
```

When the issued token is not a bearer token, the response instead carries
`token_type=N_A` (RFC 8693 §2.2.1):

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "access_token": "PHNhbWxwOlJlc3BvbnNl...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:saml2",
  "token_type": "N_A",
  "expires_in": 60
}
```

### DPoP

DPoP (Demonstrating Proof of Possession) binds an access token to a client-held
key pair so a stolen token cannot be replayed without the private key
(sender-constrained tokens).

- A DPoP proof is a compact-serialized JWS whose protected header MUST set
  `typ=dpop+jwt`, MUST use an asymmetric `alg` (symmetric algorithms such as
  `HS256` and the unsecured `none` MUST NOT be used), and MUST carry a `jwk`
  member holding the **public** key only — no private key material and no `x5c`
  or `x5t`
  ([RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449#section-4.2)).
- The proof payload MUST include `jti` (a unique value to prevent replay), `htm`
  (the request's HTTP method), `htu` (the request URI as scheme + authority +
  path, with any query and fragment removed), and `iat` (issued-at)
  ([RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449#section-4.2)).
- For a token request the proof is sent in the `DPoP` HTTP header and the `ath`
  claim is NOT included, because a token-request proof does not bind to an access
  token ([RFC 9449 §5](https://www.rfc-editor.org/rfc/rfc9449#section-5)).
- The authorization server binds the issued access token to the client key by
  returning `token_type=DPoP` and embedding a `cnf` claim whose `jkt` member is
  the RFC 7638 SHA-256 JWK Thumbprint of the client's public key
  ([RFC 9449 §6](https://www.rfc-editor.org/rfc/rfc9449#section-6),
  [RFC 7638 §3](https://www.rfc-editor.org/rfc/rfc7638#section-3)).
- For a protected-resource request the client MUST present the token with the
  `DPoP` authorization scheme (`Authorization: DPoP <access_token>`, NOT
  `Bearer`) and MUST include a fresh proof in the `DPoP` header carrying an `ath`
  claim equal to `BASE64URL(SHA-256(access_token))`
  ([RFC 9449 §7](https://www.rfc-editor.org/rfc/rfc9449#section-7),
  [RFC 9449 §4.2](https://www.rfc-editor.org/rfc/rfc9449#section-4.2)).
- When the server replies with HTTP 401, `error=use_dpop_nonce`, and a
  `DPoP-Nonce` response header, the client MUST retry with that nonce echoed in
  the proof's `nonce` claim, and SHOULD cache the nonce for subsequent requests
  to the same server
  ([RFC 9449 §8](https://www.rfc-editor.org/rfc/rfc9449#section-8)).
- Implementations MUST support generating DPoP key pairs for at least ES256
  (EC P-256) and RS256 (RSA ≥ 2048-bit)
  ([RFC 9449 §4.1](https://www.rfc-editor.org/rfc/rfc9449#section-4.1),
  [RFC 7518 §3.1](https://www.rfc-editor.org/rfc/rfc7518#section-3.1)), and
  SHOULD support loading and persisting keys as JWK or PEM so a key pair survives
  process restarts and can be rotated without invalidating already-issued bound
  tokens.
- A resource server validating a proof MUST check `typ`, `alg`, the embedded
  `jwk` (and verify the signature against it), `jti`, `htm`, `htu`, and `iat`
  (within an acceptance window), and optionally `ath` and `nonce`; a proof whose
  `htm` or `htu` does not match the actual request MUST be rejected
  ([RFC 9449 §4.3](https://www.rfc-editor.org/rfc/rfc9449#section-4.3)).

**Worked example** — a complete DPoP flow: key generation, a token request
carrying a proof, receipt of a DPoP-bound token, then a resource request with the
bound token.

A client generates an ES256 key pair and sends a token request. The proof is a
JWS whose decoded header and payload are (note `Authorization: DPoP` is absent on
the token request; the proof itself proves possession):

```http
POST /token HTTP/1.1
Host: server.example.com
Content-Type: application/x-www-form-urlencoded
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2Iiwiandr...<signature>

grant_type=client_credentials
```

```jsonc
// decoded DPoP proof header (RFC 9449 §4.2)
{ "typ": "dpop+jwt", "alg": "ES256", "jwk": { "kty": "EC", "crv": "P-256", "x": "...", "y": "..." } }
// decoded DPoP proof payload (RFC 9449 §5) — no ath on a token request
{ "jti": "e1j3V_bKic8-LAEB", "htm": "POST", "htu": "https://server.example.com/token", "iat": 1732200000 }
```

The server issues a DPoP-bound token, marked by `token_type=DPoP` and a
`cnf.jkt` equal to the RFC 7638 thumbprint of the client's public key
(RFC 9449 §6):

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "access_token": "eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9...",
  "token_type": "DPoP",
  "expires_in": 3600
}
```

```jsonc
// decoded access token payload — cnf.jkt binds the token to the key (RFC 9449 §6, RFC 7638)
{ "sub": "user-123", "cnf": { "jkt": "x4bBYZ9vUTI9MboLfj1FuSMrI-sh5I8nTTPhZCHmDac" } }
```

To call a protected resource the client presents the token with the `DPoP`
scheme (NOT `Bearer`) and a fresh proof whose `ath` binds it to that token
(RFC 9449 §7):

```http
GET /protectedresource HTTP/1.1
Host: resource.example.com
Authorization: DPoP eyJhbGciOiJFUzI1NiIsInR5cCI6ImF0K2p3dCJ9...
DPoP: eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2Iiwiandr...<signature>
```

```jsonc
// decoded resource-request proof payload (RFC 9449 §7) — ath = BASE64URL(SHA-256(access_token))
{ "jti": "-BwC3ESc6acc2lTc", "htm": "GET", "htu": "https://resource.example.com/protectedresource",
  "iat": 1732200100, "ath": "yRhCjMZbSgJuej6MpSmViNnUiiuiK_CT3FHQXkjq7vk" }
```

The key difference from Bearer usage (RFC 6750): a Bearer token is presented
alone with `Authorization: Bearer <token>` and anyone holding the token can use
it, whereas a DPoP-bound token requires `Authorization: DPoP <token>` *plus* a
signed proof of the bound private key on every request, so a leaked token is
useless without the key.

## Machine-Readable Schema

The status table above is also expressed per-capability for tooling (status generators, CI gates, docs site):

```yaml
capabilities:
  - name: "OIDC Discovery"
    tier: core
    spec_ref: "OpenID Connect Discovery 1.0"
    vectors_file: "spec/vectors/discovery.json"
    languages:
      python: { status: in-progress }
      go: { status: implemented }
      rust: { status: implemented }
```
