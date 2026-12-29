# ID Token Validation

First-class validation of OpenID Connect ID Tokens. `validate_id_token` runs
the standard JWT validation (signature via discovery/JWKS, `iss`, `aud`,
`exp`) and then enforces the ID-token profile of OIDC Core 1.0 §3.1.3.7 /
§3.3.2.11 on top:

- **`iss`** — always checked. With discovery it must equal the discovered
  issuer; with `perform_disco=False`, `token_validation_config.issuer` is
  required and a config without one raises `ConfigurationException`
  (§3.1.3.7 step 2).
- **Kind of token** — another kind of JWT from the same issuer is refused
  (RFC 8725 §3.12): one whose `typ` names it (`at+jwt`, `logout+jwt` and the
  others listed under [Token type](token-validation.md#token-type)), or a
  Logout Token, recognised by its `events` claim. An ID Token with `typ` `JWT`,
  an unknown `typ` or none is accepted. The error is
  `IdTokenValidationException` with the `validation_kind`
  `TokenValidationErrorKind.TOKEN_TYPE`. `check_token_kind=False` on the config
  turns this off.
- **`exp` / `iat`** — required, always (§2). A missing one raises
  `IdTokenMissingClaimError`, whose `claim` is an `IdTokenRequiredClaim`.
- **`sub`** — required and non-empty, always.
- **`aud`** — required, always (§2): a token with no audience is rejected even
  without a `client_id`. Every audience must be your `client_id` or one you
  list in `trusted_audiences=`, always (§3.1.3.7 step 3). The list only adds
  trusted audiences; it cannot turn the check off, and it must be a list, not
  a single string. A single-audience token equal to your `client_id` needs no
  list.
- **`azp`** — ignored by default. When you pass `validate_azp=True`, a
  multi-audience token must carry `azp`, and a present `azp` must equal your
  `client_id` (taken from `token_validation_config.audience`). OIDC Core 1.0
  errata set 2 makes neither a MUST (§3.1.3.7 steps 4-5) and §2 tells relying
  parties that use no extensions to ignore `azp`, so the default accepts
  cross-client tokens such as Google's, where `aud` is your backend and `azp`
  is the mobile client that obtained the token.
  `validate_azp=True` needs a `client_id`: without
  `token_validation_config.audience` it raises `AzpRequiresClientIdError` (a
  `ConfigurationException`) before any token is fetched or read. With
  `validate_azp` off, any audience in `trusted_audiences` is accepted with no
  `azp` check, so a relying party that trusts extra audiences should pass
  `validate_azp=True`.
- **`nonce`** — `nonce=` is a required argument: the value you sent on the
  authorization request, or `None` when you sent none. A string means the
  claim must be present and equal (compared in constant time; §3.1.3.7 step
  11, §3.2.2.11 step 2). `None` means a token carrying a `nonce` is rejected,
  since §2 requires a present `nonce` to equal the value sent. For an ID Token
  returned by a token refresh, pass `RefreshNonce(original)`: the `nonce` may
  be absent, and if present must equal the original authentication's nonce
  (§12.2). A nonce rejection raises `IdTokenNonceError`.
- **Refresh continuity** — for an ID Token returned by a token refresh, pass
  `original_claims=`, the claims `validate_id_token` returned for the ID Token
  of the original authentication. The refreshed token must keep the original
  `iss`, `sub` and `aud` (compared as a set), its `iat` must not be earlier
  than the original's, and if it carries `auth_time`, that must be the time
  of the original authentication: equal to the original's `auth_time`, or,
  when the original has none, no later than the original's `iat` (a present
  `"auth_time": null` fails). A refresh
  therefore cannot pass a `max_age` check as a new login (§12.2). `azp` is not
  compared: §12.2 sets no base rule for it. A broken rule raises
  `IdTokenRefreshContinuityError`, whose `claim` (a `RefreshContinuityClaim`)
  names it; `original_claims` that are not an ID Token's claims raise
  `ConfigurationException` before the token is read.
- **`auth_time` / `max_age`** — when you pass `max_age=`, `auth_time` must be
  present and recent enough (`now - auth_time <= max_age + leeway`).
- **`at_hash` / `c_hash`** — when you pass `access_token=` / `code=`, the
  hash claim must be present and match the value's left-half hash, computed
  under the token's signature-verified header `alg`. An unmappable algorithm
  fails closed. Presence is required because a value returned in the same
  authorization response as the ID Token (`id_token token`, `code id_token`,
  `code id_token token`) must be bound (§3.2.2.10, §3.3.2.11). An ID Token from
  the token endpoint may omit `at_hash` (§3.1.3.6): pass
  `access_token_issued_with_id_token=False` (or `code_issued_with_id_token=False`)
  when the value did not come back with the ID Token, and an absent claim is
  accepted while a present one must still match.

- **MAC-signed ID Tokens** — `client_secret_key=` verifies an HS256, HS384 or
  HS512 ID Token with your client secret. See
  [below](#mac-signed-id-tokens).

The other optional checks activate only when you supply the corresponding argument,
so validation is exactly as strict as the flow you are running. Set
`token_validation_config.audience` to your `client_id`.

```python
from py_identity_model import TokenValidationConfig, validate_id_token

claims = validate_id_token(
    id_token,
    TokenValidationConfig(perform_disco=True, audience=CLIENT_ID, issuer=ISSUER),
    issuer=ISSUER,
    trusted_audiences=["https://api.example.com"],  # other audiences you trust
    validate_azp=True,             # opt in to the azp rules
    nonce=expected_nonce,          # from the authorization request
    access_token=access_token,     # bind at_hash (hybrid/implicit)
    code=authorization_code,       # bind c_hash (hybrid)
    max_age=300,                   # require a recent authentication
)
```

Profile failures raise `IdTokenValidationException`; standard JWT failures
raise `TokenValidationException`. The former subclasses the latter, so
`except TokenValidationException` fails closed on both. An untrusted audience
raises `UntrustedAudienceException`, a subclass of
`IdTokenValidationException` whose `details["untrusted_audiences"]` lists the
rejected values.

## MAC-signed ID Tokens

If your client registered `id_token_signed_response_alg` as `HS256`, `HS384`
or `HS512`, the provider signs its ID Tokens with your client secret instead of
a published key (OIDC Core §3.1.3.7 step 8, §10.1). Pass the secret and the
registered algorithm as a `ClientSecretKey`:

```python
from py_identity_model import (
    ClientSecretKey,
    TokenValidationConfig,
    validate_id_token,
)

claims = validate_id_token(
    id_token,
    TokenValidationConfig(perform_disco=True, audience=CLIENT_ID, issuer=ISSUER),
    issuer=ISSUER,
    nonce=expected_nonce,
    client_secret_key=ClientSecretKey(CLIENT_SECRET, "HS256"),
)
```

- It is opt in. Without `client_secret_key`, an HS* ID Token is rejected.
- Only the registered algorithm is accepted. An RS256 token, or another HS*
  one, is rejected.
- The provider's JWK Set is not fetched, so a public key is never used as a MAC
  key (RFC 8725 §3.1). With discovery on, only the issuer comes from the
  discovery document.
- The key is the UTF-8 octets of the secret and must be at least 256, 384 or
  512 bits for HS256, HS384 or HS512 (RFC 7518 §3.2). A shorter secret raises
  `WeakClientSecretError` when the `ClientSecretKey` is built.
- `client_secret_key` cannot be combined with `TokenValidationConfig.key`, or
  with an `algorithms` list that leaves out the registered algorithm: both
  raise `InvalidArgumentError` before any request. So does passing the raw
  secret instead of a `ClientSecretKey`.
- Every other ID Token check runs as usual.

## Other languages

The Go library ships the same profile as
[`pkg/idtoken`](https://github.com/jamescrowley321/identity-model/tree/main/go/pkg/idtoken)
(`ValidateIDToken` / `ValidateClaims`) and the Rust library as
[`validate_id_token`](https://docs.rs/rs-identity-model) with
`IdTokenValidationOptions`; all three are driven by the shared conformance
vectors. MAC-signed ID Tokens are Python only for now
([#1358](https://github.com/jamescrowley321/identity-model/issues/1358)). All three require the OP issuer: Go refuses a missing, empty or blank
`WithIssuer` with `idtoken.ErrIssuerRequired`, and Rust a missing, empty or
blank base `ValidationOptions` issuer with `IdentityError::IdTokenIssuerRequired`,
in both cases before any key is fetched. Go and Rust also require the client
id, on the claim-level validators too: Go `ValidateIDToken` and `ValidateClaims`
refuse a missing or empty `WithClientID` with `idtoken.ErrClientIDRequired`, and
Rust `validate_id_token_claims` refuses an options set with no `client_id`
(`validate_id_token` one with neither a `client_id` nor a base audience) with
`IdentityError::IdTokenClientIdRequired`, before any claim is read. Trusted
audiences never stand in for the client id.

## Sync API

::: py_identity_model.sync.id_token.validate_id_token

## Async API

::: py_identity_model.aio.id_token.validate_id_token

## Client secret key

::: py_identity_model.core.client_secret_key.ClientSecretKey

## Claim-level building block

For callers that verify the JWT themselves, the profile checks are available
as a pure function over an already-validated claim set:

::: py_identity_model.core.id_token_logic.validate_id_token_claims

::: py_identity_model.core.id_token_logic.RefreshNonce

::: py_identity_model.core.id_token_logic.check_refresh_continuity

## Exceptions

::: py_identity_model.exceptions.IdTokenValidationException

::: py_identity_model.exceptions.UntrustedAudienceException

::: py_identity_model.exceptions.IdTokenMissingClaimError

::: py_identity_model.exceptions.IdTokenNonceError

::: py_identity_model.exceptions.IdTokenRequiredClaim

::: py_identity_model.exceptions.IdTokenRefreshContinuityError

::: py_identity_model.exceptions.RefreshContinuityClaim

::: py_identity_model.exceptions.WeakClientSecretError
