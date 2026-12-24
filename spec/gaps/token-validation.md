# Gap table: token validation

Rule-by-rule comparison of what the specifications require of a party that validates a JWT
access token, an ID Token or a Logout Token against what `release/v5` does, and against the
API design (`spec/design.md`, sections 4.1, 4.2, 4.4, 4.6, 4.7 and 4.10; identity-brain#186,
step 2). This document changes no code and proposes none.

| | |
|---|---|
| Measured | 2026-12-24 |
| Python read at | `release/v5` commit `4ec3b73802fc896a4c9e8b7841e91d706c2836e4` |
| Rules from | codecite corpus `identity`, indexed 2026-12-05T20:04:53Z (19.1 days old on the day of measurement; 59 sources). `codecite corpora` reports it stale only because the indexed identity-model checkout moved; the specification documents are pinned by content hash and every citation below carries that pin |
| Languages | Python only. Go and Rust were not examined |

**Scope.** What `validate_token`, `validate_id_token` and `validate_logout_token` check, and
the rules that keep one kind of JWT from being accepted as another. Signature algorithms and
key strength are the algorithm policy (design 4.5, identity-brain#191) and are listed only
where a rule here names one. Fetching and caching keys, the sender-constraint check
(`cnf`), and the authorization callback are other capabilities; the last two have tables
already (`client-auth-token-binding.md`, `authorization-callback.md`). Rules that need a value
from another step are marked *tie*.

Every document asked for is in the corpus. One more was read because the code cites it:
RFC 9701 section 8.1, the source of the `typ` check in `validate_token`.

**How to read the tables.**

- *Citation* is the pinned citation exactly as codecite prints it. A rule has no identifier of
  its own, so a row is the citation plus the rule's words.
- *Strength* is the keyword in the text. `prose` means the rule is written without an uppercase
  BCP 14 keyword and was found by reading the section.
- *Owner* is the layer the design assigns: **protocol** (decidable from one call's arguments),
  **flow** (needs a value from an earlier step, or decides whom to trust), **caller** (the
  application or its middleware: storage, sessions, HTTP responses, policy), **not ours** (a
  rule for the party that issues the token).
- *Today* is one of **met**, **not met**, **caller** (met only if the caller remembers to), or
  **cannot tell**. `(run)` means the behaviour was observed with a throwaway
  `uv run python` check on the commit above; everything else was verified by reading the code.
  Every run used `perform_disco=False` with a key passed in. The discovery path was read, not
  run.
- Paths: `core/` is `py/src/py_identity_model/core/`, `sync/` is
  `py/src/py_identity_model/sync/`, and `middleware.py` is
  `py/packages/fastapi-identity-model/fastapi_identity_model/middleware.py`.
- "The base decode" is `decode_and_validate_jwt` (`core/jwt_helpers.py:333`), which all three
  validators reach through `_validate_jwt_without_binding` (`sync/token_validation.py:540`).

**Tally.** 90 rows: 52 protocol, 14 flow, 13 caller and 11 not ours, counted by the first
owner named in a row.

## RFC 7519 and RFC 7515

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` | If any of the listed steps fail, the JWT MUST be rejected, that is, treated by the application as an invalid input | MUST | protocol | **met** for a string: every malformed shape raises `MalformedTokenException` (`core/parsers.py:162-184`) (run). **Not met** for a non-string: `None` and `123` raise a plain `TypeError` from the log line (`logging_utils.py:79`, reached from `sync/token_validation.py:565`) (run); `b"abc"` raises the typed error (run) | A caller mistake is not a typed error (design 4.4) |
| `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` | Steps 1 to 4, 9 and 10: at least one period; header and claims are base64url without line breaks, whitespace or other characters, and are JSON objects | MUST (by the sentence above) | protocol | **met**: a trailing newline, a leading space and a padded signature are refused (run) | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` | Step 5: the header includes only parameters that are understood, or that are specified as ignored when not understood | MUST | protocol | **met** through `crit`; see the `#section-4.1.11` row | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` | Steps 6 and 7: decide whether the JWT is a JWS or a JWE and validate it accordingly | MUST | protocol | JWS only. A five-part token is refused as malformed: "compact JWS must have 3 segments, got 5" (run) | The refusal does not say encryption is unsupported |
| `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` | Step 8: a `cty` of `JWT` means the message is a nested JWT; go back to step 1 with it | MUST | protocol | **not met**: a signed token with `cty: JWT` and a JSON claims payload is accepted as an ordinary token (run). The header is not looked at | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` | Unless the algorithms used are acceptable to the application, it SHOULD reject the JWT (also `rfc7515@sha256:88fcf41b0471#section-5.2`) | SHOULD | protocol: the algorithm policy | **met**: the header `alg` must be in the caller's list or the default list (`core/token_validation_logic.py:234-270`) (run) | Fixed default list (design 4.5) |
| `rfc7519@sha256:d0ca0d6c6f8b#section-4` | Claim names MUST be unique; reject duplicates or use a parser that keeps the last | MUST | protocol | **met** by the second option: a payload with two `iss` members validates on the last (run) | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-4` | Claims that are not understood MUST be ignored | MUST | protocol | **met** | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-4.1.3` | A recipient that does not identify itself with a value in a present `aud` MUST reject the JWT | MUST | protocol: the expected audience is an argument | **met** when `audience` is set, and when it is `None` and the token has an `aud` (run). `audience=""` and `audience=[]` do not mean "unset": see gap 3 | The expected audience is optional and its empty forms disagree |
| `rfc7519@sha256:d0ca0d6c6f8b#section-4.1.4` | The current time MUST be before `exp`; the value MUST be a NumericDate | MUST | protocol | **met**: `exp` equal to now is refused; a string is refused with `NumericDateClaimError` (`core/jwt_helpers.py:136-150`) (run). `verify_exp: False` is a configuration error (run) | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-4.1.4` | Implementers MAY provide some small leeway, usually no more than a few minutes | MAY | caller: a policy | **met** as an option: `leeway`, default none (`core/validators.py:262-281`). It has no upper bound: `leeway=1e9` accepts a token that expired eleven days ago (run) | A default exists; see the design points |
| `rfc7519@sha256:d0ca0d6c6f8b#section-4.1.5` | The current time MUST be at or after `nbf`; NumericDate | MUST | protocol | **met** (run) | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-4.1.6` | `iat` MUST be a NumericDate | MUST | protocol | **met**. An `iat` in the future is also refused (run), which the section does not ask for | None |
| `rfc7519@sha256:d0ca0d6c6f8b#section-5.1` | `typ` is ignored by JWT implementations; any processing of it is performed by the JWT application | prose | protocol: each validator is the application for its kind | See the RFC 8725 `#section-3.12` rows | — |
| `rfc7515@sha256:88fcf41b0471#section-5.2` | Step 8: `alg` MUST be present and MUST accurately represent the algorithm used (also `#section-10.6`) | MUST | protocol | **met**: a header without `alg` is refused (run); verification is pinned to the header's `alg` (`core/jwt_helpers.py:226-256`) | None |
| `rfc7515@sha256:88fcf41b0471#section-5.2` | At least one signature MUST validate, or the JWS MUST be considered invalid | MUST | protocol | **met**, raising `SignatureVerificationException` (`core/jwt_helpers.py:433-438`) | None |
| `rfc7515@sha256:88fcf41b0471#section-4` | Header parameter names MUST be unique; parameters not understood MUST be ignored unless listed in `crit` | MUST | protocol | **met**; `jku`, `jwk` and `x5u` in a header are ignored and never followed (run) | None |
| `rfc7515@sha256:88fcf41b0471#section-4.1.11` | `crit` MUST be understood and processed: an extension named there that is not understood makes the JWS invalid | MUST | protocol | **met** by PyJWT 2.15: an unknown extension, an empty list and a list naming `alg` are refused for all three validators (run). The refusal is `MalformedTokenException` with the catch-all kind | None |

## RFC 8725

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8725@sha256:7f93df8a106c#section-3.1` | Libraries MUST enable the caller to specify a supported set of algorithms and MUST NOT use any other | MUST, MUST NOT | protocol | **met**: `algorithms`, or the default list when `None`; an empty list is a configuration error (`core/token_validation_logic.py:227-231`) (run) | Fixed default list (design 4.5) |
| `rfc8725@sha256:7f93df8a106c#section-3.1` | The `alg` header MUST name the algorithm that is used | MUST | protocol | **met** (`core/jwt_helpers.py:242-256`) | None |
| `rfc8725@sha256:7f93df8a106c#section-3.1` | Each key MUST be used with exactly one algorithm, checked when the operation is performed | MUST | protocol | **met**: a key's declared `alg` must equal the header's (run by the same path), and in discovery mode the pairing is recorded on the cache after every check has passed (`sync/token_validation.py:602`, `sync/id_token.py:163`). Read, not run | The record lives on the validation cache, a value (design 4.1) |
| `rfc8725@sha256:7f93df8a106c#section-3.2` | JWT libraries SHOULD NOT consume JWTs using `none` unless explicitly requested by the caller | SHOULD NOT | protocol | **met**: refused by default with kind `alg_none` (run). Listing `none` explicitly raises a bare `NotImplementedError` from PyJWT (run): it fails closed, untyped | A caller mistake is not a typed error |
| `rfc8725@sha256:7f93df8a106c#section-3.2` | Applications MUST allow only current algorithms and MUST be designed for cryptographic agility | MUST | protocol: the algorithm policy | A fixed list (`core/jwt_signing.py:46`) | identity-brain#191 |
| `rfc8725@sha256:7f93df8a106c#section-3.3` | All cryptographic operations MUST be validated, for nested JWTs the inner and the outer | MUST | protocol | Nested JWTs are not supported; see the RFC 7519 `#section-7.2` step 8 row | None |
| `rfc8725@sha256:7f93df8a106c#section-3.4` | Elliptic-curve inputs MUST be validated | MUST | protocol | **cannot tell**: left to the `cryptography` package; not read | None |
| `rfc8725@sha256:7f93df8a106c#section-3.5` | Human-memorizable passwords MUST NOT be used directly as an HMAC key | MUST NOT | caller (the secret) and protocol (a floor) | An `oct` key shorter than the hash is refused (`core/jwt_helpers.py:291-293`). Read, not run | None |
| `rfc8725@sha256:7f93df8a106c#section-3.7` | Implementations MUST use UTF-8 and admit no other Unicode encoding | MUST | protocol | **cannot tell**: not run | None |
| `rfc8725@sha256:7f93df8a106c#section-3.8` | When a JWT contains `iss`, the application MUST validate that the keys belong to that issuer, or reject | MUST | flow: decides whom to trust | **met** in discovery mode: keys come from the expected issuer's own metadata and `iss` must equal it (`core/token_validation_logic.py:443-448`). **Caller** in manual mode for `validate_token`: `issuer=None` is accepted, `iss` is then not compared, and a token with no `iss` validates (run). `validate_id_token` and `validate_logout_token` refuse a manual config without an issuer (`core/id_token_logic.py:227-251`) (run) | A skipped check is the default for one of three validators |
| `rfc8725@sha256:7f93df8a106c#section-3.8` | When a JWT contains `sub`, the application MUST validate that it is a valid subject, or issuer and subject pair | MUST | caller: only the application knows its subjects | **caller**: `subject` compares one expected value (`core/jwt_helpers.py:407-413`) (run); `claims_validator` covers the rest | None |
| `rfc8725@sha256:7f93df8a106c#section-3.9` | If the issuer issues JWTs for more than one party, the recipient MUST validate the audience and MUST reject a JWT whose `aud` is absent or not its own | MUST | protocol | **met** for ID Tokens and Logout Tokens: absent, `null` and empty `aud` are refused (run). **Caller** for `validate_token`: with `audience=None` a token without `aud` is accepted (run) | A skipped check is the default |
| `rfc8725@sha256:7f93df8a106c#section-3.10` | Applications SHOULD protect against received claims that make the server fetch a URL | SHOULD | protocol | **met**: no header or claim is used as a URL (run for `jku`, `x5u`) | None |
| `rfc8725@sha256:7f93df8a106c#section-3.11` | Explicit typing is RECOMMENDED for new uses of JWTs; validation rules can specify checking the type | RECOMMENDED | not ours (the issuer chooses); protocol reads `typ` | Only `validate_token` reads `typ` (`core/token_validation_logic.py:342-366`) | See the next two rows |
| `rfc8725@sha256:7f93df8a106c#section-3.12` | If one issuer can issue more than one kind of JWT, the validation rules for those JWTs MUST be written such that they are mutually exclusive, rejecting JWTs of the wrong kind (also `#section-2.8`) | MUST | protocol: each validator sees the whole token | **not met**. `validate_id_token` accepts a Logout Token, typed `logout+jwt` or untyped; a token typed `at+jwt`, `dpop+jwt` or `secevent+jwt`; and a Logout Token under `RefreshNonce` (run). `validate_logout_token` accepts a token typed `at+jwt` or `JWT` (run). `validate_token` refuses six `typ` values (`exceptions.py:449-467`) and accepts an untyped Logout Token and an ID Token typed `JWT` whose `aud` it expects (run). Neither `sync/id_token.py` nor `sync/logout.py` reads `typ` | Known lead 1; gap 1 |
| `rfc8725@sha256:7f93df8a106c#section-3.12` | The strategies: distinct `typ`, required claims, required header parameters, keys, `aud` values, issuers | prose | protocol | Two are in use: the `typ` block list in `validate_token`, and `nonce` prohibited in a Logout Token. The second works only in one direction; see the Back-Channel Logout `#section-4.1` row | — |

## RFC 9068 and RFC 9701

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9068@sha256:03f9f0f20908#section-4` | The resource server MUST verify that `typ` is `at+jwt` or `application/at+jwt` and reject tokens carrying any other value | MUST | protocol | **not met** as written. `typ` is checked against a list of six other kinds; `JWT`, `id_token+jwt`, `foo`, a number, and no `typ` at all are accepted (`core/token_validation_logic.py:342-366`) (run). Case and the `application/` prefix are handled (run) | The design does not say whether `validate_token` is this profile; see the design points |
| `rfc9701@sha256:6210addcc742#section-8.1` | Resource servers MUST check the `typ` header of JWT access tokens and ensure all minimally required claims for a valid access token are present | MUST | protocol | The first half is the block list above. The second: `exp` and `iat` only (`core/token_validation_logic.py:371`) | Same |
| `rfc9068@sha256:03f9f0f20908#section-2.2` | `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti` are REQUIRED | REQUIRED | not ours (the issuer); protocol requires them present | `exp` and `iat` are required always (run). `iss` and `aud` are required only when the caller configured an expected value (run). `sub`, `client_id` and `jti` are never required: a token without each validates (run) | A profile half applied |
| `rfc9068@sha256:03f9f0f20908#section-4` | The issuer identifier MUST exactly match `iss` | MUST | protocol; flow supplies the value in discovery mode | **met** when an issuer is expected: a trailing slash is a mismatch (run). **Caller** in manual mode, as in the RFC 8725 `#section-3.8` row. In discovery mode `token_issuers` replaces the discovery issuer with a caller's list (`core/token_validation_logic.py:420-448`); read, not run | A check the caller can leave out |
| `rfc9068@sha256:03f9f0f20908#section-4` | `aud` MUST contain an identifier the resource server expects for itself, or the token MUST be rejected | MUST | protocol | **met** when `audience` is set: any one match is enough, and other audiences are allowed (run), which is what this text asks. **Caller** otherwise | Optional input; gap 3 |
| `rfc9068@sha256:03f9f0f20908#section-4` | The signature MUST be validated with the header's `alg`; `none` MUST be rejected; the keys MUST be the authorization server's | MUST | protocol; flow for whose keys | **met** (run); keys as in the RFC 8725 `#section-3.8` row | None |
| `rfc9068@sha256:03f9f0f20908#section-4` | The current time MUST be before `exp` | MUST | protocol | **met** (run) | None |
| `rfc9068@sha256:03f9f0f20908#section-4` | If encryption was negotiated and the token is not encrypted, the resource server SHOULD reject it | SHOULD | protocol | Not supported: there is no encryption input | None |
| `rfc9068@sha256:03f9f0f20908#section-4` | Errors MUST be handled as in RFC 6750 section 3.1, with `invalid_token` | MUST | caller: the HTTP response | **met** in the fastapi middleware (`middleware.py:144`); not read further | None |
| `rfc9068@sha256:03f9f0f20908#section-4` | Authorization claims SHOULD be used, with other context, to decide whether the call is authorized | SHOULD | caller | **caller**: `claims_validator`, with `require_scopes`, `require_claims` and `require_claim_value` as helpers (`core/claims_validation.py:145-215`) | None |
| `rfc9068@sha256:03f9f0f20908#section-2.1` | JWT access tokens MUST be signed, MUST NOT use `none`, MUST carry the media type in `typ`; RS256 MUST be supported | MUST, MUST NOT | not ours; protocol supports RS256 | RS256 is in the default list | — |
| `rfc9068@sha256:03f9f0f20908#section-5` | The authorization server MUST use a distinct `aud` for access tokens for distinct resources. Prose: the explicit typing "helps the resource server to distinguish between JWT access tokens and OpenID Connect ID Tokens" | MUST, prose | not ours; the prose is the reason for the `typ` rule | See the `typ` row | — |
| `rfc9068@sha256:03f9f0f20908#section-6` | The client MUST NOT inspect the content of the access token | MUST NOT | caller | **caller**: nothing in the client-side API decodes an access token; `validate_token` is for a resource server and does not say so in its signature | None |

## OpenID Connect Core: the ID Token

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 1: decrypt an encrypted ID Token; if encryption was negotiated and the token is not encrypted, the RP SHOULD reject it | SHOULD | protocol | Not supported; a JWE is refused as malformed (run) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 2: the issuer identifier MUST exactly match `iss` | MUST | flow: the expected issuer is in the flow state (design 4.2) | **met**, raising. A manual config must name an issuer (run). It may name a list, and any entry matches (run), though an ID Token has one expected issuer | An any-of list where the rule has one value |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 3: `aud` MUST contain the `client_id`; the token MUST be rejected if it lists audiences the client does not trust | MUST | protocol; flow supplies the `client_id` | **met**, raising: an extra audience outside `trusted_audiences` is `UntrustedAudienceException` (`core/id_token_logic.py:201-224`) (run). With no `client_id` configured every token fails, as an audience mismatch (run), not as a configuration error; `validate_logout_token` reports the same mistake as a configuration error | Two answers to one mistake; gap 3 |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Steps 4 and 5: with extensions that add `azp`, validate it as they say; this MAY include that a present `azp` SHOULD be the `client_id` | SHOULD, MAY | caller: a policy | **met** as an option, `validate_azp`, default `False` (`core/id_token_logic.py:299-319`): a foreign `azp` is accepted by default and refused when the option is set (run) | A default for a choice the text leaves open; see the design points |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 6: the signature MUST be validated with the header's `alg` and the issuer's keys (TLS MAY stand in for it at the token endpoint) | MUST, MAY | protocol; flow for whose keys | **met**: always verified; the MAY is not offered | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 7: `alg` SHOULD be RS256 or the registered `id_token_signed_response_alg` | SHOULD | flow: the registered value is client configuration | **not met** as a SHOULD: any algorithm in `algorithms` passes, and nothing reads `id_token_signing_alg_values_supported` or a registered value (no occurrence under `sync/` or in the two logic modules) | No input for the registered algorithm |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 8: for an HMAC `alg`, the key is the UTF-8 octets of the `client_secret` | prose | protocol | **caller**, manual mode only: an `oct` key with `algorithms=["HS256"]` validates (run); without the explicit list HS256 is refused (run). Discovery mode has no secret input | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 9: the current time MUST be before `exp` | MUST | protocol | **met**; `exp` and `iat` must be present (`core/id_token_logic.py:534-536`) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 10: `iat` can be used to reject tokens issued too far from the current time; the range is client specific | prose | caller: a policy | **not met**: no input. An ID Token issued ten years ago with a future `exp` is accepted (run) | No policy input |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 11: if a nonce was sent, `nonce` MUST be present and equal to it (also `#section-2`: a present `nonce` MUST equal the value sent) | MUST | flow: the nonce is in the flow state. *Tie* to the authorization request | **met**, raising `IdTokenNonceError`, compared in constant time (`core/id_token_logic.py:403-434`). `nonce` is a required keyword with no default; `None` means none was sent and a token that carries one is refused; `""` is a configuration error (run) | None. This is the shape design 4.10 asks for |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 11: the client SHOULD check the nonce for replay; the method is client specific | SHOULD | caller: storage | **caller**; nothing in the library | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 12: if `acr` was requested, the client SHOULD check the asserted value is appropriate | SHOULD | flow: what was requested is in the request. *Tie* | **not met**: no input; `acr: "0"` is accepted (run). `claims_validator` can do it by hand | No owner in the library |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 13: if `auth_time` was requested, also through `max_age`, the client SHOULD check it (also `#section-2`: with `max_age`, `auth_time` is REQUIRED) | SHOULD, REQUIRED | flow: `max_age` is in the request. *Tie* | **caller**: `max_age` is an argument; when passed, `auth_time` must be present and recent (`core/id_token_logic.py:556-569`) (run). A string `max_age` raises a plain `TypeError` after the signature is verified (run); a negative one refuses every token (run) | The design's flow state does not carry `max_age`; see the design points |
| `openid-connect-core-1_0@sha256:4d016752a645#section-2` | `iss`, `sub`, `aud`, `exp` and `iat` are REQUIRED | REQUIRED | not ours; protocol requires them present | **met**: each absence raises (`core/id_token_logic.py:534-547`) (run for `aud`) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-2` | `sub` MUST NOT exceed 255 ASCII characters | MUST NOT | not ours | A 300-character `sub` is accepted (run) | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-2` | ID Tokens MUST be signed; `none` MUST NOT be used unless no ID Token comes from the authorization endpoint and the client registered `none` | MUST, MUST NOT | protocol | **met**: `none` is refused; the exception for `none` is not offered | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-2` | ID Tokens SHOULD NOT use `x5u`, `x5c`, `jku` or `jwk` | SHOULD NOT | not ours | Present ones are ignored (run) | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-2` | Claims that are not understood MUST be ignored; `azp` is to be ignored by implementations that use no extensions | MUST, prose | protocol | **met** | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.8` | In the code flow, the client MAY use a present `at_hash` to validate the access token | MAY | flow: has both tokens | **caller**: checked only when `access_token` is passed. A wrong `at_hash` is accepted when it is not (run) | A flow has the access token and can always check |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.2.2.9` | To validate an access token issued with an ID Token the client SHOULD hash it; `at_hash` MUST match | SHOULD, MUST | flow | **met** when `access_token` is passed (`core/id_token_logic.py:329-371`); hash by the header's `alg`, constant time | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.3.2.11` | `at_hash` is REQUIRED when the ID Token comes from the authorization endpoint with an access token; `c_hash` when it comes with a code | REQUIRED | flow: knows the response type that was requested | **met** when the value is passed: absence is refused unless `access_token_issued_with_id_token` or `code_issued_with_id_token` is `False` (run). Either flag without its value does nothing (run) | An option that can do nothing |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.3.2.10` | To validate a code issued with an ID Token the client SHOULD hash it; a present `c_hash` MUST match | SHOULD, MUST | flow. *Tie* to the callback | **caller**: only when `code` is passed; a wrong `c_hash` is accepted when it is not (run) | Hybrid is not in the 5.0 flow scope |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.2.2.11` | Implicit: validate as in the code flow; the signature MUST be checked; `nonce` MUST be checked (`#section-3.2.2.10`: `nonce` is REQUIRED in this flow) | MUST | flow | **caller**: the same function; nothing knows the flow is implicit, so `nonce=None` is allowed | Not in the 5.0 flow scope |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.3.3.6` | Hybrid: `iss` and `sub` MUST be identical in the ID Token from the authorization endpoint and the one from the token endpoint | MUST | flow: two tokens from two steps | **caller**: `subject` on the second call can carry the first token's `sub` (run for a mismatch) | No owner in the library |
| `openid-connect-core-1_0@sha256:4d016752a645#section-12.2` | A refreshed ID Token: `iss`, `sub` and `aud` MUST be the same as in the original; `auth_time` MUST be the original authentication's | MUST | not ours (the OP issues it); flow can compare with the original. *Tie* to refresh | **caller**: `issuer`, `audience` and `subject` compare with expected values when the caller sets them. Nothing takes the original ID Token | Refresh as a flow is 5.1 |
| `openid-connect-core-1_0@sha256:4d016752a645#section-12.2` | A refreshed ID Token SHOULD NOT have a `nonce`; if present it MUST equal the original | SHOULD NOT, MUST | flow | **met**: `RefreshNonce(original)` accepts an absent `nonce` and compares a present one (`core/id_token_logic.py:374-434`) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-16.11` | The ID Token's `c_hash` and `at_hash` let the client detect code and access token substitution | prose | flow | See the `at_hash` and `c_hash` rows | — |

## OpenID Connect Back-Channel Logout

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Upon receiving a logout request the RP MUST validate the Logout Token as follows | MUST | protocol | **met** as one raising call, `validate_logout_token` (`sync/logout.py:30-96`) | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Step 1: decrypt; if ID Token encryption was negotiated and the Logout Token is not encrypted, SHOULD reject | SHOULD | protocol | Not supported | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Steps 2 and 3: validate the signature and `alg` as for an ID Token; `none` MUST NOT be used | MUST NOT | protocol | **met**: the same base decode | Step 3's registered algorithm has no input, as for ID Tokens |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Step 4: validate `iss`, `aud`, `iat` and `exp` as for an ID Token | MUST (by the first row) | protocol; flow or caller supplies issuer and `client_id` | **met**: all four must be present (`core/logout_logic.py:68`, `:124-129`); an untrusted extra audience is refused (run); a config without `audience` or, in manual mode, without `issuer` is a configuration error before any request (`sync/logout.py:80-81`) (run). An issuer list is accepted (run) | None beyond the list |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Step 5: the token contains `sub`, `sid`, or both | MUST | protocol | **met** for absence. **Not met** for empty values: `sub: ""`, and `sid: ""` with no `sub`, are accepted (`core/logout_logic.py:153`) (run) | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Step 6: `events` is a JSON object containing the member `http://schemas.openid.net/event/backchannel-logout` | MUST | protocol | **met** (`core/logout_logic.py:161-172`) | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.4` | The member's value MUST be a JSON object and SHOULD be `{}` | MUST, SHOULD | not ours (the OP); protocol can refuse a malformed token | **not met**: a member value of `"x"` or `null` is accepted (run); only the member's presence is checked | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Step 7: the token does not contain a `nonce` claim | MUST | protocol | **met**, also for `nonce: null` (`core/logout_logic.py:146-150`) (run) | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.4` | `jti` is REQUIRED | REQUIRED | not ours; protocol requires it present | **met** (run) | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Step 8: optionally verify that no Logout Token with the same `jti` was recently received | prose | caller: storage | **caller**. No input for a replay store; the same token validates twice (run). The DPoP verifier takes such a store as a value | No input |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Steps 9 to 11: optionally verify that `iss`, `sub` and `sid` match an ID Token of a current or recent session | prose | caller: sessions | **caller**. `subject` compares one expected `sub`; nothing compares `sid` | No input for `sid` |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.4` | It is RECOMMENDED that Logout Tokens be explicitly typed | RECOMMENDED | not ours; protocol reads `typ` | `typ` is not read: `logout+jwt`, `JWT`, `at+jwt` and no `typ` are all accepted (run) | Gap 1 |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-4.1` | A `nonce` is prohibited in a Logout Token "to prevent its misuse as an ID Token"; explicit typing is another way, but requiring it "will break most existing deployments" | prose | protocol: ID Token validation has to hold up its side | **not met**. The prohibition stops a Logout Token only at an ID Token validator that demands a `nonce`. `validate_id_token(nonce=None)` and `RefreshNonce` do not, and nothing there looks at `events` or `typ`, so a Logout Token with a `sub` passes (run). A Logout Token with only a `sid` is refused for its missing `sub` | Gap 1 |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.4` | Claims that are not understood MUST be ignored | MUST | protocol | **met** | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.8` | The RP MUST answer 200 on success and 400 on an invalid request or a failed logout, and SHOULD send `Cache-Control: no-store` | MUST, SHOULD | caller: the HTTP response | **caller**; the fastapi package was not read for this | None |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.5` | The OP posts the token as `logout_token`; values not understood MUST be ignored | MUST | caller (reading the request); protocol names the parameter | The name is a constant (`core/logout_logic.py:45`); no function takes the request body | None |

## Gaps

Each gap names the rules it breaks by citation. "Existing issue" was checked with
`gh issue list -R jamescrowley321/identity-model --state all --search` on 2026-12-24 for
`validate_id_token logout token`, `at+jwt`, `typ header`, `validate_token None TypeError`,
`empty audience`, `logout token jti replay`, `logout token typ`, `RFC 9068`, `at_hash`,
`crit header`, `max_age`, `leeway`, `events claim`, `acr`, `nested JWT encrypted ID token`,
`to_principal`, `cross-JWT`, `confusion`, `claims_validator` and `issuer list id token`.

1. **The three validators do not exclude each other.** `validate_id_token` accepts a Logout
   Token and a token typed `at+jwt`; `validate_logout_token` accepts a token typed `at+jwt`;
   neither reads `typ`. Breaks `rfc8725@sha256:7f93df8a106c#section-3.12` and `#section-2.8`,
   and the purpose stated in `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-4.1`.
   **Breaking, 5.0** (input accepted today would be refused). Another session is fixing this;
   no fix is designed here. No identity-model issue was found for it on 2026-12-24:
   identity-model#1156 (closed) fixed the same class for `validate_token` only, and
   identity-model#1193 is its Go and Rust counterpart.
2. **`validate_token` applies part of the JWT access token profile.** It requires `exp` and
   `iat` "as an RFC 9068 access token" (`core/token_validation_logic.py:369-371`) but not
   `sub`, `client_id` or `jti`, and it refuses six `typ` values where the profile requires
   one. An untyped Logout Token and an ID Token typed `JWT` pass as access tokens when their
   `aud` is the one expected. Breaks `rfc9068@sha256:03f9f0f20908#section-4` (the `typ` rule)
   and the second half of `rfc9701@sha256:6210addcc742#section-8.1`. **Breaking, 5.0** if
   `validate_token` is the profile; otherwise a decision to write down. A person has to pick:
   see the first design point. identity-model#1127 item 2 raised the required claims and was
   written when RFC 9068 was not in the corpus; it is now.
3. **The expected audience is optional in `validate_token`, and "none" is spelled four ways.**
   `None` accepts a token without `aud`, or with `aud` of `""` or `[]`, and refuses any other.
   `""` and `[]` refuse everything, with a missing-claim or mismatch error. In
   `validate_id_token`, `None` and `""` both refuse every token as an audience mismatch. In
   `validate_logout_token` both are a configuration error. Breaks
   `rfc8725@sha256:7f93df8a106c#section-3.9` and `rfc9068@sha256:03f9f0f20908#section-4`
   whenever the caller leaves `audience` out. Known lead 3. **Breaking, 5.0.**
   identity-model#1255 (held until the design is approved), identity-model#961, and
   identity-model#1127 item 1.
4. **The expected issuer is optional in manual-mode `validate_token`, and ID Tokens and Logout
   Tokens accept a list.** With `issuer=None`, `iss` is not compared and may be absent. Breaks
   `rfc9068@sha256:03f9f0f20908#section-4` and `rfc8725@sha256:7f93df8a106c#section-3.8` when
   the caller leaves it out; the list is looser than step 2 of
   `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7`. **Breaking, 5.0.** No issue;
   identity-model#1183 concerns the discovery-mode list (`token_issuers`).
5. **Caller mistakes raise untyped errors.** A non-string token: `TypeError` (all three
   validators; known lead 2). A config of `None`: `AttributeError`. A string `max_age`:
   `TypeError`, after the signature has been verified. `algorithms=["none"]`:
   `NotImplementedError`. `require_claims()`, `require_scopes()` and
   `combine_claims_validators` with a bad argument: `ValueError`
   (`core/claims_validation.py:112`, `:115`, `:148`, `:205`). All of these fail closed. They
   differ from design 4.4. **Breaking, 5.0.** identity-model#1123 covers the remaining
   `ValueError`s; no issue names the `TypeError`s.
6. **Several failures carry the catch-all kind, and its value is `id_token_validation`.**
   Every `LogoutTokenValidationException`, the `azp` and `max_age` failures, a malformed
   token, a `crit` refusal, an `AccessTokenTypeError` and a `ClaimsValidationError` report
   `TokenValidationErrorKind.UNCLASSIFIED` (`exceptions.py:62`) (run). A Logout Token refused
   for its `nonce` therefore reports an ID Token kind. No rule is broken; design 4.4 asks for
   a kind per failure, in one vocabulary. **Breaking, 5.0.** No issue; identity-model#1131
   mentions reason granularity for conformance only.
7. **A Logout Token with an empty `sub` or `sid`, or a non-object event value, is accepted.**
   Breaks step 5 of `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` in
   spirit, and the MUST on the member value in `#section-2.4`. **Breaking, 5.0** (input
   accepted today would be refused). No issue; identity-model#874 is the mutation gate for
   the module.
8. **`TokenValidationConfig.options` passes PyJWT's option vocabulary through.**
   `verify_aud: False` turns off the rejection of an unexpected `aud` (run); `strict_aud`
   changes what an audience match means (run); `verify_jti: False` accepts a non-string `jti`
   (run); an unknown key is accepted and does nothing (run). The four core checks cannot be
   turned off (`core/jwt_helpers.py:45-52`). **Breaking, 5.0**: design 4.1 makes `core/`
   private and this type is the public input. identity-model#1127 item 1 sorts the removal
   after 5.0; the two sortings disagree.
9. **One configuration type serves three kinds of token, so fields are silently ignored.**
   `required_binding`, `dpop` and `token_issuers` do nothing in `validate_id_token` and
   `validate_logout_token`: an ID Token validates under `required_binding=MTLS` with no
   presentation (run). `access_token_issued_with_id_token` and `code_issued_with_id_token` do
   nothing without their value (run). The owner's rule calls an option that does nothing a
   gap. **Breaking, 5.0.** No issue.
10. **The process-wide default validation cache.** Used whenever `cache=` is omitted
    (`sync/token_validation.py:74-75`, `sync/validation_cache.py:102-108`). Module-level
    state; design section 7 removes it. **Breaking, 5.0.** identity-model#1321.
11. **Choices the texts leave to the application have defaults.** `validate_azp=False`
    (steps 4 and 5), `leeway` unset and unbounded when set
    (`rfc7519@sha256:d0ca0d6c6f8b#section-4.1.4`), and `at_hash` unchecked unless the access
    token is passed (`openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.8`). No rule
    is broken. Whether design 4.10 applies to each is the second design point. **Breaking,
    5.0** for any that become required inputs. identity-model#514 asks for `leeway` in the
    middleware.
12. **The fastapi middleware decides what kind of token it was given.** It refuses a token
    carrying `nonce`, `at_hash` or `c_hash`, and optionally requires `scope` or `scp`
    (`middleware.py:68`, `:81`, `:259-267`), because the library's access token validation
    does not exclude ID Tokens (gap 2). Differs from design 4.7, which already lists it.
    **Breaking for the fastapi package, 5.0.** identity-model#1052, identity-model#1170.
13. **Optional Logout Token checks have no input.** A `jti` replay store, a `sid` to compare,
    a bound on `iat`, and a way to require `logout+jwt` (steps 8 to 11 of
    `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6`, `#section-4.1`).
    **Additive, 5.1** (logout as a flow is 5.1). No issue.
14. **Three ID Token checks have no input.** The requested `acr` (step 12), a bound on `iat`
    (step 10), and the registered or advertised signing algorithm (step 7; step 3 for Logout
    Tokens). All SHOULD or weaker. **Additive, 5.1**; `acr` and `max_age` belong in 5.0 if
    the 5.0 flow sends them. No issue.
15. **Nothing compares two ID Tokens.** The original and the refreshed one
    (`openid-connect-core-1_0@sha256:4d016752a645#section-12.2`), or the two of a hybrid
    flow (`#section-3.3.3.6`). **Additive, 5.1.** No issue.
16. **Encrypted and nested tokens are not supported, and the refusal does not say so.** Step 1
    of both validation lists; step 8 of `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` (`cty: JWT`
    is not looked at). **Additive, 5.1**, or a written decision not to support them. No issue.

Gaps the two existing tables already list are not repeated: the DPoP and certificate checks
inside `validate_token` (`client-auth-token-binding.md`), and the comparison of the `iss`
response parameter with an ID Token's `iss` (`authorization-callback.md`, gap 9).

Three points are about the design, not the code.

- **The design does not say whether access token validation is the RFC 9068 profile.**
  `rfc9068@sha256:03f9f0f20908#section-4`: "The resource server MUST verify that the "typ"
  header value is "at+jwt" or "application/at+jwt" and reject tokens carrying any other
  value." Design 4.10: "Where the specification fixes the behaviour, there is **no option**."
  Design 4.6: "no flag in the core turns a MUST off". Read together they make
  `validate_token` refuse every access token that is not typed `at+jwt`, and RFC 9068 is a
  profile an authorization server chooses, not a rule for all JWT access tokens. The code
  today is half in: it cites RFC 9068 for `exp` and `iat` and RFC 9701 for `typ`. Either
  generic JWT validation and the profile are two entry points, or untyped access tokens are a
  named extension under 4.6. The design should say which before gap 2 is planned.
- **Design 4.10 has no test for which choices are "security choices", and two texts recommend
  a default.** Design 4.10: "Where the specification leaves a choice to the application, the
  caller **states it, and there is no default**." Against that,
  `openid-connect-core-1_0@sha256:4d016752a645#section-2` on `azp`: "implementations not
  using such extensions are encouraged to not use azp and to ignore it when it does occur",
  and `rfc7519@sha256:d0ca0d6c6f8b#section-4.1.4`: "Implementers MAY provide for some small
  leeway". Today's defaults are the ones the texts lean to (ignore `azp`; no leeway). Applied
  literally, 4.10 makes every caller state both. `nonce` already works the way 4.10
  describes.
- **The flow state in design 4.2 does not carry what step 13 needs.** Design 4.2 lists
  "`state`, `nonce`, PKCE verifier, redirect URI, expected issuer, the response mode that
  was requested, and the DPoP key thumbprint". Step 13 of
  `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7`: "If the auth_time Claim was
  requested, either through a specific request for this Claim or by using the max_age
  parameter, the Client SHOULD check the auth_time Claim value", and step 12 says the same of
  a requested `acr`. If start sends `max_age` or `acr_values`, complete can check them only
  if the flow state remembers them.

No rule read here contradicts design 4.4. Every failed check in this capability already
raises; none returns a value that reads as success.

## Rules with no owner

Nothing in the library or the fastapi package does these today.

| Citation | Rule |
|---|---|
| `rfc8725@sha256:7f93df8a106c#section-3.12` | Reject a Logout Token or an access token given to ID Token validation, and an access token given to Logout Token validation (gap 1; being fixed) |
| `rfc9068@sha256:03f9f0f20908#section-4` | Accept an access token only when it is typed `at+jwt`. The design names no owner either |
| `rfc9068@sha256:03f9f0f20908#section-2.2` | Require `sub`, `client_id` and `jti` in an access token |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.7` | Step 12, the requested `acr`; step 10, a bound on `iat`; step 7, the registered algorithm |
| `openid-connect-core-1_0@sha256:4d016752a645#section-12.2` | Compare a refreshed ID Token's `iss`, `sub`, `aud` and `auth_time` with the original |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.3.3.6` | Compare `iss` and `sub` of the two ID Tokens of a hybrid flow |
| `openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.6` | Steps 8 and 11: `jti` replay and the `sid` comparison. Assigned to the caller above; the library gives it no hook and does not say so |
| `rfc7519@sha256:d0ca0d6c6f8b#section-7.2` | Step 8, a nested JWT; steps 6 and 7 for a JWE |

## Public functions with no rule

Names exported from `py_identity_model` (and `aio`) in this capability whose behaviour no rule
read here asks for.

| Name | Where | What has no rule behind it |
|---|---|---|
| `to_principal` | `identity.py:414-457` | Turns any dictionary into a principal that reports itself authenticated, `Bearer` by default: `to_principal({})` is authenticated (run). Nothing ties it to a validation call. Values are flattened with `str()`: `None` becomes `"None"` and an object becomes its Python `repr` (run) |
| `validate_token`: `typ` block list (`AccessTokenTypeErrorKind`) | `exceptions.py:449-467`, `core/token_validation_logic.py:342-366` | `rfc9701@sha256:6210addcc742#section-8.1` says to check `typ`; no text lists these six values, and `rfc9068@sha256:03f9f0f20908#section-4` names the one value to accept. A non-string `typ` passes (identity-model#1257) |
| `validate_token`: `exp` and `iat` required, `sub`, `client_id` and `jti` not | `core/token_validation_logic.py:369-371` | A subset of `rfc9068@sha256:03f9f0f20908#section-2.2` that no text draws |
| `TokenValidationConfig.options` | `core/jwt_helpers.py:62-111` | PyJWT's vocabulary, not a rule's; gap 8 |
| `TokenValidationConfig.token_issuers` and `allowed_issuers` | `core/token_validation_logic.py:273-336`, `:420-448` | Two lists beside `issuer`. `token_issuers` lets one provider's keys sign several `iss` values, which `rfc9068@sha256:03f9f0f20908#section-4` ("MUST exactly match") does not provide for. Under design 4.6 it reads as a provider extension (identity-model#1183) |
| `TokenValidationConfig.issuer` as a list, for ID Tokens and Logout Tokens | `core/id_token_logic.py:227-251` | Step 2 has one issuer; gap 4 |
| `TokenValidationConfig.audience`: a list is accepted though the type says one string | `core/models.py:1985` | Any-of matching for a list (run); no rule gives a client or a resource server several expected audiences in one call |
| `TokenValidationConfig.subject` | `core/jwt_helpers.py:407-413` | One exact `sub`. Useful for the refresh and hybrid comparisons (gap 15), which is not what it is documented for |
| `validate_id_token`: `validate_azp` multiple-audience rule | `core/id_token_logic.py:308-313` | Requires `azp` when there are several audiences. The module says the rule is from the 2014 text and was removed by errata set 2 |
| `validate_id_token`: `access_token_issued_with_id_token`, `code_issued_with_id_token` default `True` | `sync/id_token.py:47-48` | The strict branch is the default, which is safe; the flags restate the response type, which a flow knows (gap 9) |
| `validate_id_token`: future `iat` refused; `max_age` negative accepted as an argument | `core/jwt_helpers.py:321-325`, `core/id_token_logic.py:556-569` | No rule read here forbids an `iat` in the future. A negative `max_age` is a caller mistake reported as a token failure |
| `RefreshNonce` | `core/id_token_logic.py:374-400` | Has a rule behind it (`#section-12.2`). It is also the easiest way to accept a Logout Token as an ID Token (gap 1) |
| `ClaimsValidator`, `combine_claims_validators`, `require_claims`, `require_claim_value`, `require_scopes` | `core/claims_validation.py:59-215` | Application policy hooks. `require_scopes` reads `scp` as well as `scope`; `rfc9068@sha256:03f9f0f20908#section-2.2.3` defines `scope` only. `combine_claims_validators` refuses async members |
| `clear_discovery_cache`, `clear_jwks_cache` | `sync/token_validation.py` `__all__` | Operate on the default cache when given none; gap 10 |

`core/token_validation_logic.py`, `core/id_token_logic.py` and `core/logout_logic.py` also
list `decode_with_config`, `build_resolved_config`, `validate_id_token_claims`,
`validate_logout_token_claims`, `find_untrusted_audiences` and others in their `__all__`.
They are steps of one rule and are not exported from the package root (checked for the five
named here). `validate_id_token_claims` and `validate_logout_token_claims` take claims that
are assumed to be verified already; nothing enforces that.

`core/validators.py` holds one function of this capability, `validate_token_config`
(`:238-294`). The rest validates discovery documents and is another capability.
`core/logout_logic.py` also holds `build_end_session_url` and `validate_post_logout_state`
(RP-Initiated Logout), which were not audited here; the first raises plain `ValueError`
(`:217`, `:222`).

## Where codecite fell short

Only what the two existing tables do not already list.

- **The named binary opened the corpus this time.** The build at
  `codecite-worktrees/index-speed/target/release` read `identity` with `--allow-stale` given
  after the subcommand. Before the subcommand the flag is refused as an unexpected argument.
- **A definition list of requirements comes back without its terms.** `requirements` for
  `RFC 9068 §2.2` prints seven lines of the form "REQUIRED - as defined in Section 4.1.1 of
  [RFC7519]" and never the claim each one is about. Which claims are required had to be read
  from the section. `OpenID Connect Core §2` loses the term the same way for `auth_time` and
  `nonce`.
- **The rule that decides this capability is one sentence in a best-practice document, and
  the documents it governs do not point to it.** `rfc8725@sha256:7f93df8a106c#section-3.12`
  is returned for `RFC 8725 §3`. `requirements` for `OpenID Connect Core §3.1.3.7` and for
  `Back-Channel Logout §2.6` returns nothing about other kinds of JWT, because neither
  section has such a sentence: Core predates the rule, and Back-Channel Logout puts it in
  section 4.1 as prose with no keyword. A reader who lists only the validation sections does
  not meet it.
- **"In the same way" is a rule with no statement.** Steps 2 to 4 of
  `Back-Channel Logout §2.6` are "Validate ... in the same way they are validated in ID
  Tokens". They are returned as steps without strength and without the ID Token steps they
  stand for, although both documents are in the corpus.
- **Optional steps and required steps look alike.** Steps 5 to 7 (required by the section's
  opening MUST) and steps 8 to 11 ("Optionally verify") are all printed as `-` with no
  strength.
- **`read` needs the corpus named when the working directory is not indexed.** A full pinned
  citation alone fails with "no corpus indexes" that directory; `read identity '<citation>'`
  works.

## Did the method find the known leads

- **`validate_id_token` accepts a Logout Token or an `at+jwt`; `validate_logout_token` accepts
  an `at+jwt`.** Yes. `rfc8725@sha256:7f93df8a106c#section-3.12` came out of
  `codecite requirements identity "RFC 8725 §3"`; reading `sync/id_token.py` and
  `sync/logout.py` against it shows neither reads `typ`, and the runs confirmed all three
  acceptances. The rule also surfaced two things the lead did not name: `validate_token`
  accepts an untyped Logout Token and an ID Token typed `JWT`, and `RefreshNonce` opens the
  same door as `nonce=None`. One qualification: the tool returned the rule from the
  best-practice document only, not from the two validation sections.
- **`validate_token(None)` raises `TypeError`.** Not from the rule list. The nearest rule,
  "treated by the application as an invalid input" (`rfc7519@sha256:d0ca0d6c6f8b#section-7.2`),
  says to reject and is silent on how. The lead surfaced from step 6 of the method, the
  owner's error rule applied to each public function's inputs, which also found the
  `AttributeError`, `NotImplementedError` and `max_age` cases.
- **An empty expected audience means different things (identity-model#1255).** Yes, from
  `rfc7519@sha256:d0ca0d6c6f8b#section-4.1.3`, `rfc8725@sha256:7f93df8a106c#section-3.9` and
  the `aud` item of `rfc9068@sha256:03f9f0f20908#section-4`. The runs add to the issue: the
  three validators also disagree with each other about `None`, and `[]` behaves like `""`.

## Not determined

- Discovery mode was read, not run: key lookup by `kid`, the JWKS refresh and retry, the
  one-algorithm-per-key record, `token_issuers`, `allowed_issuers`, and that a non-string
  token fails before any request there too (the same `TypeError` was observed with
  `perform_disco=True`; that it comes from the same log line was read, not traced).
- `aio/token_validation.py`, `aio/id_token.py` and `aio/logout.py` were not read line by
  line. The `validate_id_token` signatures were compared and differ only in the client and
  cache types.
- Elliptic-curve input validation and UTF-8 handling
  (`rfc8725@sha256:7f93df8a106c#section-3.4`, `#section-3.7`), and the HMAC key floor
  (`#section-3.5`), which was read and not run.
- The sender-constraint step of `validate_token` (`check_token_binding`), which the client
  authentication and token binding table covers.
- How the fastapi package answers a back-channel logout request
  (`openid-connect-backchannel-1_0@sha256:3b5c933d5269#section-2.8`) and what its `rp.py`
  passes to `validate_id_token`.
- Whether an issue exists for gap 1. None was found by search; the session fixing it may have
  filed one since.
- RFC 9068 sections 2.2.1 to 2.2.3 (authentication, identity and authorization claims) were
  not worked row by row: they bind the authorization server.
- The self-issued OP and aggregated or distributed claims parts of OpenID Connect Core, and
  RFC 8417 (Security Event Tokens), on which the Logout Token is built. RFC 8417 is in the
  corpus and was not read.
- Go and Rust behaviour.
