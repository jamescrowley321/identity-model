# Gap table: discovery and JWKS

Rule-by-rule comparison of what the specifications require of a client that reads a server's
metadata and its keys against what `release/v5` does, and against the API design
(`spec/design.md`, sections 4.1, 4.4, 4.5, 4.6 and 4.10; identity-brain#186, step 2). This
document changes no code and proposes none.

| | |
|---|---|
| Measured | 2026-12-24 |
| Python read at | `release/v5` commit `4ec3b73802fc896a4c9e8b7841e91d706c2836e4` |
| Rules from | codecite corpus `identity`, indexed 2026-12-05T20:04:53Z (19.1 days old on the day of measurement; 59 sources). `codecite corpora` reports it stale only because the indexed identity-model checkout moved; the specification documents are pinned by content hash and every citation below carries that pin |
| Languages | Python only. Go and Rust were not examined |

**Scope.** Finding the metadata document from an issuer, validating it, fetching the JWK Set
it names, parsing the keys, choosing the key that verifies a token, the key-size and
algorithm rules that constrain that choice, and how long both documents are kept and when the
keys are fetched again. Validating the token's claims is another capability; rules that tie
key handling to it are listed and marked *tie*.

Not in the corpus, so nothing is quoted from them: RFC 7234 and RFC 9111 (HTTP caching),
RFC 5785 and RFC 8615 (well-known URIs), RFC 6125 (server identity in TLS), RFC 8996 and
RFC 9325 (BCP 195). Every caching rule below is therefore one that an in-corpus document
states itself.

**How to read the tables.**

- *Citation* is the pinned citation exactly as codecite prints it. A rule has no identifier of
  its own, so a row is the citation plus the rule's words.
- *Strength* is the keyword in the text. `prose` means the rule is written without an uppercase
  BCP 14 keyword and was found by reading the section.
- *Owner* is the layer the design assigns: **protocol** (decidable from one call's arguments;
  a cache counts as an argument, design 4.1), **flow** (needs a value from an earlier step,
  or decides whom to trust), **caller** (the application: configuration, deployment, the TLS
  stack it supplies), **not ours** (a rule for the server or for whoever publishes a key).
  Where a server rule leaves the client something to refuse, the row says so after
  "not ours".
- *Today* is one of **met**, **not met**, **caller** (met only if the caller remembers to), or
  **cannot tell**. `(run)` means the behaviour was observed with a throwaway
  `uv run python` check on the commit above; everything else was verified by reading the code.
- Paths: `core/` is `py/src/py_identity_model/core/` and `sync/` is
  `py/src/py_identity_model/sync/`.

**Tally.** 70 rows: 33 protocol, 28 not ours, 6 caller and 3 flow, counted by the first owner
named in a row.

## OpenID Connect Discovery 1.0

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.1` | The configuration MUST be retrieved with an HTTP GET at the path formed from the Issuer | MUST | protocol | **met** (`sync/discovery.py:36`, `:61`) | None |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.1` | If the Issuer has a path, any terminating `/` MUST be removed before `/.well-known/openid-configuration` is appended | MUST | protocol | **met** (`core/discovery_policy.py:191`): `https://op.example/t1/` gives `https://op.example/t1/.well-known/openid-configuration` (run) | None |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4` | The document MUST be returned as `application/json` | MUST | not ours; protocol refuses another type | **met** (`core/response_processors.py:200-207`): `text/html` gives `INVALID_DOCUMENT`; a `charset` parameter is accepted (run) | None |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.2` | A successful response MUST use 200 OK and return a JSON object | MUST | not ours; protocol decides what counts as success | Any 2xx is processed as success (`core/discovery_logic.py:108`): a 201 with a valid body is accepted (run). A body that is not an object is refused (`core/validators.py:148-149`) | None |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.2` | Claims with zero elements MUST be omitted | MUST | not ours | An empty optional array is accepted (run); an empty required one is reported missing (`core/validators.py:150-152`) | — |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.3`, `#section-7.2` | The `issuer` returned MUST be identical to the Issuer URL the request was built from | MUST | protocol: both values belong to the one call | **met**, by exact string comparison that no policy field turns off (`core/response_processors.py:166-175`, `:223`): a different host, and a trailing-slash difference, both give `ISSUER_MISMATCH`, also under `validate_issuer=False` (run) | Returned as an error kind where design section 7 says protocol security checks raise |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.3` | If validation fails, operations needing the information MUST be aborted and the information MUST NOT be used | MUST, MUST NOT | protocol | **met**: the failed response's data fields raise `FailedResponseAccessError` when read (run), and `validate_token` raises (`core/token_validation_logic.py:113-115`) | `bool()` of the failed response is `True` (run) |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.3`, `#section-7.2` | The `issuer` MUST also be identical to the `iss` of ID Tokens from this Issuer | MUST | flow. *Tie* to ID Token validation | **met** in discovery mode: the token is decoded against the document's issuer (`sync/token_validation.py:584-590`). An access token may be checked against `token_issuers` instead (`core/token_validation_logic.py:443-448`) | `TokenValidationConfig.issuer` is a second issuer input that does nothing in this mode (gap 1) |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | `issuer` is a URL using the `https` scheme with no query or fragment | REQUIRED | not ours; protocol refuses to use another | **met** for query and fragment, before any request (`core/discovery_policy.py:175-178`) (run). **Not met** for the scheme: `http://localhost` is accepted with no policy given, and `require_https=False` accepts any `http` issuer (`core/discovery_policy.py:79-80`, `:240-249`; `core/validators.py:307-319`) (run) | A flag in the core turns a MUST off, and one relaxation is the default (design 4.6, 4.10) |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | `authorization_endpoint`, `jwks_uri`, `response_types_supported`, `subject_types_supported` and `id_token_signing_alg_values_supported` are REQUIRED; `token_endpoint` is REQUIRED unless only the Implicit Flow is used | REQUIRED | not ours; protocol requires them present | **met**, and stricter: `token_endpoint` is always required (`core/validators.py:124-158`) (run) | None |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | `authorization_endpoint`, `userinfo_endpoint`, `jwks_uri` and `registration_endpoint` MUST use the `https` scheme | MUST | not ours; protocol refuses to use another | **met** by default for eight named members (`core/response_processors.py:232-249`): an `http` `jwks_uri` gives `HTTPS_REQUIRED` (run). **Not met** on loopback by default, and under `require_https=False` or `validate_endpoints=False` (`core/validators.py:340-341`, `:359-370`) (run). A URL member outside the eight is not checked and is not on the response | Same as the row above |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | When the JWK Set holds both signing and encryption keys, `use` is REQUIRED on every key | REQUIRED | not ours | A key with no `use` is taken as a signing key (`core/parsers.py:283-291`) | — |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | The JWK Set MUST NOT contain private or symmetric key values | MUST NOT | not ours; no owner for refusing one | A key with `d`, and an `oct` key with `k`, are parsed and kept in the set (`core/parsers.py:268`, `:279`) (run) | No owner (gap 8) |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | When `x5c` is used the bare key values MUST still be present and MUST match the certificate | MUST | not ours | The bare key is what verifies; `x5c` is carried on the key and never compared (`core/parsers.py:261`) | — |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | `id_token_signing_alg_values_supported` MUST include `RS256`; `none` MUST NOT be used unless no ID Token comes from the authorization endpoint | MUST, MUST NOT | not ours | Not checked: a list of `ES256` alone is accepted (run). `none` never verifies (`core/parsers.py:90-96`) | — |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | Omitted members have defaults: `grant_types_supported` is `["authorization_code", "implicit"]`, `require_request_uri_registration` is false | prose | protocol | **not met**: an omitted member is `None` on the response (`core/response_processors.py:307`, `:365`) (run) | The caller has to know each default |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | "Valid types include `pairwise` and `public`" for `subject_types_supported` | prose | protocol | Stricter than the text: any other value refuses the whole document (`core/validators.py:161-168`) (run). The same is done for a response type made of other words (`:171-184`) (run) | Listed under public functions with no rule |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-7.1` | TLS MUST be supported and a server certificate check MUST be performed | MUST | protocol: the transport of the call | **met** with a client the library builds (`sync/managed_client.py:33`). **caller** for a wrapped `httpx` client: one built with `verify=False` is used as given; its documents are cached apart from other clients' (`sync/token_validation.py:110`) | None; the design keeps the HTTP client with the caller |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-7.1` | Implementations SHOULD follow BCP 195 | SHOULD | caller: the TLS stack | **cannot tell**; BCP 195 is not in the corpus | — |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-2` | Issuer discovery through WebFinger: TLS, the `rel` value, an `https` issuer location | MUST | caller: the issuer is configuration | Not implemented; no function takes a user identifier | None |

## RFC 8414

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8414@sha256:05083c732395#section-3` | The document is at a path formed by inserting a well-known string between the issuer's host and path, using `https` | MUST | not ours; protocol builds the same URL | **met** (`core/discovery_policy.py:186-190`): `https://op.example/t1/` gives `https://op.example/.well-known/oauth-authorization-server/t1` (run) | None |
| `rfc8414@sha256:05083c732395#section-3` | An application using this specification MUST specify what well-known URI suffix it will use | MUST | caller: states it | **caller**, with a default: `DiscoveryPolicy.location` is `OPENID_CONFIGURATION` unless set (`core/discovery_policy.py:86`). Two suffixes exist; another registered suffix cannot be asked for. A value that is not a `DiscoveryLocation` is not refused: the request goes to the OpenID path (`core/discovery_policy.py:186-191`) (run) | A caller mistake that is neither raised nor returned (gap 3) |
| `rfc8414@sha256:05083c732395#section-3` | A server MAY publish its metadata at several well-known locations | MAY | not ours | — | — |
| `rfc8414@sha256:05083c732395#section-3.1` | The document MUST be queried with an HTTP GET | MUST | protocol | **met** (`sync/discovery.py:36`) | None |
| `rfc8414@sha256:05083c732395#section-3.1` | A terminating `/` of the issuer's path MUST be removed before the well-known string is inserted | MUST | protocol | **met** (`core/discovery_policy.py:180`, `:190`) (run) | None |
| `rfc8414@sha256:05083c732395#section-3.2` | A successful response uses 200 OK and `application/json`; claims with zero elements are omitted | MUST | not ours | As the OpenID Connect Discovery rows | — |
| `rfc8414@sha256:05083c732395#section-3.3`, `#section-6.2` | The `issuer` returned MUST be identical to the issuer the URL was built from; if not, the data MUST NOT be used | MUST, MUST NOT | protocol | **met** for both locations: one comparison serves both (`core/response_processors.py:223`) | Returned as an error kind (gap 4) |
| `rfc8414@sha256:05083c732395#section-2` | `issuer` and `response_types_supported` are REQUIRED; `authorization_endpoint` unless no grant uses it; `token_endpoint` unless only implicit is supported; `jwks_uri` is OPTIONAL | REQUIRED, OPTIONAL | not ours; protocol requires what the section requires | **not met**: a document valid under this section, fetched from the RFC 8414 location, gives `MISSING_FIELDS` for `jwks_uri`, `subject_types_supported` and `id_token_signing_alg_values_supported` (`core/validators.py:124-132`) (run). Too strict, not unsafe | The location is selectable; the document rules are not (gap 6) |
| `rfc8414@sha256:05083c732395#section-2` | `jwks_uri` MUST use the `https` scheme | MUST | not ours; protocol refuses another | As the OpenID Connect Discovery row | Same |
| `rfc8414@sha256:05083c732395#section-2` | The `*_auth_signing_alg_values_supported` members MUST be present when a JWT method is listed, and MUST NOT contain `none` | MUST, MUST NOT | not ours | Not checked here (read). The FAPI validator is another capability | — |
| `rfc8414@sha256:05083c732395#section-2` | If `introspection_endpoint_auth_methods_supported` is omitted, the supported methods MUST be determined by other means | MUST | caller | **caller**. The member is not on the response, nor are `revocation_endpoint` and the revocation and introspection authentication members (`core/response_processors.py:283-417`) (run) | None |
| `rfc8414@sha256:05083c732395#section-2.1` | A consumer that supports signed metadata MUST give its values precedence; the JWT is signed and carries `iss` | MUST | protocol, if supported | Not supported: `signed_metadata` is ignored and the plain values are used (run). The text allows that | No owner; the design does not mention it |
| `rfc8414@sha256:05083c732395#section-6.1`, `#section-6.2` | The client MUST perform a TLS server certificate check when requesting metadata | MUST | protocol: the transport of the call | As the OpenID Connect Discovery row | Same |

## RFC 7517

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7517@sha256:d0d5d43a2b55#section-5` | A JWK Set MUST have a `keys` member that is an array of JWKs | MUST | protocol | **met** (`core/response_processors.py:423-463`): a missing member gives `INVALID_DOCUMENT` (run). An empty array is a successful response with no keys (run); validation then raises (`core/token_validation_logic.py:175-177`) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-5`, `#section-4` | Member names MUST be unique; a parser rejects duplicates or keeps the lexically last | MUST | protocol | **met**: the last one is kept (run) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-5`, `#section-4` | Members that are not understood MUST be ignored | MUST | protocol | **met**: only named members are read (`core/parsers.py:241-280`) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-5` | Implementations SHOULD ignore JWKs with a `kty` they do not understand, with required members missing, or with values out of range | SHOULD | protocol | **met** for a missing or mistyped member and an unknown EC curve: the key is skipped and the rest kept (`core/response_processors.py:471-504`) (run). **Not met** for an unknown `kty` and for an OKP key on any curve: both stay in `keys` (run) and fail only if a token names them | None |
| `rfc7517@sha256:d0d5d43a2b55#section-4.1` | `kty` MUST be present | MUST | not ours; protocol skips a key without it | **met** (`core/models.py:250-253`) | `jwks_from_dict` raises `ConfigurationException` for a server's bad key (run) |
| `rfc7517@sha256:d0d5d43a2b55#section-4.2` | `use` identifies the intended use of the key: `sig` or `enc`; other values MAY be used; the value is case-sensitive | prose, MAY | protocol | **met**: only a key with no `use`, or exactly `sig`, verifies a signature (`core/parsers.py:283-291`, `:457`). `enc` and `SIG` give key-not-found (run) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-4.3` | `key_ops` identifies the operations the key is intended for | prose | protocol | **not met**: `key_ops` is never read when a key is chosen. A key with `key_ops: ["encrypt"]` and no `use` verifies a signature (run) | A check that is missing (gap 5) |
| `rfc7517@sha256:d0d5d43a2b55#section-4.3` | Duplicate `key_ops` values MUST NOT be present; unrelated operations SHOULD NOT be combined | MUST NOT, SHOULD NOT | not ours | Accepted as given (`core/models.py:296-310`) (run) | — |
| `rfc7517@sha256:d0d5d43a2b55#section-4.3` | `use` and `key_ops` SHOULD NOT be used together; if both are, they MUST be consistent | SHOULD NOT, MUST | not ours; no owner for refusing an inconsistent key | `use: sig` with `key_ops: ["encrypt"]` is accepted and `use` decides (`core/models.py:325-326`) (run) | No owner (gap 5) |
| `rfc7517@sha256:d0d5d43a2b55#section-4.3` | Applications should specify which of the two members they use | prose | protocol | The library uses `use`. A code comment says so (`core/models.py:325-326`); no contract does | None |
| `rfc7517@sha256:d0d5d43a2b55#section-4.4` | `alg` identifies the algorithm intended for the key; case-sensitive | prose | protocol | **met**: a key that declares `alg` verifies that algorithm only (`core/parsers.py:109-114`) (run) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-4.5` | `kid` is a case-sensitive string matched against the JWS `kid` header | prose | protocol | **met** (`core/parsers.py:457`) (run) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-4.5` | Different keys in a set SHOULD use distinct `kid` values; keys of different `kty` may share one | SHOULD | not ours; protocol chooses among them | Among keys sharing a `kid`, the first whose `kty`, `alg` and curve fit the token is used (`core/parsers.py:366-389`). Two keys of the same type under one `kid`: the first is used and the second is never tried (run) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-4.6` | A certificate named by `x5u` is fetched over TLS with the server validated | MUST | protocol | **met** by never fetching it (no reader of `x5u` outside the model) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-4.7` | The key in the first `x5c` certificate MUST match the JWK's other members | MUST | not ours | Not compared | — |
| `rfc7517@sha256:d0d5d43a2b55#section-9.1` | Trust in a key is no greater than trust in how it was obtained | prose | flow: decides whose keys these are | **met** in discovery mode: the `jwks_uri` comes from the validated document, over TLS, and by default must be on the issuer's host (`core/response_processors.py:131-163`) (run). **caller** for `get_jwks`, which fetches any URL (`sync/jwks.py:36-66`) | None |
| `rfc7517@sha256:d0d5d43a2b55#section-9.2` | Private and symmetric keys MUST be protected from disclosure | MUST | caller | `JsonWebKey` carries `d` and `k`, and its `repr` prints them (run) | None |

## RFC 7518

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7518@sha256:2fe340b74419#section-3.3`, `#section-3.5` | An RSA key of 2048 bits or larger MUST be used with RS* and PS* | MUST | protocol | **met** when the key is used (`core/key_strength.py:87-112`, `core/jwt_helpers.py:293`): a 1024-bit key raises `WeakKeyException` (run). It is still parsed and listed in the set (run) | The floor is a module constant, not a policy value (design 4.5; identity-brain#191) |
| `rfc7518@sha256:2fe340b74419#section-3.2` | An HMAC key at least as long as the hash output MUST be used | MUST | protocol | **met** (`core/key_strength.py:49-59`) (run) | Same |
| `rfc7518@sha256:2fe340b74419#section-3.2` | The HMAC comparison MUST be done in constant time | MUST | protocol | **cannot tell**: delegated to PyJWT, not read | — |
| `rfc7518@sha256:2fe340b74419#section-3.4` | An ES256 signature MUST be 64 octets, R then S, leading zeros kept | MUST, MUST NOT | protocol | **cannot tell**: delegated to PyJWT, not read | — |
| `rfc7518@sha256:2fe340b74419#section-6.2.1` | An EC public key MUST have `crv`, `x` and `y` | MUST | not ours; protocol skips a key without them | **met** (`core/models.py:257-268`) | None |
| `rfc7518@sha256:2fe340b74419#section-6.2.1.2`, `#section-6.2.1.3` | `x` and `y` MUST be the full coordinate size for the curve | MUST | not ours; protocol refuses another | **cannot tell**: left to `cryptography` when the key is converted. The EC floor measures `x` alone (`core/key_strength.py:79-83`) | — |
| `rfc7518@sha256:2fe340b74419#section-6.3.1` | An RSA public key MUST have `n` and `e` | MUST | not ours; protocol skips a key without them | **met** (`core/models.py:270-275`) (run) | None |
| `rfc7518@sha256:2fe340b74419#section-6.3.2.7` | A consumer that does not support more than two primes MUST NOT use a private key with `oth` | MUST NOT | protocol | **met** by never using private members to verify | None |
| `rfc7518@sha256:2fe340b74419#section-6.4` | A symmetric key SHOULD carry `alg` | SHOULD | not ours | — | — |

## RFC 8725

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8725@sha256:7f93df8a106c#section-3.1` | Libraries MUST let the caller specify the supported algorithms and MUST NOT use any other | MUST, MUST NOT | protocol | **met**: `TokenValidationConfig.algorithms`, and without it the token's algorithm must be in a fixed set with no HMAC and no `none` (`core/token_validation_logic.py:250-270`, `:560-565`) | The default set is a module constant (design 4.5; identity-brain#191) |
| `rfc8725@sha256:7f93df8a106c#section-3.1` | The `alg` header MUST name the algorithm that is used | MUST | protocol | **met**: verification is pinned to the one resolved algorithm (`core/token_validation_logic.py:570`); a key of another type is refused (`core/parsers.py:98-106`) (run) | None |
| `rfc8725@sha256:7f93df8a106c#section-3.1` | Each key MUST be used with exactly one algorithm, and this MUST be checked when the operation is performed | MUST | protocol, with memory: for a key that declares no `alg` the check needs to know what the key was used with before | **met** for a key that declares `alg` (run). For one that does not, **met** only while its JWK Set stays cached: the key is bound to the first algorithm that verified a token, and a second algorithm raises (`core/jwks_cache.py:367-406`) (run). **Not met** with a caller-supplied key (`sync/token_validation.py:613`), and the binding starts again when the set is fetched again | See the design point after the gaps |
| `rfc8725@sha256:7f93df8a106c#section-3.2` | Applications MUST allow only current algorithms and MUST be designed for cryptographic agility | MUST | caller, through the algorithm policy | **met** by the allow-list above | Design 4.5 |
| `rfc8725@sha256:7f93df8a106c#section-3.2` | Libraries SHOULD NOT consume JWTs using `none` unless the caller explicitly asks | SHOULD NOT | protocol | **met**; there is no way to ask (`core/parsers.py:90-96`, `:319-325`) | None |
| `rfc8725@sha256:7f93df8a106c#section-3.12` | When one issuer issues several kinds of JWT, their validation rules MUST be mutually exclusive | MUST | flow. *Tie* to token validation | Key selection does not tell kinds apart: one set and one key verify every kind. The separation is in each validator (for access tokens, `sync/token_validation.py:526`), which is not this capability | Not in this capability |

## OpenID Connect Core: key rotation and caching

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-10.1.1` | "The verifier knows to go back to the jwks_uri location to re-retrieve the keys when it sees an unfamiliar kid value" | prose | protocol, with the cache it is passed | **met** (`sync/token_validation.py:314-384`): an unknown `kid` forces one fetch, and a second unknown `kid` within the cooldown does not (run: two tokens, one fetch). A signature failure on a known `kid` also forces one (`:389-469`) | The state is in the process-wide default cache unless the caller passes one (gap 2) |
| `openid-connect-core-1_0@sha256:4d016752a645#section-10.1` | If the JWK Set has several keys, a `kid` MUST be provided in the JOSE header | MUST | not ours; protocol decides what to do without one | With no `kid`: one candidate key is used, more than one raises `AmbiguousKeyException` (`core/parsers.py:439-455`) (run) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-10.1` | The key usage of the key MUST support signing | MUST | protocol | **met** through `use`; not through `key_ops` (see RFC 7517 section 4.3) | Gap 5 |
| `openid-connect-core-1_0@sha256:4d016752a645#section-10.1.1` | The JWK Set SHOULD keep recently decommissioned signing keys for a reasonable time | SHOULD | not ours | — | — |
| `openid-connect-core-1_0@sha256:4d016752a645#section-10.2.1` | The `jwks_uri` response SHOULD carry `Cache-Control` with `max-age`, so that the other party can cache the set | SHOULD | not ours; protocol decides how long to keep the set | `max-age` is used, held between 60 s and 24 h; without it one hour (`core/jwks_cache.py:56-59`, `:327-340`): `max-age=0` gives 60 s (run). `no-store` and `no-cache` are ignored for a JWK Set (`:276-310`) (run: the second validation made no request) and honoured for a discovery document (`:255-273`, `:569-572`) | None; no rule read here decides it (gap 9) |

## Gaps

Each gap names the rules it breaks by citation. "Existing issue" was checked with
`gh issue list -R jamescrowley321/identity-model --state all --search` on 2026-12-24 for
`issuer pinning discovery`, `configured issuer discovery mode`, `default validation cache`,
`key_ops`, `duplicate kid`, `RFC 8414 required`, `oauth-authorization-server`,
`allow_http_on_loopback`, `require_https`, `cache counters`, `no-store JWKS`, `max-age`,
`signed_metadata`, `private key JWKS`, `symmetric key JWK Set`, `unknown kty`,
`one algorithm per key`, `INVALID_CONFIGURATION discovery` and `module state`. Several issues
named below are open although `release/v5` already contains part of their change; the tree,
not the issue state, is what was measured.

The two existing tables (`authorization-callback.md`, `client-auth-token-binding.md`) list no
gap in this capability, so none is repeated.

1. **In discovery mode the configured issuer is ignored.** `validate_token` takes the issuer
   to discover from as an argument and `TokenValidationConfig.issuer` as a setting. With
   `perform_disco=True` the setting is never compared with anything: a token and a discovery
   document for one issuer validate under a configuration naming another (run). A list logs a
   warning (`core/token_validation_logic.py:413-418`); a string logs nothing. No rule is
   broken, because the rule
   (`openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.3`, `#section-7.2`) is about
   the issuer the request was built from, and that one is checked. It is an option that does
   nothing, on a security input. `allowed_issuers` is the setting that does pin.
   **Breaking, 5.0** (the field goes, or starts to refuse). A strict `xfail` test records it
   (`py/src/tests/security/test_issuer_pinning_discovery.py`). identity-model#1183 asks for
   the setting to take effect.
2. **State at module level.** Three places: the process-wide default validation cache
   (`sync/validation_cache.py:95-108`, used whenever `cache=` is left out,
   `sync/token_validation.py:74-75`); the cache counters (`core/cache_metrics.py:116`), which
   also count the async paths only, so a program using the sync API reads zeros (run); and
   one lock shared by every cache in the process (`core/jwks_cache.py:148`). No rule is
   broken. It differs from design 4.1 and section 7 ("there is no default"). **Breaking, 5.0.**
   identity-model#1321 removes the default cache and the global counters; identity-model#1077
   is per-cache counters. The lock is in neither.
3. **A caller's mistake is returned as a failed response, or not reported at all.** An issuer
   with a query, an empty issuer and an issuer of `None` give a response with
   `INVALID_CONFIGURATION`; so does a bad JWKS address (`core/error_handlers.py:92-102`,
   `:147-154`) (run). A policy of the wrong type gives `UNEXPECTED_ERROR`, because every
   exception is turned into a response (`sync/discovery.py:70-71`,
   `core/discovery_logic.py:122-123`) (run). A `location` that is not a `DiscoveryLocation`
   gives no error: the request is sent to the OpenID path (run). `ValidationCache` refuses a
   wrong configuration type with a plain `TypeError` (`sync/validation_cache.py:74`) (run).
   No rule is broken; it differs from design 4.4. **Breaking, 5.0.** identity-model#1123
   covers part (configuration errors raised for a server's document, remaining `ValueError`s).
4. **A discovery document that fails a security check is returned, not raised.** The issuer
   match, the `https` rules and the endpoint-host rule produce a response with an error kind
   (`core/error_handlers.py:61-68`, `:92-102`). The data cannot be read from it, but `bool()`
   of it is `True` (run). The rules themselves are met
   (`openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.3`,
   `rfc8414@sha256:05083c732395#section-3.3`). It differs from design section 7, which makes
   security checks in protocol calls raise. **Breaking, 5.0.** No issue. See the first design
   point below: design 4.4 does not say which row a discovery issuer mismatch belongs to.
5. **`key_ops` is not used when a key is chosen.** A key whose `key_ops` does not include
   `verify` verifies a signature (run), and a key whose `use` and `key_ops` disagree is
   accepted. Breaks the definition in `rfc7517@sha256:d0d5d43a2b55#section-4.3` and "The key
   usage of the respective keys MUST support signing"
   (`openid-connect-core-1_0@sha256:4d016752a645#section-10.1`). **Breaking, 5.0** (a key
   accepted today would be refused). identity-model#1074.
6. **`DiscoveryPolicy` turns MUSTs off, and one relaxation is the default.**
   `require_https=False` accepts an `http` issuer and `http` endpoints;
   `validate_endpoints=False` also drops the `https` check on endpoints, which its name does
   not say (run); `allow_http_on_loopback` is `True` unless set, so a loopback issuer is
   accepted over `http` by a caller who stated nothing (run).
   `TokenValidationConfig.require_https` is a second switch for the first. Breaks the
   `https` rules of `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` and
   `rfc8414@sha256:05083c732395#section-2` when used, and differs from design 4.6 ("no flag
   in the core turns a MUST off") and 4.10. `validate_issuer=False` does not turn the issuer
   match off (run). **Breaking, 5.0** (the relaxations become a named extension; the loopback
   default changes). No issue; identity-model#1049 only passes the policy through the
   fastapi package.
7. **The RFC 8414 location still applies the OpenID Connect required members.** A document
   that `rfc8414@sha256:05083c732395#section-2` allows, with no `jwks_uri`,
   `subject_types_supported` or `id_token_signing_alg_values_supported`, is refused (run).
   Members that section defines and the response does not carry: `revocation_endpoint` and
   the revocation and introspection authentication members. Too strict, not unsafe.
   **Additive, 5.1** (more is accepted; nothing accepted today is refused). identity-model#943
   asked for the location and is open; the location is in the tree, this is not.
8. **A JWK Set with private or symmetric keys is accepted whole.** `d` and `k` are kept on
   the key and printed by its `repr` (run). The default algorithm set has no HMAC, so a
   published `oct` key verifies nothing by default; a caller who lists `HS256` and discovers
   keys would verify with a secret anyone can fetch. The rule is the server's
   (`openid-connect-discovery-1_0@sha256:0401a07b35de#section-3`, "MUST NOT contain private
   or symmetric key values"); the client has no owner for refusing.
   **Breaking, 5.0** if such keys are dropped or the set refused. No issue.
9. **`Cache-Control` on a JWK Set is partly ignored, by a fixed choice.** `no-store` and
   `no-cache` do nothing, and `max-age` below 60 s is raised to 60 s (run). No rule read here
   is broken: the HTTP caching documents are not in the corpus, and
   `openid-connect-core-1_0@sha256:4d016752a645#section-10.2.1` only asks the server for
   `max-age`. The choice is made in `is_uncacheable_for_jwks`, which ignores its argument
   (`core/jwks_cache.py:276-310`). **Additive, 5.1** (a stated setting). identity-model#396
   (closed) made the choice; identity-model#901 is a parsing fault in the same header.
10. **One algorithm per key is checked only for a cached, discovered key.** With a
    caller-supplied key nothing is bound, and a refetched set starts unbound. Breaks
    `rfc8725@sha256:7f93df8a106c#section-3.1` for a key with no `alg` in those cases.
    identity-model#1159 is the open decision, identity-model#1226 and identity-model#1227
    are follow-ups. **Not sorted**: it depends on that decision and on the algorithm policy
    (identity-brain#191).
11. **Keys of the same type under one `kid`: only the first is tried.** The text allows a
    shared `kid` (`rfc7517@sha256:d0d5d43a2b55#section-4.5`) and asks servers to avoid it.
    **Additive, 5.1.** identity-model#575.
12. **Omitted metadata members are not given their defaults.** `grant_types_supported`,
    `require_request_uri_registration` and the others read `None`
    (`openid-connect-discovery-1_0@sha256:0401a07b35de#section-3`). **Breaking, 5.0** if the
    response starts returning the default, since `None` is what callers test for today.
    No issue.
13. **A key of an unknown type stays in the set.** The SHOULD of
    `rfc7517@sha256:d0d5d43a2b55#section-5`. It fails closed when used. **Additive, 5.1.**
    No issue.

Three points are about the design, not the code.

- **Design 4.4 does not place a failed discovery check.** Its "security check failed" row
  lists "signature, claim, `state`, `iss`, `nonce`, binding", and its "server said no" row is
  returned. `openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.3` says "any
  operations requiring the information that failed to correctly validate MUST be aborted and
  the information that failed to validate MUST NOT be used", and
  `rfc8414@sha256:05083c732395#section-3.3` says "the data contained in the response MUST NOT
  be used". Design section 3 calls discovery validation "a trust decision". By the test in
  design 4.1 the issuer match is protocol (both values are arguments of the call), and by
  section 7 a protocol security check raises. The design should say so in 4.4, or say that a
  bad document is the server saying no.
- **"Nothing is remembered between calls" meets a rule that needs memory.** Design 4.1 says
  of the protocol layer: "Every input is passed in. Nothing is remembered between calls."
  `rfc8725@sha256:7f93df8a106c#section-3.1` says "each key MUST be used with exactly one
  algorithm, and this MUST be checked when the cryptographic operation is performed". For a
  key that declares no `alg`, the check has to know which algorithm the key was used with
  before. Today that is kept beside the cached JWK Set. The design is consistent with the rule
  only if the binding is named as part of what a passed cache holds, and it says nothing for a
  key the caller supplies. The same holds for the rotation sentence of
  `openid-connect-core-1_0@sha256:4d016752a645#section-10.1.1`: the time of the last forced
  fetch is state, and a call given `cache=None` cannot bound how often it fetches.
- **Design section 7 has the flow read metadata "from the configured issuer".**
  `rfc8414@sha256:05083c732395#section-3` says "An OAuth 2.0 application using this
  specification MUST specify what well-known URI suffix it will use for this purpose." The
  issuer alone does not say where the document is. The design should name the location as a
  flow input and say whether it has a default.

No rule read here contradicts the decision to remove the default cache.

## Rules with no owner

Nothing in the library does these today.

| Citation | Rule |
|---|---|
| `rfc7517@sha256:d0d5d43a2b55#section-4.3` | Use a key only for an operation its `key_ops` names; refuse a key whose `use` and `key_ops` disagree |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | Refuse, or strip, private and symmetric key values in a fetched JWK Set. A server rule; the design names no client owner |
| `rfc8725@sha256:7f93df8a106c#section-3.1` | One algorithm per key, for a key the caller supplies |
| `rfc8414@sha256:05083c732395#section-2` | Validate a document by the rules of the location it was fetched from |
| `rfc8414@sha256:05083c732395#section-2.1` | Signed metadata. Optional for a consumer; the design names no owner |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` | Apply the defaults of omitted members |
| `openid-connect-discovery-1_0@sha256:0401a07b35de#section-2` | Issuer discovery. Assigned to the caller above; nothing says so |

## Public functions with no rule

Names exported from `py_identity_model` (and `aio`) in this capability whose behaviour no rule
read here asks for.

| Name | Where | What has no rule behind it |
|---|---|---|
| `TokenValidationConfig.issuer` with `perform_disco=True` | `core/token_validation_logic.py:443-448` | Does nothing; gap 1 |
| `get_default_validation_cache` | `sync/validation_cache.py:102-108` | Module state; gap 2 |
| `get_cache_counters` | `core/cache_metrics.py:116-121` | Module state, and counts one of the two transports; gap 2 |
| `DiscoveryPolicy.require_https`, `validate_endpoints`, `allow_http_on_loopback` | `core/discovery_policy.py:79-82` | Each relaxes a MUST; gap 6 |
| `DiscoveryPolicy.validate_issuer` | `core/discovery_policy.py:81`, `core/validators.py:297-323` | Turns off the format check of the document's issuer only. The exact match stays, so with a valid configured issuer the flag changes nothing a caller can observe |
| `DiscoveryPolicy.authority`, `additional_endpoint_base_addresses`: endpoints must be on the issuer's host | `core/response_processors.py:131-163` | No rule read here ties an endpoint's host to the issuer's. A `jwks_uri` on another host is refused by default (run). Stricter than the texts, with a way out |
| `DiscoveryPolicy.allow_loopback_endpoints` | `core/response_processors.py:258-264` | A defence against internal addresses in `mtls_endpoint_aliases`; no rule read here |
| `get_discovery_document`: subject types and response types limited to known values | `core/validators.py:161-206` | The text says "include"; an unknown value refuses the document (run) |
| `get_discovery_document`: `token_endpoint` always required | `core/validators.py:124-132` | The text exempts implicit-only servers; documented as library policy |
| `get_jwks`: content type must be `application/json` or `application/jwk-set+json` | `core/response_processors.py:420`, `:527-535` | No rule read here fixes the content type of a `jwks_uri` response |
| `get_jwks`: `HTTPConfig.jwks_max_size`, `jwks_max_keys` | `core/response_processors.py:449-453`, `:507-525` | Resource limits; no rule |
| `jwks_from_dict` | `core/parsers.py:241-280` | Parses one JWK, not a set; raises `ConfigurationException` for a key the server got wrong (run) |
| `JsonWebKey.from_json`: a string `key_ops` becomes a one-element list | `core/models.py:352-354` | The text defines an array (run) |
| `JsonWebKey` fields `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k` | `core/models.py:227-241` | Private and symmetric material on the type that holds a server's published keys; gap 8 |
| Key selection: `RS256` when neither the key nor the header names an algorithm (not exported; it decides every validation) | `core/parsers.py:448`, `:468` | A fixed default algorithm (run); belongs to the algorithm policy (identity-brain#191) |
| `clear_discovery_cache`, `clear_jwks_cache` with no argument | `sync/token_validation.py:139-143`, `:272-280` | Act on the default cache; gap 2 |
| `CacheConfig.jwks_kid_miss_cooldown` and the retry on a signature failure | `core/jwks_cache.py:223-252`, `sync/token_validation.py:389-469` | The rotation sentence asks for a fetch on an unfamiliar `kid`. Limiting how often, and fetching on a bad signature, are the library's own |

`core/jwks_cache.py`, `core/parsers.py` and `core/discovery_policy.py` also list helpers in
their `__all__` (`resolve_ttl`, `apply_jwks_cache_outcome`, `find_key_by_kid`,
`is_signing_key`, `discovery_document_url`, `validate_url_scheme` and others). They are steps
of the rules above and are not exported from the package root.

## Where codecite fell short

Only what the two existing tables do not already list. The binary named in the brief opened
the corpus this time.

- **A condition is separated from the member it qualifies.** In
  `rfc8414@sha256:05083c732395#section-2` the statements "This is REQUIRED unless no grant
  types are supported that use the authorization endpoint" and "This is REQUIRED unless only
  the implicit grant type is supported" are returned without `authorization_endpoint` and
  `token_endpoint`, the names they belong to.
  `openid-connect-discovery-1_0@sha256:0401a07b35de#section-3` does the same for
  `token_endpoint`. Which member is conditionally required had to be read from the section.
- **One sentence is listed twice.** In the same section the `authorization_endpoint` entry
  is returned whole and then its last sentence again ("This URL MUST use the https scheme and
  MAY contain port, path, and query parameter components").
- **OPTIONAL members with no other keyword are missing from the list.** The RFC 8414 list
  returns twelve entries; `revocation_endpoint`, `registration_endpoint`,
  `code_challenge_methods_supported` and others are absent, so the list cannot be used to
  check which members a response type carries.
- **The corpus has none of the documents the caching and transport rules point to.** RFC 7234,
  RFC 9111, RFC 6125, RFC 5785 and BCP 195 are cited by the sections read and are not
  indexed. `requirements` gives no sign that a returned rule depends on a document it cannot
  reach.
- **`corpora` does not take `--allow-stale`**, though every other command used here needs it
  for this corpus.

Three rules that decide this capability are plain prose and came from `read`, which the
existing tables already record as a class: the meaning of `use`
(`rfc7517@sha256:d0d5d43a2b55#section-4.2`, where `requirements` returns nothing), the
meaning of `alg` (`#section-4.4`, nothing), and the rotation sentence
(`openid-connect-core-1_0@sha256:4d016752a645#section-10.1.1`, where only the server's SHOULD
is returned).

## Does the method find the known leads

Two were given.

**A configured issuer that differs from the discovery issuer is ignored in discovery mode.**
Found, but not as a broken rule. The rows for
`openid-connect-discovery-1_0@sha256:0401a07b35de#section-4.3` and `#section-7.2` came out of
`codecite requirements identity "OpenID Connect Discovery 1.0 §4"` and `§7`. Reading
`core/token_validation_logic.py` and `sync/token_validation.py` to fill in "today" for the
ID Token sentence showed two issuer inputs and one comparison, and the run confirmed that the
configured one is never used. The rule is met: it concerns the issuer the request was built
from. What fails is the owner's rule that an option must not do nothing. A reader who only
marked the row **met** would have missed it; the rule list led to the right lines and the
sorting rules did the rest. The existing `xfail` test passes a different issuer as the
function argument, so it describes the same thing from the other side.

**A process-wide default validation cache exists as module state.** Found, from a prose rule.
The rotation sentence of `openid-connect-core-1_0@sha256:4d016752a645#section-10.1.1` and the
one-algorithm rule of `rfc8725@sha256:7f93df8a106c#section-3.1` both need something
remembered between calls. Asking where that is kept gives
`sync/validation_cache.py:95` when `cache=` is left out. `requirements` returned the second
rule and not the first. The same question surfaced two things the lead did not name: the
counters and the shared lock.

## Not determined

- `aio/` was not read line by line. `aio/discovery.py`, `aio/jwks.py`,
  `aio/token_validation.py` and `aio/validation_cache.py` are taken to mirror `sync/`. The
  one difference recorded above, that only the async paths count cache hits, was run.
- What the HTTP caching rules require of `no-store`, `no-cache` and `max-age=0` (documents
  not in the corpus). Gap 9 is therefore a fixed choice, not a measured breach.
- Whether the max-age parser misreads other directives (identity-model#901): not run.
- Constant-time HMAC comparison, the ECDSA signature format and EC coordinate length: left to
  PyJWT and `cryptography`, neither read.
- That a server certificate is checked on the wire: read in `sync/managed_client.py:33`, not
  run against a server with a bad certificate.
- Whether a redirect from the discovery or JWKS URL is refused in every case. A 302 gives
  `UNEXPECTED_STATUS` (run); identity-model#935 says a redirect already followed by a wrapped
  client is not detected. Not run.
- The FAPI 2.0 discovery validator (`validate_fapi_discovery`) and the mTLS alias checks
  belong to other capabilities and were not read.
- RFC 8414 section 2 was not worked member by member against the response type; only the
  required members, `jwks_uri`, signed metadata and the members found missing are above.
- RFC 7517 sections 4.8 and 4.9 (certificate thumbprints) and RFC 7518 section 6.3.2 (RSA
  private key members): producer rules, listed by `requirements`, not given rows.
- RFC 8725 section 3.2's algorithm-by-algorithm recommendations: the list is cut in
  `requirements` and was not read in full.
- Go and Rust behaviour.
