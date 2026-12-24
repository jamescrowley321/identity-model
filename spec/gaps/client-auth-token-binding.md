# Gap table: client authentication and token binding

Rule-by-rule comparison of what the specifications require for client authentication and for
sender-constrained tokens against what `release/v5` does, and against the API design
(`spec/design.md`, sections 4.1 to 4.5 and 4.7; identity-brain#186, step 2). This document
changes no code and proposes none.

| | |
|---|---|
| Measured | 2026-12-24 |
| Python read at | `release/v5` commit `17c550294d3089f71a898cce72d95e1a28e60004` |
| Rules from | codecite corpus `identity`, indexed 2026-12-05T20:04:53Z (19.0 days old on the day of measurement; 59 sources). `codecite corpora` reports it stale only because the indexed identity-model checkout moved; the specification documents are pinned by content hash and every citation below carries that pin |
| Languages | Python only. Go and Rust were not examined |

**Scope.** How a client proves who it is to the authorization server (client secret, JWT
assertion, mutual TLS, none), and how a token is tied to a key the client holds (DPoP, a TLS
client certificate): on the token, pushed authorization request and resource requests, and at
a resource server that checks the binding. The FAPI 2.0 Security Profile is read for which
methods it allows and how they combine. Which algorithms are allowed is the algorithm policy
(design 4.5, identity-brain#191) and is listed only where a rule here names one. Rules that
need a value from another step are marked *tie*.

Every document asked for is in the corpus. One more was added during the work: RFC 10070,
which replaces the audience rule of RFC 7523 section 3 and which the code cites.

**How to read the tables.**

- *Citation* is the pinned citation exactly as codecite prints it. A rule has no identifier of
  its own, so a row is the citation plus the rule's words.
- *Strength* is the keyword in the text. `prose` means the rule is written without an uppercase
  BCP 14 keyword and was found by reading the section. FAPI 2.0 writes `shall` in lower case.
- *Owner* is the layer the design assigns: **protocol** (decidable from one call's arguments),
  **flow** (needs a value from an earlier step, or decides whom to trust), **caller** (the
  application or its middleware: registration, deployment, storage, HTTP responses),
  **not ours** (a rule for the authorization server). A FAPI rule about which methods may be
  combined is owned by the profile, which the design places with flows because it reads the
  discovery document; those rows say *flow (profile)*.
- *Today* is one of **met**, **not met**, **caller** (met only if the caller remembers to), or
  **cannot tell**. `(run)` means the behaviour was observed with a throwaway
  `uv run python` check on the commit above; everything else was verified by reading the code.
- Paths: `core/` is `py/src/py_identity_model/core/`, `sync/` is
  `py/src/py_identity_model/sync/`, `login.py` and `middleware.py` are in
  `py/packages/fastapi-identity-model/fastapi_identity_model/`.

**Tally.** 101 rows: 52 protocol, 21 not ours, 18 flow, 9 caller and 1 with no owner, counted
by the first owner named in a row.

## RFC 6749

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc6749@sha256:535362fa3b4c#section-2.3` | The client MUST NOT use more than one authentication method in each request | MUST NOT | protocol | **met**. Only the resolved method's credential is sent: a request with both a secret and a `private_key_jwt` sends the assertion and no `Authorization` header (`core/client_auth.py:137-172`) (run) | The method is worked out from which credentials are present (`core/client_auth.py:74-82`), not stated in one field |
| `rfc6749@sha256:535362fa3b4c#section-2.3` | The authorization server MUST NOT rely on public client authentication to identify the client | MUST NOT | not ours | — | — |
| `rfc6749@sha256:535362fa3b4c#section-2.3.1` | With HTTP Basic, the client identifier and the password are each form-urlencoded before they become the username and password | prose | protocol | **met** (`core/client_auth.py:28-44`): `c:d e` and `s+/%` are sent as `c%3Ad%20e` and `s%2B%2F%25` (run) | None |
| `rfc6749@sha256:535362fa3b4c#section-2.3.1` | In the body, `client_id` and `client_secret` are REQUIRED; the client MAY omit `client_secret` when it is an empty string | REQUIRED, MAY | protocol | **met** (`core/client_auth.py:167-168`) (run). An explicit `client_secret_post` with an empty secret is refused (`core/client_auth.py:163-164`), which is stricter than the MAY | None |
| `rfc6749@sha256:535362fa3b4c#section-2.3.1` | Sending the credentials in the body is NOT RECOMMENDED and SHOULD be limited to clients that cannot use Basic | SHOULD, NOT RECOMMENDED | caller: chooses the method | **met**: a bare secret resolves to Basic (`core/client_auth.py:80-81`); the body form needs an explicit method | None |
| `rfc6749@sha256:535362fa3b4c#section-2.3.1` | The credentials MUST NOT be included in the request URI | MUST NOT | protocol | **met** by construction: credentials go to the body or the header only. The `address` is the caller's and is not inspected | None |
| `rfc6749@sha256:535362fa3b4c#section-2.3.1` | The server MUST support Basic, MUST require TLS for password authentication, and MUST protect the endpoint against brute force | MUST | not ours | — | — |
| `rfc6749@sha256:535362fa3b4c#section-2.2` | The client identifier MUST NOT be used alone for client authentication | MUST NOT | not ours | — | — |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | The client MUST use POST for access token requests | MUST | protocol | **met** (`sync/token_client.py:55`) | None |
| `rfc6749@sha256:535362fa3b4c#section-3.2` | Request parameters MUST NOT be included more than once | MUST NOT | protocol | **met** by construction: the body is built as a mapping (`core/token_client_logic.py:164-172`) | None |
| `rfc6749@sha256:535362fa3b4c#section-3.2.1` | Confidential clients, and clients issued credentials, MUST authenticate when making requests to the token endpoint | MUST | caller: only the caller knows the client was issued credentials | **met** for the client credentials grant, which is refused before sending when no credential is present (`core/token_client_logic.py:88-90`, `core/client_auth.py:138-139`) (run). **Caller** for every other grant | None |
| `rfc6749@sha256:535362fa3b4c#section-3.2.1` | In the authorization code request, an unauthenticated client MUST send its `client_id` | MUST | protocol | **met** when no secret is given: `client_id` is in the body (`core/client_auth.py:171`) (run). **Not met** when `client_secret` is the empty string: the request carries `Authorization: Basic` for `c:` and no `client_id` parameter (run), while the PKCE check earlier in the same function treats the same request as a public client (`core/token_client_logic.py:157-160`, `:188`) | One request, two answers to "is this client public" |

## OpenID Connect Core

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | Five methods are defined: `client_secret_basic`, `client_secret_post`, `client_secret_jwt`, `private_key_jwt`, `none`. Without a registered method the default is `client_secret_basic` | prose, MAY | protocol | **met** for four (`core/client_auth_method.py:21-26`); the default matches (`core/client_auth.py:80-81`) | Design 4.3 lists "none, client secret (basic or post), `private_key_jwt`, mTLS": the same four plus mTLS |
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | `client_secret_jwt`: a JWT with an HMAC keyed by the client secret | prose | no owner | **not met**: not implemented (`core/client_auth_method.py:18`), and an HMAC algorithm is refused for an assertion (`core/client_assertion.py:86`) (run) | Design 4.3 does not list it either |
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | The assertion MUST contain `iss` and `sub` equal to the `client_id`, `aud`, `jti` and `exp` | MUST, REQUIRED | protocol | **met** (`core/client_assertion.py:108-116`) (run) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | The audience SHOULD be the URL of the token endpoint | SHOULD | protocol | **not followed, on purpose**: `aud` is the issuer identifier, as RFC 10070 section 4 now requires (see that row). The two texts conflict and the later one is followed | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | `jti`: these tokens MUST only be used once | MUST | protocol | **met**: a new UUID per assertion (`core/client_assertion.py:112`), and the assertion is rebuilt on every attempt (`sync/token_client.py:48-51`) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | The assertion MUST be sent as `client_assertion`, with `client_assertion_type` `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` | MUST | protocol | **met** (`core/client_assertion.py:152-156`) (run) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | `none`: the client does not authenticate | prose | protocol | **met** (`core/client_auth.py:171-172`) | None |
| `openid-connect-core-1_0@sha256:4d016752a645#section-3.1.3.1` | A confidential client MUST authenticate with the method registered for its `client_id` | MUST | caller: registration is the caller's knowledge | **caller**. Left unset, the method is guessed by precedence: `private_key_jwt`, then mTLS, then Basic, then none (`core/client_auth.py:74-82`) | A guess where the design has one field |
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | The server MUST verify the audience; claims not understood MUST be ignored | MUST | not ours | — | — |

## RFC 7521, RFC 7523 and RFC 10070

RFC 10070 updates the other two. Its section 4 replaces item 3 of RFC 7523 section 3, and its
section 5 replaces the audience paragraph of RFC 9126 section 2.

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc7521@sha256:cf1310a91c05#section-4.2` | `client_assertion_type` and `client_assertion` are REQUIRED | REQUIRED | protocol | **met** (`core/client_assertion.py:153-156`) | None |
| `rfc7521@sha256:cf1310a91c05#section-4.2` | `client_id` is OPTIONAL; if present it MUST identify the same client as the assertion | MUST, OPTIONAL | protocol | **met**: the parameter, `iss` and `sub` all come from `request.client_id` (`core/client_auth.py:145`, `core/client_assertion.py:108-109`, `:152`) | None |
| `rfc7521@sha256:cf1310a91c05#section-5.2` | A self-issued assertion MUST contain an Issuer and a Subject equal to the `client_id`, an Audience naming the server, and an Expires At | MUST | protocol | **met** (`core/client_assertion.py:108-116`) | None |
| `rfc7521@sha256:cf1310a91c05#section-5.2` | The server rejects a wrong audience, an expired assertion and a bad signature, and answers `invalid_client` (`#section-4.2.1`) | MUST | not ours | — | — |
| `rfc7523@sha256:718fd1261b19#section-2.2` | `client_assertion` MUST NOT contain more than one JWT | MUST NOT | protocol | **met** | None |
| `rfc7523@sha256:718fd1261b19#section-3` | Items 1, 2B and 4: `iss`; `sub` is the `client_id`; `exp` | MUST | protocol | **met** (`core/client_assertion.py:108-116`). Lifetime defaults to 300 s (`core/models.py:748`) | None |
| `rfc10070@sha256:7f251ee74f8a#section-4` | For client authentication, `aud` MUST use the issuer identifier of the authorization server as its sole value; the token endpoint URL MUST NOT be used | MUST, MUST NOT | protocol (one string) and flow (that the string is the issuer needs the discovery document) | **met** for the shape: `aud` is the single string `PrivateKeyJwt.issuer` (`core/models.py:749`, `core/client_assertion.py:110`) (run). **Caller** for the value: any non-blank string is accepted, the token endpoint URL included (`core/models.py:751-767`) (run). Only `FAPI2ClientProfile` compares it with the discovery issuer (`core/fapi.py:632-646`) | The field's name is the only guard outside the profile |
| `rfc10070@sha256:7f251ee74f8a#section-4` | Client authentication JWTs SHOULD be explicitly typed `client-authentication+jwt` | SHOULD | protocol | **not met**: only `kid` is set, so the header carries `typ: JWT` (`core/client_assertion.py:118-122`) (run) | None |
| `rfc10070@sha256:7f251ee74f8a#section-5` | In a pushed authorization request, the issuer identifier MUST be used as the sole value of the assertion audience | MUST | protocol | **met**: PAR uses the same code path (`core/par_logic.py:71-73`) | None |
| `rfc7523@sha256:718fd1261b19#section-3` | Items 5 to 8: `nbf`, `iat`, `jti` and other claims MAY be present | MAY | protocol | All three are sent; `iat` and `nbf` are set 10 s in the past (`core/client_assertion.py:31`, `:107`) | None |
| `rfc7523@sha256:718fd1261b19#section-3` | Item 9: the JWT MUST be signed or carry a MAC | MUST | protocol | **met**, asymmetric algorithms only (`core/client_assertion.py:86`) | Fixed list (design 4.5) |
| `rfc7523@sha256:718fd1261b19#section-3` | The server MUST validate the JWT by items 1 to 10 and answers `invalid_client` (`#section-3.2`) | MUST | not ours | — | — |

## RFC 8705

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc8705@sha256:f9ca7c82d30f#section-2` | The TLS connection to the authorization server MUST be established with mutual-TLS certificate authentication | MUST | protocol | **met** as read: a request with `mtls` set is sent on a short-lived client whose TLS context has the certificate loaded (`sync/http_client.py:218-234`, `:248-286`, `core/mtls.py:182-202`). Not run: it needs a TLS server | None |
| `rfc8705@sha256:f9ca7c82d30f#section-2` | The client MUST include `client_id` in requests that use mutual-TLS client authentication | MUST | protocol | **met** (`core/mtls.py:152-163`) (run) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-2` | The server MUST enforce the binding between client and certificate, by the PKI method or the self-signed method | MUST | not ours | — | — |
| `rfc8705@sha256:f9ca7c82d30f#section-2.1.2` | A `tls_client_auth` client MUST register exactly one certificate subject parameter | MUST | caller: registration | **cannot tell**: the registration models were not read. `MtlsClientAuth.auth_method` only names the method (`core/models.py:833`) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-3` | Protected resource requests MUST be made over mutual TLS using the same certificate that was used at the token endpoint | MUST | flow: one certificate across two calls. *Tie* to the token request | **caller**. `UserInfoRequest.mtls` is a separate argument (`core/models.py:1649`); nothing compares it with the certificate of the token request | No owner in the library |
| `rfc8705@sha256:f9ca7c82d30f#section-3` | The protected resource MUST obtain the client certificate from its TLS layer, MUST verify that it matches the one bound to the token, and MUST reject a mismatch with 401 and `invalid_token` | MUST | protocol (the comparison) and caller (reading the certificate, the HTTP response) | **met**, raising: a certificate-bound token without the certificate, or with another one, raises `CertificateBindingError` (`core/token_binding.py:392-403`, `core/mtls.py:113-149`) (run) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-3.1` | `x5t#S256` is the base64url SHA-256 of the certificate's DER encoding, without padding or other characters | MUST, MUST NOT | protocol | **met** (`core/mtls.py:72-91`); compared in constant time (`core/mtls.py:148`) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-3.1` | A JWT access token SHOULD carry the hash as `cnf` / `x5t#S256` | SHOULD | not ours | — | — |
| `rfc8705@sha256:f9ca7c82d30f#section-3.2` | For an opaque token the confirmation comes from the introspection response | prose | protocol | **met** (`core/token_binding.py:273-328`) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-4` | Mutual-TLS client authentication and certificate-bound access tokens can be used independently of each other | prose | protocol: two fields on every request model (design 4.3) | **met by convention only**. One field, `mtls`, loads the certificate, and is also the authentication method unless another is set or a `private_key_jwt` is present: with a secret beside it the request resolves to the mTLS method (run); `private_key_jwt` beside it sends the assertion and presents the certificate (run). Its type is `MtlsClientAuth`, which must name an mTLS authentication method even when the certificate is wanted only for binding (`core/models.py:833-844`) | No binding field; the certificate is typed as client authentication |
| `rfc8705@sha256:f9ca7c82d30f#section-4` | The server SHOULD bind a public client's refresh token to the certificate | SHOULD | not ours | — | — |
| `rfc8705@sha256:f9ca7c82d30f#section-5` | A client intending to do mutual TLS, for authentication or to obtain or use certificate-bound tokens, MUST use the endpoint's URL in `mtls_endpoint_aliases` when present | MUST | flow: the endpoint follows from the discovery document and the chosen methods | **caller**. Request models take an `address`; `resolve_mtls_endpoint` is a helper the caller has to call (`core/mtls.py:205-231`). `FAPI2ClientProfile` applies it to the PAR and token endpoints, for an mTLS-authenticated client only (`core/fapi.py:1182-1196`) (run) | Skippable outside the profile |
| `rfc8705@sha256:f9ca7c82d30f#section-5` | Members of `mtls_endpoint_aliases` that are not endpoints SHOULD be ignored | SHOULD | protocol | **met**: aliases are looked up by name (`core/mtls.py:226-231`) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-6.3` | A token bound to a certificate stops working when the client changes its certificate | prose | caller | **caller** | None |
| `rfc8705@sha256:f9ca7c82d30f#section-7.5` | Implementers SHOULD use an established X.509 library and SHOULD NOT write their own validation | SHOULD, SHOULD NOT | protocol | **met**: `cryptography` and `ssl` (`core/mtls.py:28-32`) | None |
| `rfc8705@sha256:f9ca7c82d30f#section-7.4` | The server SHOULD accept a limited number of CAs as trust anchors | SHOULD | not ours | — | — |

## RFC 9449

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9449@sha256:2d8657f07291#section-2` | DPoP MUST always be used in conjunction with HTTPS | MUST | protocol | **not met**: a proof is created for an `http` URI (`core/dpop.py:464-469`) (run), and the verifier accepts an `http` request URI (`core/dpop_verify.py:561`, `:660`) (run) | None |
| `rfc9449@sha256:2d8657f07291#section-4.2` | The header MUST contain `typ` `dpop+jwt`, an asymmetric `alg` that is not `none`, and a `jwk` that holds no private key | MUST, MUST NOT | protocol | **met** (`core/dpop.py:471-475`, `:279-319`) (run) | `DPoPAlgorithm` is a closed enum (`core/dpop.py:45-59`; design 4.5) |
| `rfc9449@sha256:2d8657f07291#section-4.2` | The payload MUST contain a unique `jti`, `htm`, `htu` without query and fragment, and `iat` | MUST | protocol | **met** (`core/dpop.py:477-482`): a query and a fragment are dropped (run) | None |
| `rfc9449@sha256:2d8657f07291#section-4.2` | With an access token at a protected resource, the proof MUST also contain `ath`, the base64url SHA-256 of the token | MUST | protocol | **met** for UserInfo (`core/userinfo_logic.py:53-62`, `core/dpop.py:397-427`). **Caller** for any other resource: `create_dpop_proof` adds `ath` only when the token is passed (`core/dpop.py:484-485`) | None |
| `rfc9449@sha256:2d8657f07291#section-4.2` | When the server has provided a `DPoP-Nonce`, the proof MUST also contain `nonce` | MUST | flow: the value comes from an earlier response | **met**, through state held in the key: `DPoPKey` remembers the latest nonce per origin and role, and the next proof to that origin carries it (`core/dpop.py:163-191`, `core/token_client_logic.py:184-185`) (run) | Remembered state inside the protocol layer (design 4.1, 4.2) |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 1: there is not more than one `DPoP` header field | MUST | caller: the library is given one string (`core/token_binding.py:164`) | **met** in the fastapi middleware only (`middleware.py:481-482`). In the library, two proofs joined by a comma fail as a malformed JWT (run) | A check a rule governs, made in middleware (design 4.7) |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Checks 2 to 7: one well-formed JWT, the required claims, `typ`, an acceptable `alg`, the signature verifies with the `jwk`, no private key in it (also `#section-11.5`, `#section-11.6`) | MUST | protocol | **met**, raising (`core/dpop_verify.py:569-622`, `:723-731`) | Fixed algorithm list (`core/dpop_verify.py:71-86`; design 4.5) |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Checks 8 and 9: `htm` and `htu` match the request; servers SHOULD normalize the URI before comparing | MUST, SHOULD | protocol | **met** (`core/dpop_verify.py:733-736`, `:543-566`): case of scheme and host, the default port and the query are normalized (run) | None |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 10: if the server provided a nonce, the `nonce` claim matches it; a proof without one MUST NOT be accepted (`#section-11.3`) | MUST, MUST NOT | protocol (the comparison) and caller (issuing and remembering nonces) | **met** when the caller passes `expected_nonce` (`core/dpop_verify.py:746-750`) (run). The library issues no nonces | None |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 11: the proof is recent (`#section-11.1`: accepted only for a limited time) | MUST | protocol | **met**: 60 s plus 30 s leeway, and a replay cache the caller passes in (`core/dpop_verify.py:738-744`, `:776-782`) (run) | None; the cache is a value, as design 4.1 asks |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 12: `ath` equals the hash of the access token, and the proof key is the key the token is bound to | MUST | protocol | **met** (`core/dpop_verify.py:752-763`) (run) | None |
| `rfc9449@sha256:2d8657f07291#section-5` | To get a DPoP-bound token the client MUST send a valid proof with the token request; this applies to all access token requests regardless of grant type | MUST, prose | protocol | **met** for the authorization code and refresh grants (`core/token_client_logic.py:176-186`, `:278-287`). **Not expressible** for client credentials, device and token exchange requests: those models have no `dpop_key` (`core/models.py:853`, `:1434`, `:1489`) (run) | Design 4.3 says every request model takes the binding |
| `rfc9449@sha256:2d8657f07291#section-5` | If the response's `token_type` is not `DPoP`, the client MUST discard the response when the protection matters to the application | MUST | flow: the request asked for a bound token, so the answer has to be one | **caller**. `require_dpop_token_type` defaults to `False`, and a `Bearer` answer to a DPoP request is then a success (`core/models.py:948`, `core/token_client_logic.py:229-238`) (run). `FAPI2ClientProfile` sets it (`core/fapi.py:1468`, `:1509`). When set, the failure is returned, not raised | The lenient branch is the default; design 4.4 does not say whether this is "the server said no" or "a security check failed" |
| `rfc9449@sha256:2d8657f07291#section-5` | A public client MUST present a proof for the same key each time it uses the refresh token | MUST | flow. *Tie* to the token request | **caller**: the key is an argument of each request (`core/models.py:1046`) | No owner in the library |
| `rfc9449@sha256:2d8657f07291#section-5` | The server binds the token, answers `invalid_dpop_proof`, and enforces `dpop_bound_access_tokens` (`#section-5.2`) | MUST | not ours | — | — |
| `rfc9449@sha256:2d8657f07291#section-6` | Resource servers MUST be able to tell that a token is DPoP-bound and MUST ensure the proof's key is the bound one; `jkt` is the base64url SHA-256 JWK thumbprint (`#section-6.1`) | MUST | protocol | **met**, raising (`core/token_binding.py:355-403`, `core/dpop.py:342-377`) (run) | None |
| `rfc9449@sha256:2d8657f07291#section-6.2` | In an introspection response, `token_type`, if included, MUST be `DPoP` | MUST | not ours; protocol reads `cnf` from the response | `cnf` is read (`core/token_binding.py:347-352`); whether `token_type` is looked at was not read | — |
| `rfc9449@sha256:2d8657f07291#section-7` | A request to a DPoP-protected resource MUST include the proof and the token, with the `DPoP` authorization scheme (`#section-7.1`) | MUST | protocol | **met** for UserInfo (`core/userinfo_logic.py:53-62`). **Caller** elsewhere, with `build_dpop_headers` (`core/dpop.py:495-522`) | None |
| `rfc9449@sha256:2d8657f07291#section-7.1` | The resource server MUST check that a proof was received, check it by section 4.3, and check the key; it MUST NOT grant access unless all checks succeed | MUST, MUST NOT | protocol | **met**, raising (`core/token_binding.py:190-219`, `:222-270`) (run) | None; raising is what design 4.4 asks |
| `rfc9449@sha256:2d8657f07291#section-7.1` | The challenge: scheme `DPoP`, `error` and `algs` SHOULD be included, never with the `Proxy-` headers; recipients MUST ignore unknown parameters | MUST, MUST NOT, SHOULD | caller: the HTTP response belongs to the framework | **met** in the fastapi middleware (`middleware.py:161-178`, `:391-400`), fed by `accepted_algorithms` (`core/dpop_verify.py:449-453`). As a recipient the client does not parse the challenge: it looks for the text `use_dpop_nonce` anywhere in `WWW-Authenticate` (`core/dpop.py:580`) | None |
| `rfc9449@sha256:2d8657f07291#section-7.2` | A protected resource MUST reject a DPoP-bound token received as a bearer token | MUST | protocol | **met**, also when no presentation is given at all (`core/token_binding.py:196-197`, `:375-377`) (run) | None |
| `rfc9449@sha256:2d8657f07291#section-7.3` | It is RECOMMENDED that clients generate a unique proof for every attempt, retries included | RECOMMENDED | protocol | **met** for token and PAR requests: the proof is rebuilt on each attempt (`sync/token_client.py:48-51`). **Cannot tell** for UserInfo: identity-model#1117 reports the same proof resent on a backoff retry; not read here | None |
| `rfc9449@sha256:2d8657f07291#section-8` | On `use_dpop_nonce` with a `DPoP-Nonce` header, the client retries with the nonce in the proof | prose | flow: the retry depends on the previous response | **met**, inside the single call: one retry (`sync/token_client.py:126-147`, `:182-203`, `sync/par.py:67-82`) | A call the design names "one call to one endpoint" makes two requests and stores a value |
| `rfc9449@sha256:2d8657f07291#section-8` | Nonces MUST be unpredictable; there MUST NOT be more than one `DPoP-Nonce` header; the server MUST reject a nonce that does not match | MUST, MUST NOT | not ours | A response with two `DPoP-Nonce` headers is stored and replayed as the single value `a, b` (`core/dpop.py:546-548`, `:567`) (run) | — |
| `rfc9449@sha256:2d8657f07291#section-8.2` | The client MUST use the new nonce for the next token request and for all later ones until the server supplies another | MUST | flow | **met**, through the key: a nonce on any response, a 200 included, is recorded (`core/dpop.py:538-548`). The nonce is lost when the key is reloaded from PEM (run), and a `DPoPKey` cannot be pickled because it holds a lock (`core/dpop.py:135-140`) (run) | Hidden state; and the design's serializable flow state cannot hold today's `DPoPKey` |
| `rfc9449@sha256:2d8657f07291#section-9` | A resource server supplies its nonce with 401 and `WWW-Authenticate`; a nonce is used only at the server that issued it | prose | flow | **met**: nonces are kept per role and per origin, so an authorization server's nonce is not sent to a resource server on the same origin (`core/dpop.py:530-535`) (run). Two servers that share an origin and a role share one slot | Same as above |
| `rfc9449@sha256:2d8657f07291#section-10` | The `dpop_jkt` authorization request parameter binds the code to the key | OPTIONAL | flow: start has the key | **not supported**. No request model has the field (run); only the constant and `DPoPKey.jwk_thumbprint` exist (`oidc_constants.py:26`, `:140`, `core/dpop.py:322-324`) | Design 4.2 puts the key reference in the flow state and says nothing of `dpop_jkt` |
| `rfc9449@sha256:2d8657f07291#section-10.1` | With PAR, the key is communicated by `dpop_jkt` in the POST body or by a `DPoP` header on the PAR request | MUST (if used) | protocol | The header: **met** (`core/par_logic.py:60-69`). The parameter: not supported | None |
| `rfc9449@sha256:2d8657f07291#section-10.1` | The token request has to carry a proof for the same key that the PAR request named | MUST (on the server) | flow: one key across two calls. *Tie* | **caller**: the key is passed to the PAR builder and to the token builder separately (`core/fapi.py:1326`, `:1436`) | No owner in the library |
| `rfc9449@sha256:2d8657f07291#section-10` | The server rejects a token request whose key does not match `dpop_jkt`, and supports both PAR mechanisms | MUST | not ours | — | — |
| `rfc9449@sha256:2d8657f07291#section-11.2` | Deployments without nonces SHOULD NOT issue long-lived DPoP-bound access tokens | SHOULD NOT | not ours | — | — |

## RFC 9126

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9126@sha256:63ff5c59d001#section-2` | The token endpoint's client authentication rules and methods apply at the PAR endpoint; credentials are added the same way (`#section-2.1`) | prose | protocol | **met**: the same function authenticates both (`core/par_logic.py:71-73`) | A PAR failure has no error kind, so `invalid_client` and `use_dpop_nonce` are not told apart in the result (`core/par_logic.py:145-149`; design 4.4) |
| `rfc9126@sha256:63ff5c59d001#section-2` | The issuer identifier SHOULD be used as the assertion audience | SHOULD | protocol | Replaced by `rfc10070@sha256:7f251ee74f8a#section-5`; see that row | — |
| `rfc9126@sha256:63ff5c59d001#section-2.1` | The server MUST authenticate the client in the same way as at the token endpoint | MUST | not ours | — | — |

## RFC 9700

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `rfc9700@sha256:c00e2234fcd7#section-2.5` | It is RECOMMENDED to use asymmetric cryptography for client authentication: mutual TLS or `private_key_jwt` | RECOMMENDED | caller: chooses the method | **met** as far as a default can: with several credentials present the asymmetric one is used (`core/client_auth.py:76-79`) | None |
| `rfc9700@sha256:c00e2234fcd7#section-2.5` | Authorization servers SHOULD enforce client authentication | SHOULD | not ours | — | — |
| `rfc9700@sha256:c00e2234fcd7#section-2.2.1` | Authorization and resource servers SHOULD use sender-constrained access tokens, by mutual TLS or DPoP | SHOULD | caller: the resource server's policy | **met** as an option: `required_binding` defaults to `NONE` (`core/token_binding.py:123-133`). A bound token is always checked | None |
| `rfc9700@sha256:c00e2234fcd7#section-2.2.2` | Refresh tokens for public clients MUST be sender-constrained or rotated | MUST | not ours | — | — |
| `rfc9700@sha256:c00e2234fcd7#section-4.10.1` | DPoP can be used with public clients and, for confidential clients, can be combined with any client authentication method | prose | protocol: two fields (design 4.3) | **met** on the request models: mTLS authentication with a DPoP key sends both (run). **Not met** in `FAPI2ClientProfile`; see the FAPI rows | See the FAPI rows |

## FAPI 2.0 Security Profile

| Citation | Rule | Strength | Owner | Today | Differs from the design |
|---|---|---|---|---|---|
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 1: clients shall support sender-constrained access tokens using one or both of MTLS and DPoP | shall | flow (profile): validates the binding field | **met**, but the binding is never stated: it is worked out from `client_auth` (`core/fapi.py:1146`, `:614-629`) | Derived, where design 4.3 says a profile validates the pair and never derives |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 2: clients shall support client authentication using one or both of MTLS and `private_key_jwt` | shall | flow (profile): validates the authentication field | **met**: `client_auth` is a `PrivateKeyJwt` or an `MtlsClientAuth`, anything else is refused (`core/fapi.py:1167-1180`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Items 1 and 2 are two separate lists. Neither refers to the other, so each of the four pairings is allowed | shall (by structure) | flow (profile): validates the pair | **not met**, in four places. (a) `private_key_jwt` with a certificate-bound token cannot be written: the profile has one field, and a `private_key_jwt` profile has no certificate (`core/fapi.py:1146`, `:1165-1170`) (run). (b) mTLS authentication with a DPoP key is refused outright with `MTLS_WITH_DPOP` (`core/fapi.py:1047-1050`, `:1284-1285`) (run). (c) A `private_key_jwt` profile is refused when the server does not advertise DPoP, though the server may bind by certificate (`core/fapi.py:1009-1018`) (run). (d) An mTLS profile is refused when the server lists no mTLS authentication method, though the certificate could be used for binding alone (`core/fapi.py:1022-1030`) (run). `validate_fapi_client_config` accepts both pairings the profile cannot take (`core/fapi.py:649-690`) (run), and its docstring says so (`core/fapi.py:665-668`) | Two choices joined into one: known case 2 |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 3: access tokens are sent in the header, by RFC 6750 section 2.1 or RFC 9449 section 7.1 | shall | protocol | **met** for UserInfo (`core/userinfo_logic.py:53-62`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 5: with `private_key_jwt`, `aud` is the issuer identifier, as a string and not an array | shall | flow (profile) | **met**: a `PrivateKeyJwt` whose `issuer` is not the discovery issuer is refused at construction (`core/fapi.py:632-646`, `:1257`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 6: clients shall support refresh tokens and their rotation | shall | flow | A builder exists (`core/fapi.py:1471-1510`); keeping the rotated token is the caller's | Refresh as a flow is 5.1 in the design |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 7: with MTLS authentication or MTLS sender-constrained tokens, clients shall support `mtls_endpoint_aliases` | shall | flow (profile) | **met** for an mTLS-authenticated profile, on the PAR and token endpoints (`core/fapi.py:1182-1196`) (run). The second half of the rule cannot arise today, because pairing (a) cannot be written | Follows from the row above |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` | Item 8: with DPoP, clients shall support the server-provided nonce | shall | flow | **met**, through the state in `DPoPKey` | Hidden state |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.2.1` | Items 4 to 6 and 8: the server issues only sender-constrained tokens, by MTLS or DPoP; authenticates clients by MTLS or `private_key_jwt`; accepts only its issuer as `aud` | shall | not ours; the profile reads the metadata | `validate_fapi_discovery` requires one allowed method of each kind to be advertised (`core/fapi.py:727-753`, `:870-896`) | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.2.1` | Items 10 and 12: with DPoP the server may use nonces and shall support code binding to the DPoP key; clients are not required to use it (`#section-5.3.3.1` note 2) | shall, may | not ours | — | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.2.2` | Item 4: the server shall reject pushed authorization requests without client authentication | shall | not ours | The profile always authenticates the PAR (`core/fapi.py:1350-1352`) | — |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` | Item 5: resource servers shall support and verify sender-constrained access tokens using one or both of MTLS and DPoP | shall | protocol (the check) and caller (the policy) | **met**: both bindings are verified. `required_binding` names one binding, so a resource server that takes both cannot require "either" (`core/token_binding.py:123-133`) | None |
| `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.4.1` | JWTs, which includes the client assertion and the DPoP proof, use PS256, ES256 or EdDSA; RSA keys of 2048 bits or more | shall | flow (profile): a policy narrowed by the profile (design 4.5) | **met** (`core/fapi.py:600-610`, `:619-620`) | Fixed list (`core/fapi.py:57`) |

## Gaps

Each gap names the rules it breaks by citation. "Existing issue" was checked with
`gh issue list -R jamescrowley321/identity-model --state all --search` on 2026-12-24 for
`dpop_jkt`, `DPoP nonce`, `client_secret_jwt`, `client credentials DPoP`,
`mtls_endpoint_aliases`, `client-authentication+jwt`, `sender constraint`,
`require_dpop_token_type`, `DPoPKey`, `token binding`, `empty client_secret`, `RFC 10070`,
`MTLS_WITH_DPOP` and `DPoP https htu`. Several issues named below are open although
`release/v5` already contains their change; the tree, not the issue state, is what was
measured.

1. **`FAPI2ClientProfile` joins client authentication and token binding.** One field,
   `client_auth`, and the binding follows from it. `private_key_jwt` with a certificate-bound
   token cannot be written; mTLS authentication with DPoP is refused; and two server-support
   checks assume the derived pairing. Breaks the independence of items 1 and 2 of
   `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1`, and the prose of
   `rfc8705@sha256:f9ca7c82d30f#section-4` and `rfc9700@sha256:c00e2234fcd7#section-4.10.1`.
   It is too strict, not unsafe. **Breaking, 5.0** (the field changes; design section 5).
   identity-model#1083 covers the first pairing only, sorts it after 5.0, and proposes an
   optional field "defaulting to today's derivation", which design 4.3 rules out ("never
   derives one from the other"). The two disagree and a person has to pick. It is known case 2
   of identity-brain#186.
2. **Request models have no binding field, and `mtls` means three things.** The same field
   loads the certificate, is the authentication method by default, and is the only way to ask
   for a certificate-bound token; the method itself is guessed by precedence when not set.
   No rule is broken: every pairing can be sent. It differs from design 4.3 ("two independent
   fields" on every request model). **Breaking, 5.0.** No issue; identity-model#1056 (closed)
   added the explicit `client_auth_method`.
3. **The DPoP server nonce is remembered inside `DPoPKey`, and single calls retry.** The rules
   are met (`rfc9449@sha256:2d8657f07291#section-8.2`, `#section-9`); the place is wrong under
   design 4.1 and 4.2. Three consequences found: the nonce is lost when a key is reloaded,
   the key cannot be serialized with its state, and two servers on one origin share a slot.
   **Breaking, 5.0** (design section 5). identity-model#784 is the request that put the
   state there. See the first design point below before this is planned.
4. **A `Bearer` answer to a DPoP request is accepted unless the caller opts out.** Breaks the
   "MUST discard" of `rfc9449@sha256:2d8657f07291#section-5` whenever the caller wanted the
   protection and did not set `require_dpop_token_type`. **Breaking, 5.0** if the default
   changes or the check moves into the flow. identity-model#1063 (closed) made it opt-in;
   identity-model#956 lists downgrade handling.
5. **Nothing carries one key or one certificate across the steps.** The DPoP key of the PAR
   request, the token request, the refresh and the resource request, and the certificate of
   the token request and the resource request, are separate arguments each time. Breaks
   nothing if the caller is consistent; the rules are
   `rfc9449@sha256:2d8657f07291#section-5` (same key on refresh), `#section-10.1`, and
   `rfc8705@sha256:f9ca7c82d30f#section-3` (same certificate). **Breaking, 5.0** for the
   authorization code flow, whose flow state carries the key (design 4.2); **additive, 5.1**
   for refresh and resource requests. No issue.
6. **An empty-string `client_secret` is sent as HTTP Basic with an empty password, without
   `client_id` in the body.** Breaks `rfc6749@sha256:535362fa3b4c#section-3.2.1` for a public
   client configured that way, and the PKCE check on the same request reads it as public.
   **Breaking, 5.0** (what is sent changes). No Python issue; identity-model#1163 is the Go
   and Rust client credentials case.
7. **A DPoP-bound token cannot be requested with the client credentials, device or token
   exchange grants.** Breaks `rfc9449@sha256:2d8657f07291#section-5` ("regardless of grant
   type") for those callers, and design 4.3. **Additive, 5.1**; in 5.0 if gap 2 adds the
   binding field to every model at once. No issue.
8. **DPoP is accepted over `http`, creating and verifying.** Breaks
   `rfc9449@sha256:2d8657f07291#section-2`. **Breaking, 5.0** (input accepted today would be
   refused). No issue. A resource server behind a TLS terminator passes the external URI, so
   it is not affected; local test servers are.
9. **The assertion audience is not tied to the server outside the FAPI profile.**
   `PrivateKeyJwt.issuer` takes any string. Meets
   `rfc10070@sha256:7f251ee74f8a#section-4` only if the caller passes the issuer. A flow has
   the discovery document and can check it. **Additive, 5.1**; part of 5.0 if the 5.0 flow
   builds the token request. identity-model#1120 and identity-model#950 made the field
   required and are in the tree.
10. **mTLS endpoint aliases are the caller's job outside the profile.** Breaks
    `rfc8705@sha256:f9ca7c82d30f#section-5` when the caller forgets. **Additive, 5.1.**
    identity-model#1087.
11. **PAR failures have no error kind, and two modules raise plain `ValueError`.**
    `core/par_logic.py:81`, `:84`, `:145-149`; `core/mtls.py:58`, `:69`. No rule broken; it
    differs from design 4.4. **Breaking, 5.0** (design section 5). identity-model#1123 covers
    the remaining `ValueError`s.
12. **The fastapi package decides two things in this capability.** It applies check 1 of
    `rfc9449@sha256:2d8657f07291#section-4.3`, and its login router authenticates with a
    client secret only and holds no DPoP key (`login.py:250`, `:326`). Differs from design
    4.7. **Breaking for the fastapi package, 5.0.** identity-model#1021 and
    identity-model#1115 are fastapi backlogs for DPoP.
13. **The client assertion is not typed.** The SHOULD of
    `rfc10070@sha256:7f251ee74f8a#section-4`. **Additive, 5.1.** No issue.
14. **`dpop_jkt` is not supported.** OPTIONAL in
    `rfc9449@sha256:2d8657f07291#section-10`; the PAR header route covers FAPI.
    **Additive, 5.1.** No issue.
15. **`client_secret_jwt` has no owner.** Defined by
    `openid-connect-core-1_0@sha256:4d016752a645#section-9`; not implemented, and not in the
    design's list. **Additive, 5.1**, or a written decision not to support it.
    identity-model#213 (closed) named it in its title.
16. **A resource server cannot require "DPoP or mTLS".**
    `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.4` item 5 allows both.
    **Additive, 5.1.** identity-model#1088.

Two issues named in the brief need no gap: the changes of identity-model#950 and
identity-model#934 are in the tree (`ClientAuthMethod.requires_secret` no longer exists;
`aud` is the issuer). identity-model#1234 is Go and Rust only. identity-model#1084 concerns
ID Token and JARM validation and is in the callback table.

Four points are about the design, not the code.

- **Design section 5 moves the nonce out of `DPoPKey` in 5.0, and design section 7 ships only
  the authorization code flow in 5.0.** `rfc9449@sha256:2d8657f07291#section-8.2` says "The
  client MUST use the new nonce value supplied for the next token request and for all
  subsequent token requests until the authorization server supplies a new nonce", and
  `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` item 8 says clients "if
  using DPoP, shall support the server provided nonce mechanism". Refresh and resource
  requests are single calls in 5.0. If the nonce leaves the key before those have a flow to
  hold it, they lose it, unless the protocol call takes a nonce in and hands the new one
  back. The design should say which.
- **A nonce belongs to a client and a server, not to one login.** The same sentence of
  `#section-8.2` spans every later token request. Stored in a per-login flow state, each new
  login starts without it and pays one extra round trip. That is allowed
  (`#section-8`: "this situation is self-correcting"), but it is a cost the design does not
  mention.
- **Design 4.3 says token binding is "one of: none, DPoP, mTLS".** No rule read here forbids
  a token bound both ways, the resource-server code checks both confirmations when both are
  present (`core/token_binding.py:385-403`), and a request with a DPoP key and a certificate
  is sent today (run). "One of" would refuse that. Also, the field can only say what the
  client asks for: `rfc8705@sha256:f9ca7c82d30f#section-3` reads "When mutual TLS is used by
  the client on the connection to the token endpoint, the authorization server is able to
  bind the issued access token to the client certificate", and
  `rfc9449@sha256:2d8657f07291#section-5` reads "An authorization server MAY elect to issue
  access tokens that are not DPoP bound". With mTLS authentication, "binding: none" is not
  the client's to choose, and nothing in the token response says a token is certificate-bound.
- **Design section 2 says request models "already carry `private_key_jwt`, `mtls` and
  `dpop_key` as independent fields".** Measured: they are separate fields, but `mtls` is not
  independent of client authentication (gap 2).

No rule read here contradicts design 4.3's main statement. Three texts support it:
items 1 and 2 of `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1`,
`rfc8705@sha256:f9ca7c82d30f#section-4` ("can be used independently of each other") and
`rfc9700@sha256:c00e2234fcd7#section-4.10.1` ("can be combined with any client authentication
method"). Its last sentence, on one certificate per connection, is narrower than
`rfc8705@sha256:f9ca7c82d30f#section-3`, which requires the same certificate on a later
connection to another server.

## Rules with no owner

Nothing in the library or the fastapi package does these today.

| Citation | Rule |
|---|---|
| `openid-connect-core-1_0@sha256:4d016752a645#section-9` | `client_secret_jwt`. The design names no owner either |
| `rfc8705@sha256:f9ca7c82d30f#section-3` | Use the same certificate at the resource as at the token endpoint |
| `rfc9449@sha256:2d8657f07291#section-5` | Use the same DPoP key when the refresh token is used |
| `rfc9449@sha256:2d8657f07291#section-10.1` | Use the same DPoP key for the PAR request and the token request |
| `rfc9449@sha256:2d8657f07291#section-10` | Send `dpop_jkt` |
| `rfc9449@sha256:2d8657f07291#section-2` | Refuse DPoP over a non-HTTPS URI |
| `rfc10070@sha256:7f251ee74f8a#section-4` | Check that the assertion audience is the server's issuer, outside the FAPI profile |
| `rfc10070@sha256:7f251ee74f8a#section-4` | Type the assertion `client-authentication+jwt` |
| `rfc8705@sha256:f9ca7c82d30f#section-5` | Choose the mTLS alias of an endpoint, outside the FAPI profile. Assigned to a flow above; today a helper |
| `rfc9449@sha256:2d8657f07291#section-4.3` | Check 1, more than one `DPoP` header. Assigned to the caller above; the library has no input for it and does not say so |

## Public functions with no rule

Names exported from `py_identity_model` (and `aio`) in this capability whose behaviour no rule
read here asks for.

| Name | Where | What has no rule behind it |
|---|---|---|
| `FAPI2ClientProfile`: mTLS with a DPoP key refused (`FAPIViolationCode.MTLS_WITH_DPOP`) | `core/fapi.py:1047-1050`, `:1284-1285` | A refusal the profile's own text allows; gap 1 |
| `FAPI2ClientProfile`: DPoP support required of the server for a `private_key_jwt` client, and an mTLS authentication method required for a client with a certificate | `core/fapi.py:1009-1018`, `:1022-1030` | Both follow from the derived pairing, not from a rule; gap 1 |
| `DPoPKey.nonce_for`, `DPoPKey.remember_nonce` | `core/dpop.py:167-191` | The rule is about the client; no rule puts the memory in the key. Gap 3 |
| `extract_dpop_nonce` | `core/dpop.py:551-582` | One step of `rfc9449@sha256:2d8657f07291#section-8` exported alone, for a retry the library's own calls already make |
| `build_dpop_headers` | `core/dpop.py:495-522` | Pairs any proof with any token; whether the proof carries that token's `ath` is not checked |
| `create_dpop_proof`: `http` accepted, method upper-cased | `core/dpop.py:464-469`, `:479` | Gap 8. No rule asks for the method to be upper-cased; HTTP methods are case-sensitive |
| `resolve_client_auth_method` precedence (not exported from the package root; it decides every request) | `core/client_auth.py:65-82` | No rule orders the methods. `rfc6749@sha256:535362fa3b4c#section-2.3` says one method per request, and OpenID Connect Core says the registered one |
| `MtlsClientAuth.auth_method` required to be an mTLS method | `core/models.py:833-844` | `rfc8705@sha256:f9ca7c82d30f#section-4` allows a certificate with no mTLS authentication; gap 2 |
| `require_dpop_token_type` defaulting to `False` | `core/models.py:948`, `:1047` | The text leaves the choice to the application; no rule makes "accept" the default. Gap 4 |
| `build_client_assertion`: `iat` and `nbf` 10 s in the past (not exported from the package root) | `core/client_assertion.py:31`, `:107` | Clock tolerance is the server's (`rfc7523@sha256:718fd1261b19#section-3` item 4). Harmless |
| `validate_fapi_client_config` | `core/fapi.py:649-690` | Has rules behind it, and contradicts the profile exported beside it; gap 1 |
| `TokenBinding` | `core/token_binding.py:123-133` | Has rules behind it. It is the design's binding vocabulary (none, DPoP, mTLS), but exists for resource servers only; no client request model uses it |

`core/client_auth.py` and `core/client_assertion.py` also list `apply_client_auth`,
`basic_auth_credentials`, `apply_private_key_jwt` and `build_client_assertion` in their
`__all__`. They are steps of one rule and are not exported from the package root.

## Where codecite fell short

Only what the first table (`authorization-callback.md`) does not already list.

- **A document that updates another is not connected to it.** `requirements` for
  `RFC 7523 §3` returns item 3 ("The token endpoint URL of the authorization server MAY be
  used") with no sign that `rfc10070@sha256:7f251ee74f8a#section-4` replaces it. RFC 10070
  was found only because the Python code cites it.
- **In an updating document, replaced and replacing text are listed side by side.**
  `requirements` for `RFC 10070 §5` prints both "SHOULD be used as the value of the audience"
  (the old RFC 9126 text, quoted to be replaced) and "MUST be used as the sole value of the
  audience", unmarked. `RFC 10070 §4` does the same.
- **Definition lists without a keyword are dropped, and repeated ones lose their parent.**
  `requirements` for `OpenID Connect Core §9` returns none of the method definitions
  (`client_secret_basic`, `client_secret_post`, `none`) and prints the claim list twice, once
  for `client_secret_jwt` and once for `private_key_jwt`, without saying which is which.
- **The sentences that decide this capability have no keyword at all.**
  "can be used independently of each other" (`rfc8705@sha256:f9ca7c82d30f#section-4`) and
  "can be combined with any client authentication method"
  (`rfc9700@sha256:c00e2234fcd7#section-4.10.1`) are not returned by `requirements`; the first
  section yields one SHOULD about refresh tokens and the second nothing of its own.
- **Structure carries a rule that no statement states.** That FAPI 2.0 lets the two choices be
  combined freely is nowhere a sentence: it is two list items that do not refer to each other.
  The items are returned; the independence has to be inferred.
- **Rules cannot be filtered by who must follow them.** 21 of the 101 rows are for the
  authorization server, and in RFC 9449 section 4.3 and RFC 7523 section 3 nearly every
  returned statement is. Sorting them out was done by hand.
- **A section with no statements of its own still returns pages of its neighbours'.**
  `RFC 9449 §9` has none and returns 20 from sections 4.2, 7, 7.1, 8 and 8.2.

`read` prints 80 lines by default and says when the quote is partial; `--max-lines 500` gave
the rest of RFC 9449 section 7.1. That is a default to know, not a shortfall.

## Does the method find the known defect

Yes, with one qualification.

Items 1 and 2 of `fapi-security-profile-2_0@sha256:26a49ad19b1f#section-5.3.3.1` came out of
`codecite requirements identity "FAPI 2.0 Security Profile §5.3.3.1"` as two separate numbered
steps. Reading `core/fapi.py` against them gives **not met** at `:1146`: one field, so the
pairing of item 2's `private_key_jwt` with item 1's MTLS has nowhere to go. The run confirmed
it: a `private_key_jwt` profile has `mtls = None`, and its token request is refused without a
DPoP key.

The qualification: the tool returned the two items, not the statement that they are
independent. That came from reading `rfc8705@sha256:f9ca7c82d30f#section-4` and
`rfc9700@sha256:c00e2234fcd7#section-4.10.1`, both plain prose.

The known case is described in identity-brain#186 as a refusal. Measured, it is not: nothing
refuses `private_key_jwt` with a certificate-bound token; it cannot be written. The same two
rows surfaced three things the known case did not name: the other pairing (mTLS authentication
with DPoP) *is* refused explicitly, and two server-support checks rest on the same derivation.

The second thing to look at, `DPoPKey` holding server nonces, surfaced from
`rfc9449@sha256:2d8657f07291#section-8.2` and `#section-4.2` (both returned by
`requirements`), as rows that are **met** and differ from the design only in where the state
lives.

## Not determined

- That the client certificate is presented on the wire: read in `sync/http_client.py` and
  `core/mtls.py`, not run (it needs a TLS server that asks for a certificate).
- `aio/` was not read line by line; `aio/token_client.py`, `aio/par.py` and
  `aio/token_binding.py` are taken to mirror `sync/`.
- The introspection, revocation, device authorization and token exchange requests were
  checked only as far as their call to `apply_client_auth` and their `mtls` transport
  (`core/introspection_logic.py:51`, `core/revocation_logic.py:43`,
  `core/device_auth_logic.py:73`, `:186`, `core/token_exchange_logic.py:111`).
- Dynamic client registration (`core/registration_logic.py`) was not read, so the
  registration rules of RFC 8705 sections 2.1.2, 2.2.2 and 3.4 and of RFC 9449 section 5.2
  have no "today".
- Whether a UserInfo retry reuses a DPoP proof (identity-model#1117).
- Whether an introspection response's `token_type` is checked
  (`rfc9449@sha256:2d8657f07291#section-6.2`).
- Whether the PAR endpoint URL is required to be `https` outside the FAPI profile
  (`rfc9126@sha256:63ff5c59d001#section-2`).
- The server-side lists (RFC 9449 section 4.3 as an authorization server, RFC 7523 section 3)
  were not worked item by item, since the library is not an authorization server.
- Documents not in the corpus were not needed. RFC 7591, RFC 8414, RFC 7662, RFC 7009,
  RFC 6750, RFC 7800 and RFC 7638 are in it and were not read for this table.
- Go and Rust behaviour.
