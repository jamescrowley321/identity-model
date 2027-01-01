# CHANGELOG

<!-- version list -->

## v5.0.0-a.1 (2026-11-26)

### Bug Fixes

- **discovery**: Reject a document whose issuer is not the requested issuer
  ([`b11f2f2`](https://github.com/jamescrowley321/identity-model/commit/b11f2f2d606326e8add4ef955b0c381f5aa90ae4))

- **fapi**: Check the DPoP key against the advertised algorithms; refuse host-less endpoints
  ([`7d7029d`](https://github.com/jamescrowley321/identity-model/commit/7d7029d29bb04d383ef1a1464f5aaf1397f758ed))

- **fapi**: Check the profile's own auth and binding against discovery
  ([`6fd820b`](https://github.com/jamescrowley321/identity-model/commit/6fd820bce786ff8cd95ffde686e2227585bd2dbd))

- **fapi**: Document that the FAPI validators are wider than the profile
  ([`aa8a0b9`](https://github.com/jamescrowley321/identity-model/commit/aa8a0b91aff6527c8022fa57b0a9313d9929c863))

- **fapi**: FAPI 2.0 discovery validator treats absent metadata as non-compliant
  ([`751af29`](https://github.com/jamescrowley321/identity-model/commit/751af292ce6351ad53a054c096797f872f90ddc1))

- **fapi**: The PAR endpoint discovery check requires a URL string
  ([`487c649`](https://github.com/jamescrowley321/identity-model/commit/487c64959241c922dfe24a6178385159b83d2939))

- **py**: Accept a provider's several issuer values in discovery mode
  ([`7ddc426`](https://github.com/jamescrowley321/identity-model/commit/7ddc426243ca7a386e3b190c411abb99dff1b040))

- **py**: Accept a replay cache method with no introspectable signature
  ([`bacef5d`](https://github.com/jamescrowley321/identity-model/commit/bacef5d4d9bee81c65f51eafd26643eee84e049e))

- **py**: Accept refresh-issued ID Tokens with nonce=RefreshNonce(original)
  ([`272bfdd`](https://github.com/jamescrowley321/identity-model/commit/272bfddb8af513dd291ba1250dfea92e7e395098))

- **py**: Address private_key_jwt assertions to the issuer when known
  ([`85fc5f7`](https://github.com/jamescrowley321/identity-model/commit/85fc5f7d019f2e485e67f9a138d0f0b50e6310ae))

- **py**: Address review of the protocol-flow MUSTs
  ([`fe3d2a1`](https://github.com/jamescrowley321/identity-model/commit/fe3d2a1ab3862d359c1295a34c14a3a6e2bff066))

- **py**: Address review on JAR and FAPI key checks
  ([`c0e71cc`](https://github.com/jamescrowley321/identity-model/commit/c0e71ccdb9d0c391b2cca42bd33faa7b3fbddfb9))

- **py**: AsyncDPoPReplayCache is not runtime_checkable; build options once in docs
  ([`c2824cd`](https://github.com/jamescrowley321/identity-model/commit/c2824cd60d8e3d980bbe09e2f6d777710cce57e4))

- **py**: Cache a JWKS without max-age for 1 hour, not 24
  ([`cc42462`](https://github.com/jamescrowley321/identity-model/commit/cc42462c384df89eeb8d56e4ddcdcf458983ded6))

- **py**: Check introspected cnf against the presentation
  ([`148e7a1`](https://github.com/jamescrowley321/identity-model/commit/148e7a12d60adacc7b6e6e9bf837e77b23f1df43))

- **py**: Check signed PAR client_id and iss, re-check a reassigned request
  ([`fc298a6`](https://github.com/jamescrowley321/identity-model/commit/fc298a63531bb2b8f23187bd7e85345ea5ffe20d))

- **py**: Check the sender constraint on access tokens only
  ([`443db74`](https://github.com/jamescrowley321/identity-model/commit/443db7475c2026edd73e96e67b743c33dba5e8ce))

- **py**: Classify a not-yet-valid token as the iat kind
  ([`3d3d1d2`](https://github.com/jamescrowley321/identity-model/commit/3d3d1d21489b2a3be159fd6526a77a83419853c8))

- **py**: Close replay and certificate-binding gaps in resource-server DPoP checks
  ([`bfda1b9`](https://github.com/jamescrowley321/identity-model/commit/bfda1b9c388d25ec6e966d37698469e63b0b2ce4))

- **py**: Copies of an in-memory replay cache are the same cache
  ([`f462333`](https://github.com/jamescrowley321/identity-model/commit/f4623331922967f7b1aea342ffcdc4a38403d291))

- **py**: Declare the discovery issuer match as a breaking change
  ([`61ec032`](https://github.com/jamescrowley321/identity-model/commit/61ec032ff4d1ad30c244bd89df72dae5ff317482))

- **py**: Default algorithm allowlist and verification key-strength floor
  ([`c4307d5`](https://github.com/jamescrowley321/identity-model/commit/c4307d5cbc07dc2f5e9f5c6bbff0c0a65b1ef4ba))

- **py**: Document awaited aio binding checks and harden replay-cache answers
  ([`d01bc40`](https://github.com/jamescrowley321/identity-model/commit/d01bc40bfdeb5b2df01d2608608fe5bd0ee24444))

- **py**: Document that a malformed introspected cnf is treated as unbound
  ([`2fe8c8a`](https://github.com/jamescrowley321/identity-model/commit/2fe8c8aeeb3242ae03c5f6e5d0505b122c2e4830))

- **py**: DPoP client options — opt-in needs a key, keep refused tokens, load keys
  ([`04371a8`](https://github.com/jamescrowley321/identity-model/commit/04371a861d387794b21e13c54d16c18e7d15cdbb))

- **py**: Drop equivalent mutants in the access-token binding path
  ([`839b83e`](https://github.com/jamescrowley321/identity-model/commit/839b83e5e9bdd1b2ff8fc5492bac93ff34c8ac29))

- **py**: Drop the duplicate key-alg check and pin key selection with tests
  ([`9de6254`](https://github.com/jamescrowley321/identity-model/commit/9de62540b62259bd8c2b56a1794f8bfa0987f09a))

- **py**: Drop the equivalent PEM-encoding mutant and pin loader messages
  ([`7528fd0`](https://github.com/jamescrowley321/identity-model/commit/7528fd0aa2f9a4e772e1d68250693750804d2731))

- **py**: Empty client_id, kid and use mean absent
  ([`f9fa93f`](https://github.com/jamescrowley321/identity-model/commit/f9fa93f03ba0e0598805b9504a4848a046b36f62))

- **py**: Empty HMAC keys fail the floor; logout tokens need a client_id
  ([`a6b5cf8`](https://github.com/jamescrowley321/identity-model/commit/a6b5cf87fe6d63645bfb0d517cbc3d1eff1aa2a5))

- **py**: Enforce a manual key's alg and type-check advertised JARM algs
  ([`f37d1bf`](https://github.com/jamescrowley321/identity-model/commit/f37d1bfa25d91a9cbe611de906d482c038a3a071))

- **py**: Enforce ID/logout token claim rules and verification-key policy
  ([`6750aa2`](https://github.com/jamescrowley321/identity-model/commit/6750aa2ef559f37e9bc382d39895c1fde6042335))

- **py**: Enforce JAR and signing-key spec MUSTs
  ([`b15935a`](https://github.com/jamescrowley321/identity-model/commit/b15935a65c5de90695274d0719deac74e4773915))

- **py**: Enforce token-response, request-parameter, DPoP nonce and UserInfo sub MUSTs
  ([`5f0108f`](https://github.com/jamescrowley321/identity-model/commit/5f0108fcda32ce609cd349d6e2c72ac2850d649a))

- **py**: Expect typed key/alg error in issuer-pinning default test
  ([`4784ace`](https://github.com/jamescrowley321/identity-model/commit/4784aceafaf51e3ae1747baf30a09ea8d3b19174))

- **py**: Fail closed on inactive or failed introspection
  ([`4b47464`](https://github.com/jamescrowley321/identity-model/commit/4b4746491eeb4114a1d18d12c698d58327ae082f))

- **py**: Keep advertised_jarm_algorithms a function
  ([`53cf6fe`](https://github.com/jamescrowley321/identity-model/commit/53cf6fe154d964ff5ad861bef97064d50a4db2bd))

- **py**: Keep cached documents per transport trust scope
  ([`7684288`](https://github.com/jamescrowley321/identity-model/commit/7684288ca700cd1e0be5c8d19680bee84089e4cf))

- **py**: Keep credentials out of request model repr
  ([`5764136`](https://github.com/jamescrowley321/identity-model/commit/5764136dad7da5653bba01d208fe63916763d06e))

- **py**: Keep require_dpop_token_type opt-in, as RFC 9449 §5 requires
  ([`ffefae1`](https://github.com/jamescrowley321/identity-model/commit/ffefae13f554468de4900bf2301087522627f9b8))

- **py**: Keep the binding check out of the shared JWT helper
  ([`e5d6c17`](https://github.com/jamescrowley321/identity-model/commit/e5d6c178ee2afb920bb50bb3d84eff25552509de))

- **py**: Keep the cached-key verdict when a JWKS refresh fails
  ([`53ba0f9`](https://github.com/jamescrowley321/identity-model/commit/53ba0f97129753afb3f8291d963e2dae7a7b2fa5))

- **py**: Key DPoP nonces by a (role, scheme, host, port) tuple
  ([`dce43f2`](https://github.com/jamescrowley321/identity-model/commit/dce43f269ae70fb884d8a4849f33b58e16bce58d))

- **py**: Kill the surviving check_compact_jws mutants
  ([`904b310`](https://github.com/jamescrowley321/identity-model/commit/904b31055fcf1a43cc796188cd615c2fd9b083d9))

- **py**: Leave keys cryptography can't load to signing in load_signing_key
  ([`09a56f4`](https://github.com/jamescrowley321/identity-model/commit/09a56f406d3326a76bf179db15a55cb1418c2ba2))

- **py**: List every exception class in py_identity_model.exceptions.__all__
  ([`66a9e8f`](https://github.com/jamescrowley321/identity-model/commit/66a9e8f31bef42354939c41f220ca4b510bede92))

- **py**: Make client_auth_method keyword-only
  ([`4c1e3ae`](https://github.com/jamescrowley321/identity-model/commit/4c1e3ae756948a32b74ad455b026b8c546543cc3))

- **py**: Make device token polling a single attempt
  ([`b08a511`](https://github.com/jamescrowley321/identity-model/commit/b08a51120631e706361987137aad01bacd22b62c))

- **py**: Measure bytes JWK members against the key-strength floor
  ([`e7135f6`](https://github.com/jamescrowley321/identity-model/commit/e7135f60cfa6098feb0932ee94cf54dffc8aff9e))

- **py**: Measure JWK members with PyJWT's base64url decoder
  ([`6e2d109`](https://github.com/jamescrowley321/identity-model/commit/6e2d109af0cf08718ac55582b1ff9caadf93a4c1))

- **py**: Move accepted_algorithms logic out of the property body
  ([`61b3955`](https://github.com/jamescrowley321/identity-model/commit/61b395572a128909667c2d5066251dd812c2dac8))

- **py**: Name malformed and mismatched keys neutrally and document the typed error
  ([`d01b6f1`](https://github.com/jamescrowley321/identity-model/commit/d01b6f1e8b03ebb5a2b39fb127ce481715407206))

- **py**: Never retry authorization_code and refresh_token requests
  ([`560e7a0`](https://github.com/jamescrowley321/identity-model/commit/560e7a0f740a0f8f1888d82a650331dde35f3e3e))

- **py**: Never verify signatures with use=enc keys
  ([`ab4e75f`](https://github.com/jamescrowley321/identity-model/commit/ab4e75fabdfc1ad9df9b14d2c1f0be8249129edf))

- **py**: One algorithm allowlist policy per purpose
  ([`2b880ac`](https://github.com/jamescrowley321/identity-model/commit/2b880acbdf767910f245ba84e7a3f75567f3ce20))

- **py**: Pin introspection DPoP options and per-kind error messages
  ([`ffc82f9`](https://github.com/jamescrowley321/identity-model/commit/ffc82f90463825d93476a847bef04990401cae8e))

- **py**: Pin the error contract of the algorithm-policy rejections
  ([`9aa752e`](https://github.com/jamescrowley321/identity-model/commit/9aa752ed24a681f10be5c45ae643cdfab69931aa))

- **py**: Pin the malformed-token contract under the security gate
  ([`d3a2622`](https://github.com/jamescrowley321/identity-model/commit/d3a2622c8c503fcfbe37ae9fb485837f738d357f))

- **py**: Pin the replay-check arguments and rehash moved waivers
  ([`9cb10ab`](https://github.com/jamescrowley321/identity-model/commit/9cb10ab460652ac86eab38f01451c1d48fa47c96))

- **py**: Raise discovery failures from signed introspection; pin typed-error contracts
  ([`37fd3f4`](https://github.com/jamescrowley321/identity-model/commit/37fd3f493b3b3c1a84b4eda47c8152403d3bb4f9))

- **py**: Raise IdTokenNonceError for a non-ASCII nonce
  ([`1059f0f`](https://github.com/jamescrowley321/identity-model/commit/1059f0fa94818b01ca67a190881cf4762ae8c9c0))

- **py**: Raise InvalidArgumentError for an invalid PrivateKeyJwt.issuer
  ([`b994391`](https://github.com/jamescrowley321/identity-model/commit/b9943919f8d0ca2617dad579716fbdcebbdfdab7))

- **py**: Raise MalformedTokenException for a token that is not a compact JWS
  ([`93b5d05`](https://github.com/jamescrowley321/identity-model/commit/93b5d0560b23f3d1126d072a9465418bcf6f9e58))

- **py**: Raise typed discovery, JWKS, configuration and argument errors
  ([`2996884`](https://github.com/jamescrowley321/identity-model/commit/29968840f88ee255c9d6132f28af39c5400bed3a))

- **py**: Read ProcessLocal's pid and value as one snapshot
  ([`d28fbeb`](https://github.com/jamescrowley321/identity-model/commit/d28fbeb11f65c2f4538cc63c83e64d6aea560346))

- **py**: Record each response's DPoP-Nonce once and test every call site
  ([`08bad6a`](https://github.com/jamescrowley321/identity-model/commit/08bad6aec225390f914c1b13939643bcfac5b80c))

- **py**: Refresh error messages never embed exception text
  ([`d777e02`](https://github.com/jamescrowley321/identity-model/commit/d777e02fb3fba4698d5fbb7e25bc411aac479f02))

- **py**: Refuse a 4.x replay cache and required DPoP without options up front
  ([`c304cbb`](https://github.com/jamescrowley321/identity-model/commit/c304cbbaa61fc522f1b950af67010884d29ceb3c))

- **py**: Refuse a blank or non-string PAR request_uri
  ([`3e1fb13`](https://github.com/jamescrowley321/identity-model/commit/3e1fb13b2aaaf24d565dbb2beebe80b68962809b))

- **py**: Refuse any other extra_metadata client_id, including None
  ([`92d72f5`](https://github.com/jamescrowley321/identity-model/commit/92d72f5fb1500206dcde65051fc222bc756feb2a))

- **py**: Refuse control characters and leading whitespace in an issuer; address review
  ([`aa68532`](https://github.com/jamescrowley321/identity-model/commit/aa68532a3908117ca2a3a10f54c4764aebf9d152))

- **py**: Reject a bare string as trusted_audiences
  ([`1f256bd`](https://github.com/jamescrowley321/identity-model/commit/1f256bd65e0c1e899702f0700988edc740fec5f9))

- **py**: Reject a JWT whose typ names another kind in validate_token
  ([`2d5b14c`](https://github.com/jamescrowley321/identity-model/commit/2d5b14c1d85f1989009b4dfa0920fdc0b93df92e))

- **py**: Reject a non-string alg before shared-kid selection; match ECDSA curve
  ([`ef9767b`](https://github.com/jamescrowley321/identity-model/commit/ef9767b6a4ff6102d9edaaac6d29241de435196d))

- **py**: Reject an explicit non-FAPI client_auth_method in FAPI validation
  ([`711d7b2`](https://github.com/jamescrowley321/identity-model/commit/711d7b21c9f45b4af864d0b0cd3f32d2d47eb00a))

- **py**: Reject an ID Token with no aud
  ([`1e248be`](https://github.com/jamescrowley321/identity-model/commit/1e248be5f320fa8beb51ea7fb9b70b6e23ab69dd))

- **py**: Reject an unlisted alg before key binding; tighten review gaps
  ([`9260cf4`](https://github.com/jamescrowley321/identity-model/commit/9260cf45f78bac90d66cae82207eb4da27f1ac1f))

- **py**: Reject nested DPoP payloads and unparseable client certificates with typed errors
  ([`3b93014`](https://github.com/jamescrowley321/identity-model/commit/3b930149a500e38ef35b0f564e1bb75c428c855a))

- **py**: Reject non-ASCII DPoP proofs as malformed instead of crashing
  ([`89b5f4a`](https://github.com/jamescrowley321/identity-model/commit/89b5f4a1797046d512cd46e90c9241553e74e798))

- **py**: Reject nonce="" and blank issuer-list entries
  ([`f9d8c1f`](https://github.com/jamescrowley321/identity-model/commit/f9d8c1f37b4f4ce8ffb102b00485873531056f9d))

- **py**: Reject padding and standard base64 characters in a JWS segment
  ([`a7c6a78`](https://github.com/jamescrowley321/identity-model/commit/a7c6a78c9490290d26e05615054a2df82f34ef35))

- **py**: Reject sender-constrained tokens presented without a proof
  ([`32cb62b`](https://github.com/jamescrowley321/identity-model/commit/32cb62bbf8485f06c4add1ec560cfd82df512129))

- **py**: Reject validate_azp without a client_id
  ([`ab37948`](https://github.com/jamescrowley321/identity-model/commit/ab37948591e75c3a4f1e486fd33825ee5bc049fa))

- **py**: Replace the trust-scope numbering lock in a forked child
  ([`41ca30a`](https://github.com/jamescrowley321/identity-model/commit/41ca30a70c01c8cae7bd04950ad5ef46e7fff98a))

- **py**: Report, not raise, on a reassigned or huge signed PAR request
  ([`62efe7b`](https://github.com/jamescrowley321/identity-model/commit/62efe7b17a1153049438a09aea9ccf9d3390461c))

- **py**: Require a hostname in discovery_document_url; address review
  ([`b4b694c`](https://github.com/jamescrowley321/identity-model/commit/b4b694cae702fff75a1ab680a5bdae9c7609e84a))

- **py**: Require the algorithm's curve on same-kid EC keys
  ([`55a5f39`](https://github.com/jamescrowley321/identity-model/commit/55a5f392133ee8bdb205c6e010de91644557d0a1))

- **py**: Scope replace advice to inputs, keep issuer out of errors; address review
  ([`055867b`](https://github.com/jamescrowley321/identity-model/commit/055867bc8341f008eab308e964b5f33eea0624da))

- **py**: Select the same-kid key whose type fits the token alg
  ([`8cdb3b5`](https://github.com/jamescrowley321/identity-model/commit/8cdb3b5fc32beb86f85c33f7f78b44cb7bf752d9))

- **py**: Tag a UserInfo response with no sub as UserInfoErrorKind.MISSING_SUB
  ([`07dbefb`](https://github.com/jamescrowley321/identity-model/commit/07dbefb422ff8075b1774c9223f4cf860e709bff))

- **py**: Treat a falsy or non-object discovery value as missing
  ([`70b0590`](https://github.com/jamescrowley321/identity-model/commit/70b05901c3b33617aa58db2c076d687a9086d537))

- **py**: Treat an empty alg or crv as absent in shared-kid selection
  ([`01ce949`](https://github.com/jamescrowley321/identity-model/commit/01ce9497191581430a15af25e10f422e9089fdc3))

- **py**: Treat an empty audience as unset in validate_id_token
  ([`c07c43a`](https://github.com/jamescrowley321/identity-model/commit/c07c43aab66bf75cfc97797f16e761611aa4b5e4))

- **py**: Typed DPoP key loader errors and retry assertion tests
  ([`af3c4f1`](https://github.com/jamescrowley321/identity-model/commit/af3c4f10181f6303ad12411e0e7b94c5f778a9c8))

### Chores

- Sync uv.lock with 4.1.1
  ([`11bb5f8`](https://github.com/jamescrowley321/identity-model/commit/11bb5f88f5d3d776db241430ac4a4eb3f1522b43))

- **deps**: Bump github.com/go-jose/go-jose/v4 in /go
  ([#1023](https://github.com/jamescrowley321/identity-model/pull/1023),
  [`6e00673`](https://github.com/jamescrowley321/identity-model/commit/6e00673f4f4f585b583b69ef146aed0c4aad7596))

- **deps)(deps**: Bump brotli from 1.2.0 to 1.2.1 in /py
  ([#988](https://github.com/jamescrowley321/identity-model/pull/988),
  [`3939366`](https://github.com/jamescrowley321/identity-model/commit/3939366db8804ccb55b83dfd2ddcac7d40ffd230))

- **deps)(deps**: Bump certifi from 2026.5.20 to 2026.10.19 in /py
  ([#979](https://github.com/jamescrowley321/identity-model/pull/979),
  [`9149041`](https://github.com/jamescrowley321/identity-model/commit/914904170414fca8260e91c4d76c00d054a5ef9f))

- **deps)(deps**: Bump msgpack from 1.2.1 to 1.2.3 in /py
  ([#1024](https://github.com/jamescrowley321/identity-model/pull/1024),
  [`47bb268`](https://github.com/jamescrowley321/identity-model/commit/47bb26835677613ee978080bf94b934d22d1c3ff))

- **deps)(deps**: Bump virtualenv from 21.14.9 to 21.14.13 in /py
  ([#989](https://github.com/jamescrowley321/identity-model/pull/989),
  [`2b8a001`](https://github.com/jamescrowley321/identity-model/commit/2b8a001eab4e9278ee5279aa94e8862369ac6507))

- **deps)(deps**: Bump virtualenv from 21.7.13 to 21.14.9 in /py
  ([#982](https://github.com/jamescrowley321/identity-model/pull/982),
  [`88c63ca`](https://github.com/jamescrowley321/identity-model/commit/88c63cae36d1ca3a0894dde6006cd26f42af918a))

- **deps)(deps-dev**: Bump filelock from 3.29.0 to 4.2.1 in /py
  ([#985](https://github.com/jamescrowley321/identity-model/pull/985),
  [`67a3245`](https://github.com/jamescrowley321/identity-model/commit/67a324564f295b78d8f71ec6ec7bc26cc892393e))

### Continuous Integration

- Add conformance-native workflow for Go/Rust RP harnesses
  ([`b78bb21`](https://github.com/jamescrowley321/identity-model/commit/b78bb2181b47f782d4d0e430a11b838d1227d05f))

- Bump blind-peer-review to v3.12.1
  ([#1025](https://github.com/jamescrowley321/identity-model/pull/1025),
  [`24ca34e`](https://github.com/jamescrowley321/identity-model/commit/24ca34e20f34d17852ea83b370841f595232699f))

- Bump blind-peer-review to v3.13.0 and drop the accountability checkbox
  ([#1053](https://github.com/jamescrowley321/identity-model/pull/1053),
  [`e306bba`](https://github.com/jamescrowley321/identity-model/commit/e306bba507407a7c4c641c5e447b99669401d5ea))

- Bump blind-peer-review to v3.13.0 on release/v5
  ([#1054](https://github.com/jamescrowley321/identity-model/pull/1054),
  [`bc1d60c`](https://github.com/jamescrowley321/identity-model/commit/bc1d60c50b41d63d0b4d604f0f0da341868e13c4))

- Drop the OpenRouter lens workflow
  ([#1039](https://github.com/jamescrowley321/identity-model/pull/1039),
  [`fd991f5`](https://github.com/jamescrowley321/identity-model/commit/fd991f55408299f2e57d19f8ea83bb0f07d437f6))

- Run blind-peer-review lenses behind RUN_LENSES
  ([#978](https://github.com/jamescrowley321/identity-model/pull/978),
  [`4e472cd`](https://github.com/jamescrowley321/identity-model/commit/4e472cd4b94db731135cc07fbd3eb3bc729258ed))

- Set the lens model and skip only PRs from other repositories
  ([#978](https://github.com/jamescrowley321/identity-model/pull/978),
  [`4e472cd`](https://github.com/jamescrowley321/identity-model/commit/4e472cd4b94db731135cc07fbd3eb3bc729258ed))

- Stamp pre-release wheels with the pre-release version
  ([`d97ffb3`](https://github.com/jamescrowley321/identity-model/commit/d97ffb3c453591cd98b017e294a9a0a015e13f5b))

- Stop re-running paid lenses on PR edits
  ([#1022](https://github.com/jamescrowley321/identity-model/pull/1022),
  [`1a78ae4`](https://github.com/jamescrowley321/identity-model/commit/1a78ae4d4670bd3abbd6fff0ab0c15cd7d44cc50))

- Sync claude.yml on release/v5 with main
  ([#1042](https://github.com/jamescrowley321/identity-model/pull/1042),
  [`7194083`](https://github.com/jamescrowley321/identity-model/commit/71940834589c25f60d552c9de57eb502c1ce489e))

- **claude**: Port the blind-peer-review @claude workflow
  ([#1041](https://github.com/jamescrowley321/identity-model/pull/1041),
  [`d8c3293`](https://github.com/jamescrowley321/identity-model/commit/d8c3293278bcfef33a8a3526e275c8c060d0d17e))

- **deps**: Consolidate dependabot updates
  ([`2fee67d`](https://github.com/jamescrowley321/identity-model/commit/2fee67deb27ffb78d0327a7442b98edf779f408e))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1118](https://github.com/jamescrowley321/identity-model/pull/1118),
  [`8a14f3c`](https://github.com/jamescrowley321/identity-model/commit/8a14f3c188c24ac040d0c87ebbab0809f9e7f604))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1105](https://github.com/jamescrowley321/identity-model/pull/1105),
  [`7778116`](https://github.com/jamescrowley321/identity-model/commit/7778116c013ca47b3a511ae8ff45ec1bdc4cf495))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1046](https://github.com/jamescrowley321/identity-model/pull/1046),
  [`683b7c0`](https://github.com/jamescrowley321/identity-model/commit/683b7c0fa3a71bda04742660ba24d6520646034f))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#980](https://github.com/jamescrowley321/identity-model/pull/980),
  [`e8add5c`](https://github.com/jamescrowley321/identity-model/commit/e8add5cb13fd88bec77bbe9d45a3dbcae8e74864))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#1045](https://github.com/jamescrowley321/identity-model/pull/1045),
  [`8a4b5fa`](https://github.com/jamescrowley321/identity-model/commit/8a4b5fae958b7cb5c869c155c83ae5c5d3f2cdb8))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#983](https://github.com/jamescrowley321/identity-model/pull/983),
  [`2a45fa6`](https://github.com/jamescrowley321/identity-model/commit/2a45fa6bc0c41de89025d5aabc5e370f65a1ec73))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#981](https://github.com/jamescrowley321/identity-model/pull/981),
  [`fdb8161`](https://github.com/jamescrowley321/identity-model/commit/fdb81616c4d4003efa7286022d1e1705ec8caa73))

- **deps)(deps**: Bump the github-actions group with 3 updates
  ([#1172](https://github.com/jamescrowley321/identity-model/pull/1172),
  [`eba51b8`](https://github.com/jamescrowley321/identity-model/commit/eba51b8243c835180537111e1bf559db227af071))

- **deps)(deps**: Bump the github-actions group with 5 updates
  ([#1047](https://github.com/jamescrowley321/identity-model/pull/1047),
  [`e2b0a49`](https://github.com/jamescrowley321/identity-model/commit/e2b0a49ca31511ef492abd9a92df30a23fd0bcac))

- **deps)(deps**: Bump the github-actions group with 5 updates
  ([#977](https://github.com/jamescrowley321/identity-model/pull/977),
  [`de93f07`](https://github.com/jamescrowley321/identity-model/commit/de93f07c715e2892ae06a1c302d69506d07097e9))

- **deps)(deps**: Bump the github-actions group with 6 updates
  ([#1101](https://github.com/jamescrowley321/identity-model/pull/1101),
  [`9453212`](https://github.com/jamescrowley321/identity-model/commit/94532129ff796e398cbe67a1e1f601527bde01fe))

- **release**: Enable alpha prereleases for Python packages
  ([`68cf823`](https://github.com/jamescrowley321/identity-model/commit/68cf8233849f01ec56b601f58d8bf5d6e9438379))

- **release**: Scope alpha releases to release/v5 and harden the dispatch path
  ([`453af9d`](https://github.com/jamescrowley321/identity-model/commit/453af9d5d3abbba576d5d15a43aee8870f512f16))

### Documentation

- 4.x to 5.0 upgrade guide
  ([`ed66be6`](https://github.com/jamescrowley321/identity-model/commit/ed66be673add2a088b1beea8524398fe37c8f6f1))

- A malformed DPoP presentation is a server fault, not a bad token
  ([`13338fa`](https://github.com/jamescrowley321/identity-model/commit/13338fa0e8ca68c349c8327211ce3ad574f70479))

- A wrapped httpx client still cannot carry mTLS in 5.0
  ([`60932d3`](https://github.com/jamescrowley321/identity-model/commit/60932d3c9c53342f135e0b4bdedd9a93b76172f6))

- Aio.check_introspection_binding and aio.verify_dpop_proof are
  ([`d01bc40`](https://github.com/jamescrowley321/identity-model/commit/d01bc40bfdeb5b2df01d2608608fe5bd0ee24444))

- Bring the README and docs in line with the code
  ([#1044](https://github.com/jamescrowley321/identity-model/pull/1044),
  [`1ca4b47`](https://github.com/jamescrowley321/identity-model/commit/1ca4b47495c44ed0a1abea5747e847b89a4135a5))

- Close 5.0 documentation gaps
  ([`37c9120`](https://github.com/jamescrowley321/identity-model/commit/37c9120f9d5f641986aadbb06d0d8dd34839cdb3))

- Link the upgrade-guide sections to #1132
  ([`c0bd2a2`](https://github.com/jamescrowley321/identity-model/commit/c0bd2a249ac2b905b9a19ab457d630b2677f8733))

- **discovery**: Cite Discovery §4.1 for the trailing-slash allowance
  ([`cc1a779`](https://github.com/jamescrowley321/identity-model/commit/cc1a779cfceca56ab8c63166e3834c682efa5460))

- **py**: Clear the caches after changing a CA bundle in place
  ([`76d7ff2`](https://github.com/jamescrowley321/identity-model/commit/76d7ff26c23bbbef06090cfaca6fb063b32bb4b3))

- **py**: Describe the real validate_id_token outcome for client_id=""
  ([`9353788`](https://github.com/jamescrowley321/identity-model/commit/93537887e38ad42241bcc7f83b980091cdc463e5))

- **py**: Document resource-server DPoP verification
  ([`71d1b00`](https://github.com/jamescrowley321/identity-model/commit/71d1b0074efa1031dd044c1914f67c0490dc9e95))

- **py**: Link the 5.0 model-shape upgrade entries to #1128
  ([`baf4c37`](https://github.com/jamescrowley321/identity-model/commit/baf4c372fa960050175bd3861091d81e1f5203b6))

- **py**: Link upgrade notes to #1124
  ([`69e59c0`](https://github.com/jamescrowley321/identity-model/commit/69e59c0f657b43498723c63ef34bf68665003bdc))

- **py**: Pass discovery by keyword in the FAPI2ClientProfile upgrade example
  ([`ab1e23a`](https://github.com/jamescrowley321/identity-model/commit/ab1e23a7c43b85569139f1c3d9600abddd805f5d))

### Features

- **fapi**: Fail-closed FAPI 2.0 client profile
  ([`9f1cd41`](https://github.com/jamescrowley321/identity-model/commit/9f1cd419d41a7e6ade59cac8b104428617d84b8d))

- **py**: Add build_par_authorization_url for the PAR front channel
  ([`c48450f`](https://github.com/jamescrowley321/identity-model/commit/c48450fcc9a8d7d0b8c81b2ba00e87a1656f5a11))

- **py**: Add typed rejection kinds to token validation
  ([`38b223e`](https://github.com/jamescrowley321/identity-model/commit/38b223e8e9026b2775d7ebf3312164fec4446c82))

- **py**: Bind refreshed tokens with DPoP and refuse a Bearer downgrade
  ([`565b183`](https://github.com/jamescrowley321/identity-model/commit/565b183303fd8ffdff6611070073f5f855653d78))

- **py**: Discovery takes the issuer and matches it exactly
  ([`2b9cbc7`](https://github.com/jamescrowley321/identity-model/commit/2b9cbc7ccaba387627760206777576711e4338d7))

- **py**: DPoPReplayCacheError for an unusable replay cache
  ([`6c71465`](https://github.com/jamescrowley321/identity-model/commit/6c71465ac0a557f674879db2eb3339fbad924ad3))

- **py**: Expose the accepted DPoP proof algorithms on DPoPVerificationOptions
  ([`549b52b`](https://github.com/jamescrowley321/identity-model/commit/549b52b35f9505c7adc038e680b5cede4e789bee))

- **py**: One ClientAuthMethod enum, explicit client auth on every request
  ([`ec48235`](https://github.com/jamescrowley321/identity-model/commit/ec48235a633f5210f8f0e611928fa72adf7c6957))

- **py**: Raise IdTokenNonceError for an ID Token nonce rejection
  ([`e694aaa`](https://github.com/jamescrowley321/identity-model/commit/e694aaa6d920b024a1d05016ce2044e4576f743b))

- **py**: Request and verify signed introspection responses (RFC 9701)
  ([`1d3ae53`](https://github.com/jamescrowley321/identity-model/commit/1d3ae5352d354f87151e8394cf5759b8b3fc7cac))

- **py**: Send a signed request object to the PAR endpoint
  ([`489dfcb`](https://github.com/jamescrowley321/identity-model/commit/489dfcb6040a6bf20db0e8959ee8429359dfabb4))

- **py**: Sign the FAPI 2.0 pushed authorization request
  ([`a5781d7`](https://github.com/jamescrowley321/identity-model/commit/a5781d763e488e64878850497231eec9c718f9c0))

- **py**: Signed introspection takes discovery-driven keys and algorithms
  ([`301cb75`](https://github.com/jamescrowley321/identity-model/commit/301cb75a85fa6a90464512ed9b6b26f2d46a120d))

- **py**: Support PS256 and EdDSA DPoP keys
  ([`a224510`](https://github.com/jamescrowley321/identity-model/commit/a224510ddfe1ea049ef7a5863e36db076a7a4dfb))

- **py**: Typed FAPI violation codes and typed token-binding errors
  ([`cdffd53`](https://github.com/jamescrowley321/identity-model/commit/cdffd53a9debcc879bc8f9ddc747ec533e802648))

- **py**: Verify DPoP proofs and sender-constrained tokens at the resource server
  ([`f086300`](https://github.com/jamescrowley321/identity-model/commit/f0863001c659b6b4ed43478b4e7df930bb44b2c2))

### Refactoring

- **py**: Check key-strength members with str.isascii
  ([`7507c2a`](https://github.com/jamescrowley321/identity-model/commit/7507c2a650e6e6596672ed0436037d0b99899f24))

- **py**: Export UserInfoErrorKind from the sync and aio roots only
  ([`cc0ea69`](https://github.com/jamescrowley321/identity-model/commit/cc0ea69a74daa6366ab7fa0b95e68f89df04fd86))

- **py**: Freeze public models, take discovery URLs explicitly
  ([`61babe5`](https://github.com/jamescrowley321/identity-model/commit/61babe5dcaa1adf95c62d6240891e3b2968d86d4))

- **py**: Frozen client-auth types and a separate signed PAR request type
  ([`83f2174`](https://github.com/jamescrowley321/identity-model/commit/83f21743d79b76603d3cf36b90e11d57af7862ec))

- **py**: PrivateKeyJwt requires issuer as the sole assertion aud
  ([`f426700`](https://github.com/jamescrowley321/identity-model/commit/f426700b52136962ff49c7c5e123a3784aff7686))

- **py**: Reject a padded PrivateKeyJwt issuer; address review
  ([`2068bfc`](https://github.com/jamescrowley321/identity-model/commit/2068bfc6e0354193b73d4ebc4baf52b9f9d9d2b4))

- **py**: Remove ClientAuthMethod.requires_secret
  ([`4169046`](https://github.com/jamescrowley321/identity-model/commit/416904643e1361eb20e490da575dc0c5d45371ea))

- **py**: Simplify key-strength base64 decoding and pin its message
  ([`75658b2`](https://github.com/jamescrowley321/identity-model/commit/75658b21d8f8c6e010bd7672604d94701065c37e))

- **py**: Split Config, private cache state, caller-owned DPoP replay cache
  ([`c6ffd76`](https://github.com/jamescrowley321/identity-model/commit/c6ffd7613daf1c4b5d39111867a6ecbd140d84a8))

- **py**: Split HTTP transport from cache state
  ([`d636d52`](https://github.com/jamescrowley321/identity-model/commit/d636d52aec905c24596f9e8b0b5a56858d6b0327))

### Testing

- Add Zitadel as a Docker fixture provider
  ([`0b7bde9`](https://github.com/jamescrowley321/identity-model/commit/0b7bde983653581adc8d5358662d8a2ede97d071))

- Drop an unreachable token_type case and trim trusted-audience entries
  ([`776d076`](https://github.com/jamescrowley321/identity-model/commit/776d076185816980376f27e441e67f7ea426cb25))

- Harden the identifier-first login helper
  ([`508552a`](https://github.com/jamescrowley321/identity-model/commit/508552a02ca5c87718b3d1dd89df07616915d4a9))

- Run the v5 integration tests against the Zitadel and Keycloak fixtures
  ([`4b55b4c`](https://github.com/jamescrowley321/identity-model/commit/4b55b4ca569f15a9768b04cb0fee11652eb1c3cd))

- **examples**: Issue tokens under the address clients discover from
  ([`c55ac93`](https://github.com/jamescrowley321/identity-model/commit/c55ac938d48d07aeeec012f603ffabbab415cd6e))

- **fapi**: Cover the host-less issuer refusal
  ([`08ca9c9`](https://github.com/jamescrowley321/identity-model/commit/08ca9c92bc6afab2b524d8cc532e40fc83418ace))

- **fapi**: Profile integration test expects http fixtures to be refused
  ([`4935907`](https://github.com/jamescrowley321/identity-model/commit/4935907f31f8c8b7361c4037f21bf375b45169a7))

- **py**: Assert bound bearer tokens fail the WS handshake and logout ignores required_binding
  ([`0643c65`](https://github.com/jamescrowley321/identity-model/commit/0643c65326e3ce940cfed79f57fd5478a35dd172))

- **py**: Check the FastAPI env helper is never loaded or re-exported
  ([`010eb0a`](https://github.com/jamescrowley321/identity-model/commit/010eb0ae66b83170a76e2b9ae5c7804b6eebb14e))

- **py**: Check the spec settings page against Config
  ([`aaf81b8`](https://github.com/jamescrowley321/identity-model/commit/aaf81b8140d95dcdb394e8a74d0c90272801662e))

- **py**: Cite RFC 7519 in the JWT-013 parity note
  ([`5041289`](https://github.com/jamescrowley321/identity-model/commit/50412894cd79191b16491d8ce7c7a2d90ca1c10f))

- **py**: Clear the default caches after each trust-scope test
  ([`4f64bd6`](https://github.com/jamescrowley321/identity-model/commit/4f64bd6f7355ca9a6e4570cf03d1c46cafd331d7))

- **py**: Close the CC-006 vector's injected httpx client
  ([`089fe23`](https://github.com/jamescrowley321/identity-model/commit/089fe230e0095bcf13fdfffa10618732b2894ddd))

- **py**: Cover bound and unbound tokens without a presentation live
  ([`15f6654`](https://github.com/jamescrowley321/identity-model/commit/15f6654cb2808983cf48efa28513cc3baa3f539a))

- **py**: Exercise DPoP-bound refresh and the downgrade check live
  ([`ea57422`](https://github.com/jamescrowley321/identity-model/commit/ea574223becd75de13c8c129620e4e56aa551312))

- **py**: Expect typed JWKS errors in the spec-vector runner
  ([`6fa07a3`](https://github.com/jamescrowley321/identity-model/commit/6fa07a3339a705f4bcfa68a26f9478ae4a72d5f3))

- **py**: Fail if library code reads the environment
  ([`ea7e969`](https://github.com/jamescrowley321/identity-model/commit/ea7e96956f27745205139060636be22f1fb5f03d))

- **py**: Fail-closed security tests for per-request client auth
  ([`26f2177`](https://github.com/jamescrowley321/identity-model/commit/26f21778a9f1919fa77af554d9b02df85544b1e8))

- **py**: Give key-conversion contract tests a readable JOSE header
  ([`f787d0a`](https://github.com/jamescrowley321/identity-model/commit/f787d0ae7b9c44c6eced97a38e46ace4ed0f4b5e))

- **py**: Kill replay-cache shape mutants in the security suite
  ([`ee243ba`](https://github.com/jamescrowley321/identity-model/commit/ee243bae3f4864036b02144ffaa96817ff6b0277))

- **py**: Kill the surviving decode_and_validate_jwt mutants
  ([`a88d52f`](https://github.com/jamescrowley321/identity-model/commit/a88d52fcb12633715dd99fcaea78fcefc473f89f))

- **py**: Match the refresh-failure warning by module, which mutmut keeps
  ([`1387a7b`](https://github.com/jamescrowley321/identity-model/commit/1387a7b444eeda0f30f74a7f568244c44511bd3e))

- **py**: Move the #1188 and #1195 tests onto the issuer argument
  ([`ea54932`](https://github.com/jamescrowley321/identity-model/commit/ea549327107b7687f17f066576ca18d425e8c816))

- **py**: Narrow typed-error contract assertions for pyrefly
  ([`85fe5b0`](https://github.com/jamescrowley321/identity-model/commit/85fe5b0c7c792d8cd58508c5ced7b35bafaa7680))

- **py**: Pass FAPI2ClientProfile discovery by keyword in live test
  ([`45d0ac6`](https://github.com/jamescrowley321/identity-model/commit/45d0ac6e39bee6259735d1608d0ebbbd1e37c092))

- **py**: Pass the client to _retry_with_refreshed_jwks in the allowlist tests
  ([`c3c2329`](https://github.com/jamescrowley321/identity-model/commit/c3c2329230545cfd7e8691e27e3a0613a3471826))

- **py**: Pass the issuer to discovery-mode malformed-token tests
  ([`0b16359`](https://github.com/jamescrowley321/identity-model/commit/0b16359c0b3b79a0310e309b84a098b46126d548))

- **py**: Pass the sent nonce and drop unchecked audiences in live tests
  ([`b95116f`](https://github.com/jamescrowley321/identity-model/commit/b95116fe44435b0f066cfe7d35364609edef4488))

- **py**: Pin cache passthrough and the fork-safe structure lock
  ([`7d7c65a`](https://github.com/jamescrowley321/identity-model/commit/7d7c65ad75caae92c56dba1b5f9a6fe00e7584bb))

- **py**: Pin key-strength member decoding in the security suite
  ([`a45f029`](https://github.com/jamescrowley321/identity-model/commit/a45f0298d06163db6dfb5cbc8d27cc33e899bee5))

- **py**: Pin mTLS credential loading and discovery URL derivation
  ([`ee27392`](https://github.com/jamescrowley321/identity-model/commit/ee27392c1563f2f2d3e8c4d280360118f808af1b))

- **py**: Pin non-object cnf and claim-less introspection responses
  ([`fee453d`](https://github.com/jamescrowley321/identity-model/commit/fee453d2fb1f71d39e0d4b9367746a55cbc2822e))

- **py**: Pin the alg-none kind on a rejected header alg
  ([`b51c4f9`](https://github.com/jamescrowley321/identity-model/commit/b51c4f9acd883be6b0168f2340a54bb4d1359b95))

- **py**: Pin the discovery issuer checks against the mutation gate
  ([`e018cd7`](https://github.com/jamescrowley321/identity-model/commit/e018cd747b8a19ceb6a769a0a16ec497c28551c4))

- **py**: Pin the exact non-object discovery parse error message
  ([`33992f5`](https://github.com/jamescrowley321/identity-model/commit/33992f57b5c7a4a133f7ab4f1256a9c8d41f93b2))

- **py**: Pin the kid-miss refresh-failure warning on sync and async paths
  ([`67540bf`](https://github.com/jamescrowley321/identity-model/commit/67540bfe53a58a85f71d459ef260f7ab918ffe1e))

- **py**: Pin the malformed-token contract of resolve_algorithms
  ([`96dd9ba`](https://github.com/jamescrowley321/identity-model/commit/96dd9baf407603b70fd9f602ca2657ed47050f3a))

- **py**: Pin the message for a malformed DPoP presentation
  ([`579a257`](https://github.com/jamescrowley321/identity-model/commit/579a257216f71c5f5f4eb5da0866db87dcde27cc))

- **py**: Pin the scope of empty-means-absent audience handling
  ([`7c0387f`](https://github.com/jamescrowley321/identity-model/commit/7c0387f297995bce7998056944ad7da3cea7c87f))

- **py**: Pin the typed validation kind on each token rejection
  ([`f46eee3`](https://github.com/jamescrowley321/identity-model/commit/f46eee36f5d93c5be3de8289720ee7098879fe36))

- **py**: Pin the uncacheable-JWKS policy hook's invalidate branch
  ([`c958039`](https://github.com/jamescrowley321/identity-model/commit/c958039c7fcde1419239056453ab528727c3d79b))

- **py**: Pin validation_kind on the key-does-not-fit-alg rejection
  ([`3d8fe75`](https://github.com/jamescrowley321/identity-model/commit/3d8fe7542c72886cb14fb1b3ad23b0a3d383f116))

- **py**: Rename the spec-vector runners from _conformance to _internal
  ([`7eaa6f6`](https://github.com/jamescrowley321/identity-model/commit/7eaa6f62f2d9b1e1307da8ca2bb096af55d00613))

- **py**: Reset the default validation caches around TestInjectedCache
  ([`3bc2eee`](https://github.com/jamescrowley321/identity-model/commit/3bc2eee8dac0cf4b56302664d4a315927cccb76a))

- **py**: Run the RS DPoP matrix against a live DPoP-bound token
  ([`c21ed9e`](https://github.com/jamescrowley321/identity-model/commit/c21ed9ef500eb1c83dbf288625b2baf5106c730e))

- **py**: Say which credential fields the repr test discovers
  ([`c5c830d`](https://github.com/jamescrowley321/identity-model/commit/c5c830d02003699798ef78b755ea985496ea3127))

- **py**: Security contract tests for the key-strength floor and default allowlist
  ([`e6c7a7a`](https://github.com/jamescrowley321/identity-model/commit/e6c7a7a1de626dac5169de5eb439568825fa92e3))

- **py**: Use a fresh DPoP key per request in the refresh/downgrade tests
  ([`9f19f96`](https://github.com/jamescrowley321/identity-model/commit/9f19f96b5557f3f95c21356a394e95829de3b35f))

### Breaking Changes

- **py**: Discovery inputs take the issuer, not the discovery document URL; the issuer match no
  longer ignores a trailing slash.

- **py**: Every *Request, *Response, TokenValidationConfig, DiscoveryPolicy,
  SignedIntrospectionOptions, PrivateKeyJwt, MtlsClientAuth, RequestObjectKey, JsonWebKey,
  TokenPresentation, TrustScope, DPoPProofRequest, DPoPProof, FAPI2ClientProfile,
  FAPIValidationResult, FAPIViolation, ConfigIssue, AuthorizeCallbackResponse and
  StateValidationResult take keyword arguments only and cannot be assigned to; use
  dataclasses.replace. parse_discovery_url and DiscoveryEndpoint are removed; use
  discovery_document_url(issuer). PushedAuthorizationRequest.redirect_uri has no default.
  MtlsClientAuth.certificate / private_key are renamed certificate_path / private_key_path.


## v4.1.4 (2026-12-29)

### Bug Fixes

- **jwks**: Share forced refreshes and back off after failures
  ([`2628493`](https://github.com/jamescrowley321/identity-model/commit/2628493cf6c53db445e8a388cf64bdf531f51ef5))

### Chores

- Sync uv.lock with 4.1.3
  ([`44f8dc6`](https://github.com/jamescrowley321/identity-model/commit/44f8dc63ce99fcee3e72ad5693a169f07d98df1e))

- **deps)(deps**: Bump fastapi
  ([#1331](https://github.com/jamescrowley321/identity-model/pull/1331),
  [`5210df9`](https://github.com/jamescrowley321/identity-model/commit/5210df924cb55ab301b6b408b08ef0eabb494d76))

- **deps)(deps**: Bump fastapi
  ([#1299](https://github.com/jamescrowley321/identity-model/pull/1299),
  [`1feb77c`](https://github.com/jamescrowley321/identity-model/commit/1feb77ccfa72d71dbf17e8a7549f15825636dd7e))

- **deps)(deps**: Bump the conformance-dependencies group
  ([#1308](https://github.com/jamescrowley321/identity-model/pull/1308),
  [`e123e50`](https://github.com/jamescrowley321/identity-model/commit/e123e50e7334127e770fe1eacc43fc03d2253dfd))

- **deps)(deps**: Bump the conformance-dependencies group
  ([#1307](https://github.com/jamescrowley321/identity-model/pull/1307),
  [`d314290`](https://github.com/jamescrowley321/identity-model/commit/d31429088fd7f20884a56672625f5350282bdada))

- **deps)(deps**: Bump the conformance-dependencies group
  ([#1303](https://github.com/jamescrowley321/identity-model/pull/1303),
  [`8299f82`](https://github.com/jamescrowley321/identity-model/commit/8299f822c6c268c82266f84fc0b5f708850b4e32))

- **deps)(deps**: Bump the conformance-dependencies group
  ([#1297](https://github.com/jamescrowley321/identity-model/pull/1297),
  [`e95da57`](https://github.com/jamescrowley321/identity-model/commit/e95da57b81a3386fa9b693b0d48aa5c8292b3eec))

- **deps)(deps**: Bump uvicorn
  ([#1295](https://github.com/jamescrowley321/identity-model/pull/1295),
  [`1a94a6f`](https://github.com/jamescrowley321/identity-model/commit/1a94a6f84cbe716c7258e0f99fdaa3e1fca5e476))

### Continuous Integration

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1298](https://github.com/jamescrowley321/identity-model/pull/1298),
  [`1c3bbfe`](https://github.com/jamescrowley321/identity-model/commit/1c3bbfe750bae561201765ac64f4666240596626))

- **deps)(deps**: Bump softprops/action-gh-release
  ([#1300](https://github.com/jamescrowley321/identity-model/pull/1300),
  [`656d83c`](https://github.com/jamescrowley321/identity-model/commit/656d83c4dc0b80cb5ef071544c1c4eea7d27add7))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#1309](https://github.com/jamescrowley321/identity-model/pull/1309),
  [`06c24d5`](https://github.com/jamescrowley321/identity-model/commit/06c24d50c65115dd19dd0831ad2a7036c7880665))

- **deps)(deps**: Bump the github-actions group with 3 updates
  ([#1306](https://github.com/jamescrowley321/identity-model/pull/1306),
  [`e29b75a`](https://github.com/jamescrowley321/identity-model/commit/e29b75ad288d04bd05f856aac1cfc311a85801bc))

- **deps)(deps**: Bump the github-actions group with 4 updates
  ([#1389](https://github.com/jamescrowley321/identity-model/pull/1389),
  [`de29c9e`](https://github.com/jamescrowley321/identity-model/commit/de29c9e6407529dbae9a763113c2a5791054e0d6))

- **deps)(deps**: Bump the github-actions group with 4 updates
  ([#1302](https://github.com/jamescrowley321/identity-model/pull/1302),
  [`48341e4`](https://github.com/jamescrowley321/identity-model/commit/48341e4d9a56f870dcf0de5117a1050ad203c36a))

- **deps)(deps**: Bump the github-actions group with 4 updates
  ([#1296](https://github.com/jamescrowley321/identity-model/pull/1296),
  [`e3f5eab`](https://github.com/jamescrowley321/identity-model/commit/e3f5eab3124b18f94e70abd36cb053ed065d5528))

- **release**: Authenticate release jobs as the release GitHub App
  ([`6f67cf8`](https://github.com/jamescrowley321/identity-model/commit/6f67cf815c03ddc0ab06cbf741dd4e6d434d462d))

### Testing

- **jwks**: Cover the retry setting warnings and same-instant sharing
  ([`4bfa920`](https://github.com/jamescrowley321/identity-model/commit/4bfa92057c4fc2af2d589aa80b7bc775ef8cd98c))

- **jwks**: Match the mutation allowlist to the shared refresh
  ([`e36169f`](https://github.com/jamescrowley321/identity-model/commit/e36169f8ba672e2fa1fc0200d8b6fee4ff99d488))

- **py**: Replace wall-clock budgets with ordering assertions in per-URI lock and sampler tests
  ([#1291](https://github.com/jamescrowley321/identity-model/pull/1291),
  [`e3ab973`](https://github.com/jamescrowley321/identity-model/commit/e3ab973c7d870c8d3d70d8908a6bccf9e41ad1cd))


## v4.1.3 (2026-12-10)

### Bug Fixes

- **py**: Close each default async client independently
  ([#1286](https://github.com/jamescrowley321/identity-model/pull/1286),
  [`88e0894`](https://github.com/jamescrowley321/identity-model/commit/88e0894f9370f6b87c5eb70634c96c3047fa93c8))

- **py**: Give each event loop its own default async HTTP client
  ([#1286](https://github.com/jamescrowley321/identity-model/pull/1286),
  [`88e0894`](https://github.com/jamescrowley321/identity-model/commit/88e0894f9370f6b87c5eb70634c96c3047fa93c8))

### Chores

- Sync uv.lock with 4.1.2 ([#1274](https://github.com/jamescrowley321/identity-model/pull/1274),
  [`f2d02ce`](https://github.com/jamescrowley321/identity-model/commit/f2d02ce71768922db98924a25352c432133cc833))

- **deps)(deps**: Bump py-identity-model
  ([#1279](https://github.com/jamescrowley321/identity-model/pull/1279),
  [`071ab2d`](https://github.com/jamescrowley321/identity-model/commit/071ab2d62f076d34cabb9471d55b71ab25ed4f05))

### Continuous Integration

- Read commit subjects from a here-string in the prerelease bump
  ([#1274](https://github.com/jamescrowley321/identity-model/pull/1274),
  [`f2d02ce`](https://github.com/jamescrowley321/identity-model/commit/f2d02ce71768922db98924a25352c432133cc833))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1278](https://github.com/jamescrowley321/identity-model/pull/1278),
  [`04a76db`](https://github.com/jamescrowley321/identity-model/commit/04a76dbb0a447371265da9cc89ab200092be9d62))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1277](https://github.com/jamescrowley321/identity-model/pull/1277),
  [`4c68128`](https://github.com/jamescrowley321/identity-model/commit/4c68128ef45fbebf9a061e5d1c51b29acb98a47c))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1276](https://github.com/jamescrowley321/identity-model/pull/1276),
  [`59835ed`](https://github.com/jamescrowley321/identity-model/commit/59835edf98319f17e579ad94c4a41bfa51e89a05))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#1275](https://github.com/jamescrowley321/identity-model/pull/1275),
  [`3f595d1`](https://github.com/jamescrowley321/identity-model/commit/3f595d1f1414f93c056a1ce22b0c3934d3687c4f))

### Documentation

- Link the Zitadel fixture README by URL so the strict MkDocs build passes
  ([#1273](https://github.com/jamescrowley321/identity-model/pull/1273),
  [`502f663`](https://github.com/jamescrowley321/identity-model/commit/502f6639e02dae4be1c09f873f85de773ab15a60))


## v4.1.2 (2026-12-05)

### Bug Fixes

- Clear open code-scanning alerts (quinn, anyio, certifi, Zitadel profile, CodeQL coverage)
  ([#1268](https://github.com/jamescrowley321/identity-model/pull/1268),
  [`bb29372`](https://github.com/jamescrowley321/identity-model/commit/bb29372dcd4fb2ddcbc9746363ccccfed641debe))

### Chores

- Sync uv.lock with 4.1.1
  ([`11bb5f8`](https://github.com/jamescrowley321/identity-model/commit/11bb5f88f5d3d776db241430ac4a4eb3f1522b43))

- **deps**: Bump github.com/go-jose/go-jose/v4 in /go
  ([#1023](https://github.com/jamescrowley321/identity-model/pull/1023),
  [`6e00673`](https://github.com/jamescrowley321/identity-model/commit/6e00673f4f4f585b583b69ef146aed0c4aad7596))

- **deps)(deps**: Bump brotli from 1.2.0 to 1.2.1 in /py
  ([#988](https://github.com/jamescrowley321/identity-model/pull/988),
  [`3939366`](https://github.com/jamescrowley321/identity-model/commit/3939366db8804ccb55b83dfd2ddcac7d40ffd230))

- **deps)(deps**: Bump certifi from 2026.5.20 to 2026.10.19 in /py
  ([#979](https://github.com/jamescrowley321/identity-model/pull/979),
  [`9149041`](https://github.com/jamescrowley321/identity-model/commit/914904170414fca8260e91c4d76c00d054a5ef9f))

- **deps)(deps**: Bump msgpack from 1.2.1 to 1.2.3 in /py
  ([#1024](https://github.com/jamescrowley321/identity-model/pull/1024),
  [`47bb268`](https://github.com/jamescrowley321/identity-model/commit/47bb26835677613ee978080bf94b934d22d1c3ff))

- **deps)(deps**: Bump virtualenv from 21.14.9 to 21.14.13 in /py
  ([#989](https://github.com/jamescrowley321/identity-model/pull/989),
  [`2b8a001`](https://github.com/jamescrowley321/identity-model/commit/2b8a001eab4e9278ee5279aa94e8862369ac6507))

- **deps)(deps**: Bump virtualenv from 21.7.13 to 21.14.9 in /py
  ([#982](https://github.com/jamescrowley321/identity-model/pull/982),
  [`88c63ca`](https://github.com/jamescrowley321/identity-model/commit/88c63cae36d1ca3a0894dde6006cd26f42af918a))

- **deps)(deps-dev**: Bump filelock from 3.29.0 to 4.2.1 in /py
  ([#985](https://github.com/jamescrowley321/identity-model/pull/985),
  [`67a3245`](https://github.com/jamescrowley321/identity-model/commit/67a324564f295b78d8f71ec6ec7bc26cc892393e))

- **deps)(deps-dev**: Bump filelock from 4.2.1 to 4.3.0 in /py
  ([#1267](https://github.com/jamescrowley321/identity-model/pull/1267),
  [`6aaafd5`](https://github.com/jamescrowley321/identity-model/commit/6aaafd58aefaadcf300f0b848b4d00b8ecc51e44))

### Continuous Integration

- Bump blind-peer-review to v3.12.1
  ([#1025](https://github.com/jamescrowley321/identity-model/pull/1025),
  [`24ca34e`](https://github.com/jamescrowley321/identity-model/commit/24ca34e20f34d17852ea83b370841f595232699f))

- Bump blind-peer-review to v3.13.0 and drop the accountability checkbox
  ([#1053](https://github.com/jamescrowley321/identity-model/pull/1053),
  [`e306bba`](https://github.com/jamescrowley321/identity-model/commit/e306bba507407a7c4c641c5e447b99669401d5ea))

- Drop the OpenRouter lens workflow
  ([#1039](https://github.com/jamescrowley321/identity-model/pull/1039),
  [`fd991f5`](https://github.com/jamescrowley321/identity-model/commit/fd991f55408299f2e57d19f8ea83bb0f07d437f6))

- Run blind-peer-review lenses behind RUN_LENSES
  ([#978](https://github.com/jamescrowley321/identity-model/pull/978),
  [`4e472cd`](https://github.com/jamescrowley321/identity-model/commit/4e472cd4b94db731135cc07fbd3eb3bc729258ed))

- Run CodeQL on go and rust as well as actions and python
  ([#1268](https://github.com/jamescrowley321/identity-model/pull/1268),
  [`bb29372`](https://github.com/jamescrowley321/identity-model/commit/bb29372dcd4fb2ddcbc9746363ccccfed641debe))

- Set the lens model and skip only PRs from other repositories
  ([#978](https://github.com/jamescrowley321/identity-model/pull/978),
  [`4e472cd`](https://github.com/jamescrowley321/identity-model/commit/4e472cd4b94db731135cc07fbd3eb3bc729258ed))

- Stop re-running paid lenses on PR edits
  ([#1022](https://github.com/jamescrowley321/identity-model/pull/1022),
  [`1a78ae4`](https://github.com/jamescrowley321/identity-model/commit/1a78ae4d4670bd3abbd6fff0ab0c15cd7d44cc50))

- **claude**: Port the blind-peer-review @claude workflow
  ([#1041](https://github.com/jamescrowley321/identity-model/pull/1041),
  [`d8c3293`](https://github.com/jamescrowley321/identity-model/commit/d8c3293278bcfef33a8a3526e275c8c060d0d17e))

- **deps**: Consolidate dependabot updates
  ([`2fee67d`](https://github.com/jamescrowley321/identity-model/commit/2fee67deb27ffb78d0327a7442b98edf779f408e))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1217](https://github.com/jamescrowley321/identity-model/pull/1217),
  [`095083e`](https://github.com/jamescrowley321/identity-model/commit/095083ea32baa674f240b87ed8bcbf1cdfc2192e))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1185](https://github.com/jamescrowley321/identity-model/pull/1185),
  [`e49eab0`](https://github.com/jamescrowley321/identity-model/commit/e49eab09162b8560a08d848cd3be442f7e620615))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1118](https://github.com/jamescrowley321/identity-model/pull/1118),
  [`8a14f3c`](https://github.com/jamescrowley321/identity-model/commit/8a14f3c188c24ac040d0c87ebbab0809f9e7f604))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1105](https://github.com/jamescrowley321/identity-model/pull/1105),
  [`7778116`](https://github.com/jamescrowley321/identity-model/commit/7778116c013ca47b3a511ae8ff45ec1bdc4cf495))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#1046](https://github.com/jamescrowley321/identity-model/pull/1046),
  [`683b7c0`](https://github.com/jamescrowley321/identity-model/commit/683b7c0fa3a71bda04742660ba24d6520646034f))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#980](https://github.com/jamescrowley321/identity-model/pull/980),
  [`e8add5c`](https://github.com/jamescrowley321/identity-model/commit/e8add5cb13fd88bec77bbe9d45a3dbcae8e74864))

- **deps)(deps**: Bump EmbarkStudios/cargo-deny-action
  ([#1263](https://github.com/jamescrowley321/identity-model/pull/1263),
  [`60982af`](https://github.com/jamescrowley321/identity-model/commit/60982af761d5ec357bd1f1812d759d0a7e3a6ee5))

- **deps)(deps**: Bump the github-actions group across 1 directory with 9 updates
  ([#1190](https://github.com/jamescrowley321/identity-model/pull/1190),
  [`dbf7c59`](https://github.com/jamescrowley321/identity-model/commit/dbf7c5988d00049678b91c25ff4c75b2b85535e2))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#1264](https://github.com/jamescrowley321/identity-model/pull/1264),
  [`9f1686d`](https://github.com/jamescrowley321/identity-model/commit/9f1686d696c1d29110d970eee96bac60c43a458a))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#1045](https://github.com/jamescrowley321/identity-model/pull/1045),
  [`8a4b5fa`](https://github.com/jamescrowley321/identity-model/commit/8a4b5fae958b7cb5c869c155c83ae5c5d3f2cdb8))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#983](https://github.com/jamescrowley321/identity-model/pull/983),
  [`2a45fa6`](https://github.com/jamescrowley321/identity-model/commit/2a45fa6bc0c41de89025d5aabc5e370f65a1ec73))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#981](https://github.com/jamescrowley321/identity-model/pull/981),
  [`fdb8161`](https://github.com/jamescrowley321/identity-model/commit/fdb81616c4d4003efa7286022d1e1705ec8caa73))

- **deps)(deps**: Bump the github-actions group with 3 updates
  ([#1186](https://github.com/jamescrowley321/identity-model/pull/1186),
  [`9b0b08e`](https://github.com/jamescrowley321/identity-model/commit/9b0b08e523da80947148484b645d6110f5ec4ab9))

- **deps)(deps**: Bump the github-actions group with 3 updates
  ([#1172](https://github.com/jamescrowley321/identity-model/pull/1172),
  [`eba51b8`](https://github.com/jamescrowley321/identity-model/commit/eba51b8243c835180537111e1bf559db227af071))

- **deps)(deps**: Bump the github-actions group with 5 updates
  ([#1047](https://github.com/jamescrowley321/identity-model/pull/1047),
  [`e2b0a49`](https://github.com/jamescrowley321/identity-model/commit/e2b0a49ca31511ef492abd9a92df30a23fd0bcac))

- **deps)(deps**: Bump the github-actions group with 5 updates
  ([#977](https://github.com/jamescrowley321/identity-model/pull/977),
  [`de93f07`](https://github.com/jamescrowley321/identity-model/commit/de93f07c715e2892ae06a1c302d69506d07097e9))

- **deps)(deps**: Bump the github-actions group with 6 updates
  ([#1262](https://github.com/jamescrowley321/identity-model/pull/1262),
  [`cc4f567`](https://github.com/jamescrowley321/identity-model/commit/cc4f567f9b761ef5c0bfa40969027c16eea2f8f3))

- **deps)(deps**: Bump the github-actions group with 6 updates
  ([#1101](https://github.com/jamescrowley321/identity-model/pull/1101),
  [`9453212`](https://github.com/jamescrowley321/identity-model/commit/94532129ff796e398cbe67a1e1f601527bde01fe))

### Documentation

- Bring the README and docs in line with the code
  ([#1044](https://github.com/jamescrowley321/identity-model/pull/1044),
  [`1ca4b47`](https://github.com/jamescrowley321/identity-model/commit/1ca4b47495c44ed0a1abea5747e847b89a4135a5))

- Move agent instructions to AGENTS.md and import it from CLAUDE.md
  ([#1265](https://github.com/jamescrowley321/identity-model/pull/1265),
  [`1d0070c`](https://github.com/jamescrowley321/identity-model/commit/1d0070ce880a288a7f7003f4ad6cc1a6ad98cd6a))

### Testing

- Add Zitadel as a Docker fixture provider
  ([`0b7bde9`](https://github.com/jamescrowley321/identity-model/commit/0b7bde983653581adc8d5358662d8a2ede97d071))

- Harden the identifier-first login helper
  ([`508552a`](https://github.com/jamescrowley321/identity-model/commit/508552a02ca5c87718b3d1dd89df07616915d4a9))


## v4.1.1 (2026-10-16)

### Bug Fixes

- **py**: Enforce the caller's algorithms allowlist on discovery validation
  ([#908](https://github.com/jamescrowley321/identity-model/pull/908),
  [`55a2b27`](https://github.com/jamescrowley321/identity-model/commit/55a2b2753a1691737b65e634896851e4a78c1a1e))

### Chores

- Sync uv.lock with 4.1.0
  ([`81b9597`](https://github.com/jamescrowley321/identity-model/commit/81b95972d54f27c5efaad2d26a399bcc1577229d))

- **deps)(deps**: Bump werkzeug from 3.1.8 to 3.1.9 in /py
  ([#864](https://github.com/jamescrowley321/identity-model/pull/864),
  [`dbffd00`](https://github.com/jamescrowley321/identity-model/commit/dbffd00ae6f55c40c8b047b947cea293c3edbbb8))

### Continuous Integration

- Lint the workflow files with actionlint and shellcheck
  ([#735](https://github.com/jamescrowley321/identity-model/pull/735),
  [`fe40b09`](https://github.com/jamescrowley321/identity-model/commit/fe40b09d197bc05f579cae4ac3d4422aff15007e))

- Run conformance, CodeQL and OSV on PRs into any branch
  ([#871](https://github.com/jamescrowley321/identity-model/pull/871),
  [`47c05cf`](https://github.com/jamescrowley321/identity-model/commit/47c05cfccde75f62429fa7a84b75ae946fac3711))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#866](https://github.com/jamescrowley321/identity-model/pull/866),
  [`fc333f5`](https://github.com/jamescrowley321/identity-model/commit/fc333f576c0149ed2274a86168471bf458c33f4c))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#865](https://github.com/jamescrowley321/identity-model/pull/865),
  [`eea566d`](https://github.com/jamescrowley321/identity-model/commit/eea566d7db13826884a062e5ca3c98552e96207f))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#863](https://github.com/jamescrowley321/identity-model/pull/863),
  [`14b07ba`](https://github.com/jamescrowley321/identity-model/commit/14b07ba69f7b791b6f1550df9a30f95c040e662a))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#862](https://github.com/jamescrowley321/identity-model/pull/862),
  [`4cfd672`](https://github.com/jamescrowley321/identity-model/commit/4cfd67288c04ebd746b5d157da420502b1a4a5b0))

- **deps)(deps**: Bump ossf/scorecard-action
  ([#911](https://github.com/jamescrowley321/identity-model/pull/911),
  [`d9f761b`](https://github.com/jamescrowley321/identity-model/commit/d9f761b87384ea36332914744846813475bdd3b7))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#912](https://github.com/jamescrowley321/identity-model/pull/912),
  [`616bbd5`](https://github.com/jamescrowley321/identity-model/commit/616bbd54f996d43ab2f14d4b93e3c07259680e87))

- **deps)(deps**: Bump the github-actions group with 7 updates
  ([#903](https://github.com/jamescrowley321/identity-model/pull/903),
  [`73d0af4`](https://github.com/jamescrowley321/identity-model/commit/73d0af4964b203cacebfb2eb08123db9081ca7d0))

- **mutation**: Gate the Rust DPoP module and redirect policy
  ([#675](https://github.com/jamescrowley321/identity-model/pull/675),
  [`a2bae55`](https://github.com/jamescrowley321/identity-model/commit/a2bae55f71f2e1c4d10f75213fc212a86b287adf))

### Testing

- Move the shared discovery URL to a suite-neutral module
  ([#851](https://github.com/jamescrowley321/identity-model/pull/851),
  [`b3a541e`](https://github.com/jamescrowley321/identity-model/commit/b3a541ef4ba7ea7cf79452640111ffece386fae5))

- Replace the mistyped discovery URL with the shared constant
  ([#851](https://github.com/jamescrowley321/identity-model/pull/851),
  [`b3a541e`](https://github.com/jamescrowley321/identity-model/commit/b3a541ef4ba7ea7cf79452640111ffece386fae5))

- Share test constants and stop suites importing from each other
  ([#851](https://github.com/jamescrowley321/identity-model/pull/851),
  [`b3a541e`](https://github.com/jamescrowley321/identity-model/commit/b3a541ef4ba7ea7cf79452640111ffece386fae5))

- Share the example discovery URL across unit tests
  ([#851](https://github.com/jamescrowley321/identity-model/pull/851),
  [`b3a541e`](https://github.com/jamescrowley321/identity-model/commit/b3a541ef4ba7ea7cf79452640111ffece386fae5))

- Stop test suites importing from each other
  ([#851](https://github.com/jamescrowley321/identity-model/pull/851),
  [`b3a541e`](https://github.com/jamescrowley321/identity-model/commit/b3a541ef4ba7ea7cf79452640111ffece386fae5))

- **py**: Assert the disco algorithm-allowlist rejection message
  ([#908](https://github.com/jamescrowley321/identity-model/pull/908),
  [`55a2b27`](https://github.com/jamescrowley321/identity-model/commit/55a2b2753a1691737b65e634896851e4a78c1a1e))

- **py**: Include resolved alg in allowlist for build_resolved_config field test
  ([#908](https://github.com/jamescrowley321/identity-model/pull/908),
  [`55a2b27`](https://github.com/jamescrowley321/identity-model/commit/55a2b2753a1691737b65e634896851e4a78c1a1e))

- **py**: Pin the algorithms-allowlist rejection contract
  ([#908](https://github.com/jamescrowley321/identity-model/pull/908),
  [`55a2b27`](https://github.com/jamescrowley321/identity-model/commit/55a2b2753a1691737b65e634896851e4a78c1a1e))


## v4.1.0 (2026-10-03)

### Chores

- Sync uv.lock with 4.0.4
  ([`b7bf8d3`](https://github.com/jamescrowley321/identity-model/commit/b7bf8d390338047446de4017e90a908172996ce9))

- **deps)(deps**: Bump pyjwt from 2.14.0 to 2.15.0 in /py
  ([#834](https://github.com/jamescrowley321/identity-model/pull/834),
  [`134dbbf`](https://github.com/jamescrowley321/identity-model/commit/134dbbf21c539f5adfedf0bbd1e3f9dea815390f))

- **deps)(deps**: Bump urllib3 from 2.7.0 to 2.8.0 in /py
  ([#835](https://github.com/jamescrowley321/identity-model/pull/835),
  [`8e36676`](https://github.com/jamescrowley321/identity-model/commit/8e366765714b2d0ca12f8e9672dcf841e524dce8))

- **deps)(deps**: Bump virtualenv from 21.3.3 to 21.7.12 in /py
  ([#836](https://github.com/jamescrowley321/identity-model/pull/836),
  [`cf9a677`](https://github.com/jamescrowley321/identity-model/commit/cf9a677e1336785ae5912c84822bd916ede0833b))

- **deps)(deps**: Bump virtualenv from 21.7.12 to 21.7.13 in /py
  ([#837](https://github.com/jamescrowley321/identity-model/pull/837),
  [`492769c`](https://github.com/jamescrowley321/identity-model/commit/492769cd4c45c8729c2dea070940d87c7de5cde8))

### Continuous Integration

- **deps**: Target the Python workspace in Dependabot
  ([#831](https://github.com/jamescrowley321/identity-model/pull/831),
  [`7de566b`](https://github.com/jamescrowley321/identity-model/commit/7de566b2849eaa4cad0f9ba38f3abea0fde52c8f))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#839](https://github.com/jamescrowley321/identity-model/pull/839),
  [`601f77a`](https://github.com/jamescrowley321/identity-model/commit/601f77a92dd486fb2e41c00bf7ac48747f9a715b))

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#833](https://github.com/jamescrowley321/identity-model/pull/833),
  [`6e60dc1`](https://github.com/jamescrowley321/identity-model/commit/6e60dc1cc23dbe25402f5492c97bd57238e74dcf))

### Features

- **discovery**: Expose structured failure diagnostics
  ([#832](https://github.com/jamescrowley321/identity-model/pull/832),
  [`c09ebc0`](https://github.com/jamescrowley321/identity-model/commit/c09ebc09ef0b32ddc0e93dceb1c17ce06ddf0b24))

- **discovery**: Expose structured Python and Rust failure diagnostics
  ([#832](https://github.com/jamescrowley321/identity-model/pull/832),
  [`c09ebc0`](https://github.com/jamescrowley321/identity-model/commit/c09ebc09ef0b32ddc0e93dceb1c17ce06ddf0b24))

### Testing

- **discovery**: Support mutation workspace fixture paths
  ([#832](https://github.com/jamescrowley321/identity-model/pull/832),
  [`c09ebc0`](https://github.com/jamescrowley321/identity-model/commit/c09ebc09ef0b32ddc0e93dceb1c17ce06ddf0b24))


## v4.0.4 (2026-09-30)

### Bug Fixes

- Require patched PyJWT and AnyIO versions
  ([#830](https://github.com/jamescrowley321/identity-model/pull/830),
  [`72a2ad6`](https://github.com/jamescrowley321/identity-model/commit/72a2ad65dbd705a4700b26246d8afc490fd79494))

### Chores

- Sync uv.lock with 4.0.3
  ([`8c80e46`](https://github.com/jamescrowley321/identity-model/commit/8c80e4650a52a227fab30e1aaec0aa2b150c5e36))

- **deps)(deps**: Update uvicorn requirement
  ([#829](https://github.com/jamescrowley321/identity-model/pull/829),
  [`f145669`](https://github.com/jamescrowley321/identity-model/commit/f1456691dd86029efaa4424d6080508b93d940df))

### Continuous Integration

- **deps**: Bump undici from 7.29.0 to 7.30.0 in /infra/node-oidc-provider
  ([#800](https://github.com/jamescrowley321/identity-model/pull/800),
  [`773b5dc`](https://github.com/jamescrowley321/identity-model/commit/773b5dcebf7b73af7b210d117334a3b6acd18c0a))


## v4.0.3 (2026-09-28)

### Bug Fixes

- **go,rust**: Release the JWKS-008 unusable-key fix
  ([#798](https://github.com/jamescrowley321/identity-model/pull/798),
  [`fb78337`](https://github.com/jamescrowley321/identity-model/commit/fb783373e5e0d47320024f03e4160f550b797210))

### Chores

- Sync uv.lock with 4.0.2
  ([`83d11b0`](https://github.com/jamescrowley321/identity-model/commit/83d11b076cb8ebc39daba4a2c00e3708ef46c81f))

### Continuous Integration

- Run the conformance harness tests
  ([#737](https://github.com/jamescrowley321/identity-model/pull/737),
  [`08eda0c`](https://github.com/jamescrowley321/identity-model/commit/08eda0c887902d5427b764d5e7b8c7a8ae1a195e))

- Run the hosted conformance suite on every merge and daily
  ([#761](https://github.com/jamescrowley321/identity-model/pull/761),
  [`0d87441`](https://github.com/jamescrowley321/identity-model/commit/0d87441a9890449e9bd3555e86444c68c514df63))

### Testing

- **harness**: Publish mock OP EC coordinates at full width
  ([#797](https://github.com/jamescrowley321/identity-model/pull/797),
  [`9250640`](https://github.com/jamescrowley321/identity-model/commit/925064012c9b8a85a80acb84b70e54b1f94b7798))


## v4.0.2 (2026-09-28)

### Bug Fixes

- Tolerate unusable JWKs across Python, Go and Rust; tighten no-kid key selection
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

- **jwks**: Define mistyped JWK members identically in all three languages
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

- **jwks**: Ignore unusable keys instead of rejecting the whole JWK Set
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

- **jwks**: Skip keys with mistyped members; type-check the alg header
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

- **jwks**: Skip unusable keys in Go and Rust too (JWKS-008)
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

- **jwt**: Reject alg=none and alg-mismatched keys in no-kid key selection
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

### Build System

- Run lint and unit tests for Python, Go and Rust in pre-commit
  ([#763](https://github.com/jamescrowley321/identity-model/pull/763),
  [`5479f42`](https://github.com/jamescrowley321/identity-model/commit/5479f42215cfb0b0ec0216ec8367dc5847ac9a3d))

### Chores

- Sync uv.lock with 4.0.1
  ([`748d12e`](https://github.com/jamescrowley321/identity-model/commit/748d12eaa9b90ef08942aa867120e6bbf6beac85))

### Continuous Integration

- Pin the OIDF conformance suite to release-v5.3.1
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

- Stop the @claude review cancelling itself via its own result comment
  ([#749](https://github.com/jamescrowley321/identity-model/pull/749),
  [`fdb22a8`](https://github.com/jamescrowley321/identity-model/commit/fdb22a806a4f3f62e51a2902bd2716996e326559))

- Stop the prerelease caller shadowing required ci contexts
  ([#760](https://github.com/jamescrowley321/identity-model/pull/760),
  [`3f118af`](https://github.com/jamescrowley321/identity-model/commit/3f118afbb4065e6044d3fe53dcfeef431a723fb3))

- **deps)(deps**: Bump astral-sh/setup-uv in the github-actions group
  ([#747](https://github.com/jamescrowley321/identity-model/pull/747),
  [`0d66649`](https://github.com/jamescrowley321/identity-model/commit/0d6664918f90e4757b8ba0428bdd43886044ef66))

- **deps)(deps**: Bump the github-actions group with 5 updates
  ([#748](https://github.com/jamescrowley321/identity-model/pull/748),
  [`b30094e`](https://github.com/jamescrowley321/identity-model/commit/b30094eb455d3665663f3053ccd89fee5f4637b8))

### Testing

- Pin the no-kid alg rejections for the mutation gate
  ([#764](https://github.com/jamescrowley321/identity-model/pull/764),
  [`8a073d4`](https://github.com/jamescrowley321/identity-model/commit/8a073d40799d66b0539c4551c80c48077f397def))

- **integration**: Fail instead of skipping when the expired token is missing
  ([#732](https://github.com/jamescrowley321/identity-model/pull/732),
  [`b55555c`](https://github.com/jamescrowley321/identity-model/commit/b55555cce7792360e918a461c090c7621c7c9e1b))


## v4.0.1 (2026-09-22)

### Bug Fixes

- **ci**: Gate the @claude workflow on the acting user and stop re-triggers stacking
  ([#739](https://github.com/jamescrowley321/identity-model/pull/739),
  [`a3c98d2`](https://github.com/jamescrowley321/identity-model/commit/a3c98d2d72062af7d866f7e286212c8997450310))

### Chores

- Sync uv.lock with 4.0.0
  ([`b9bc8ed`](https://github.com/jamescrowley321/identity-model/commit/b9bc8edb0bc954ef1b9d0b8f83856b838115973b))

- **deps)(deps**: Update idna requirement
  ([#740](https://github.com/jamescrowley321/identity-model/pull/740),
  [`411a056`](https://github.com/jamescrowley321/identity-model/commit/411a056149e3f1a07f2f5817f81e7d5762730369))

### Continuous Integration

- **deps)(deps**: Bump anthropics/claude-code-action
  ([#742](https://github.com/jamescrowley321/identity-model/pull/742),
  [`a17d3d4`](https://github.com/jamescrowley321/identity-model/commit/a17d3d4c800ac18056ddbc2ad65693d2621c7423))

- **deps)(deps**: Bump the github-actions group with 5 updates
  ([#741](https://github.com/jamescrowley321/identity-model/pull/741),
  [`0a8b09d`](https://github.com/jamescrowley321/identity-model/commit/0a8b09d9719a3920b241d549753ccdc5171bb256))


## v4.0.0 (2026-09-20)

### Bug Fixes

- **py**: Correct the TLS-trust docs and the opt-in shim's guard
  ([#731](https://github.com/jamescrowley321/identity-model/pull/731),
  [`1096913`](https://github.com/jamescrowley321/identity-model/commit/1096913248e4526925d0f72cd44b44a3231baf17))

- **py**: Remove ensure_ssl_compatibility()
  ([#731](https://github.com/jamescrowley321/identity-model/pull/731),
  [`1096913`](https://github.com/jamescrowley321/identity-model/commit/1096913248e4526925d0f72cd44b44a3231baf17))

- **py**: Stop mutating the process environment at import
  ([#731](https://github.com/jamescrowley321/identity-model/pull/731),
  [`1096913`](https://github.com/jamescrowley321/identity-model/commit/1096913248e4526925d0f72cd44b44a3231baf17))

### Chores

- Sync uv.lock with 3.18.2
  ([`421f5ca`](https://github.com/jamescrowley321/identity-model/commit/421f5ca604242301f367b857050c43e9293b8cec))

- **deps)(deps**: Update uvicorn requirement
  ([#724](https://github.com/jamescrowley321/identity-model/pull/724),
  [`4cabe3c`](https://github.com/jamescrowley321/identity-model/commit/4cabe3c7c14250eaed53716e14a6f71b5ce39cf0))

### Continuous Integration

- Restore the @claude reviewer with a read-only Bash allowlist
  ([#723](https://github.com/jamescrowley321/identity-model/pull/723),
  [`95d6cb6`](https://github.com/jamescrowley321/identity-model/commit/95d6cb681997a3db8881999f7265903c19f19515))

- Scope the review workflow's tool grant and stop persisting the job token
  ([`9bd44c4`](https://github.com/jamescrowley321/identity-model/commit/9bd44c46de06d49a5ef601652c14c91dd7aeac16))

- **claude**: Give the review skill the Bash it declares
  ([#679](https://github.com/jamescrowley321/identity-model/pull/679),
  [`1ba9dbd`](https://github.com/jamescrowley321/identity-model/commit/1ba9dbdd16091742d3f0b5feaf223ab4044dbd47))

- **claude**: Review pull requests on open, not only on @claude
  ([#676](https://github.com/jamescrowley321/identity-model/pull/676),
  [`5d54ee9`](https://github.com/jamescrowley321/identity-model/commit/5d54ee9edef056b5f07ebc36fc4e85b7b587f366))

- **deps**: Bump anyio from 4.13.0 to 4.14.2 in /py
  ([#726](https://github.com/jamescrowley321/identity-model/pull/726),
  [`eb4e097`](https://github.com/jamescrowley321/identity-model/commit/eb4e09793913263dca353785b7477146756b5b11))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#725](https://github.com/jamescrowley321/identity-model/pull/725),
  [`409676f`](https://github.com/jamescrowley321/identity-model/commit/409676f92198fefde7a4aff3d881f804d154e9ad))

- **deps)(deps**: Bump the github-actions group with 2 updates
  ([#720](https://github.com/jamescrowley321/identity-model/pull/720),
  [`156a7a7`](https://github.com/jamescrowley321/identity-model/commit/156a7a72ad17d25002f39c608282b3c44cf39c8c))


## v3.18.2 (2026-09-16)

### Bug Fixes

- **rust)(deps**: Bump rustls 0.23.41 -> 0.23.45 for the TLS 1.3 advisory
  ([#672](https://github.com/jamescrowley321/identity-model/pull/672),
  [`0eefb7c`](https://github.com/jamescrowley321/identity-model/commit/0eefb7ccf922e1f7d356bc5cfb4f878574b2444c))

### Chores

- Sync uv.lock with 3.18.1
  ([`497f313`](https://github.com/jamescrowley321/identity-model/commit/497f3131f35f8d835075b5d339c3b5eb1501b518))

### Continuous Integration

- Let @claude run the blind-peer-review lenses on demand
  ([#668](https://github.com/jamescrowley321/identity-model/pull/668),
  [`1fa011f`](https://github.com/jamescrowley321/identity-model/commit/1fa011ff95aba04d540dab464f52cbe061cb4cfe))

- Remove the cloud review workflow; review locally with the plugin
  ([#667](https://github.com/jamescrowley321/identity-model/pull/667),
  [`10ba9b1`](https://github.com/jamescrowley321/identity-model/commit/10ba9b166ccc91e360486dfcf027a6672af1cb6f))

- Repair the review gate for blind-peer-review v3.0.0
  ([#656](https://github.com/jamescrowley321/identity-model/pull/656),
  [`e3b4f7d`](https://github.com/jamescrowley321/identity-model/commit/e3b4f7d59d758225a4892e4e2326cfc446c11331))

- Run blind peer review on demand instead of on every PR
  ([#664](https://github.com/jamescrowley321/identity-model/pull/664),
  [`3d8aabe`](https://github.com/jamescrowley321/identity-model/commit/3d8aabe9299b21b24d4c65e4b1cccfaa6a949ff9))

- **deps)(deps**: Bump the github-actions group with 5 updates
  ([#665](https://github.com/jamescrowley321/identity-model/pull/665),
  [`0b86f18`](https://github.com/jamescrowley321/identity-model/commit/0b86f18a5925f8abd9968fcb21813521b6460ed9))


## v3.18.1 (2026-09-13)

> **Note:** the two `conformance` fixes below are about
> `conformance/scripts/rotate_conformance_token.py`, a repository script used to
> rotate this project's own OIDF certification token. Neither touches shipped
> library code, and no token handled by `py-identity-model` was ever disclosed.
> This release contains no library change; it was cut because the `conformance`
> scope was missing from the release routing, which
> [#662](https://github.com/jamescrowley321/identity-model/pull/662) fixes.

### Bug Fixes

- **conformance**: Restore the no-token-output rule this PR had broken
  ([#659](https://github.com/jamescrowley321/identity-model/pull/659),
  [`674050d`](https://github.com/jamescrowley321/identity-model/commit/674050de467dbf0c2a41e33f2ac20ed3d96f2512))

- **conformance**: Stop the rotation script disclosing the token
  ([#659](https://github.com/jamescrowley321/identity-model/pull/659),
  [`674050d`](https://github.com/jamescrowley321/identity-model/commit/674050de467dbf0c2a41e33f2ac20ed3d96f2512))

### Chores

- Sync uv.lock with 3.18.0
  ([`61a5e3d`](https://github.com/jamescrowley321/identity-model/commit/61a5e3d7c9ee8b4699e8495c557b82a10377b0f6))

- **conformance**: Ignore certification packages and record the latest run
  ([#660](https://github.com/jamescrowley321/identity-model/pull/660),
  [`3f08a36`](https://github.com/jamescrowley321/identity-model/commit/3f08a364a425fb0c0c292efc5a97c7b2ee16b070))

- **deps)(deps**: Update idna requirement
  ([#655](https://github.com/jamescrowley321/identity-model/pull/655),
  [`2e6a4c5`](https://github.com/jamescrowley321/identity-model/commit/2e6a4c50a100be40660d0397d6850ecfda5bb319))

### Continuous Integration

- Add diff-scoped Go/Rust mutation gates mirroring the Python security-gate (#638)
  ([#647](https://github.com/jamescrowley321/identity-model/pull/647),
  [`0266cc1`](https://github.com/jamescrowley321/identity-model/commit/0266cc1c4699f96586432e4292aee70e1070ef8b))

- Re-enable adversarial review (v1.7.1, gemini-2.5-pro)
  ([#595](https://github.com/jamescrowley321/identity-model/pull/595),
  [`773578d`](https://github.com/jamescrowley321/identity-model/commit/773578d5998c2753412fda4cfdd2ebe3930fee97))

- Wire Go lint + reachability-vuln gates (parity with Python)
  ([#635](https://github.com/jamescrowley321/identity-model/pull/635),
  [`b7c39a9`](https://github.com/jamescrowley321/identity-model/commit/b7c39a9fe1e2cbfa21e9eb459490a8541e36b8fc))

- Wire Rust lint + supply-chain gates (parity with Python)
  ([#636](https://github.com/jamescrowley321/identity-model/pull/636),
  [`eb7969d`](https://github.com/jamescrowley321/identity-model/commit/eb7969d65a417c9a17edaa2ee7ddbce4cd7cb6f8))

- **deps)(deps**: Bump jamescrowley321/adversarial-review
  ([#658](https://github.com/jamescrowley321/identity-model/pull/658),
  [`c373661`](https://github.com/jamescrowley321/identity-model/commit/c373661211ece18fbd7c91ddfc1fd5a57efaa8fb))

- **deps)(deps**: Bump jamescrowley321/adversarial-review
  ([#657](https://github.com/jamescrowley321/identity-model/pull/657),
  [`dfaafd6`](https://github.com/jamescrowley321/identity-model/commit/dfaafd6c4e93bc943065e1ee9de94865dc6391ea))

### Documentation

- Overhaul stale docs — contributing, publish status, API reference
  ([#640](https://github.com/jamescrowley321/identity-model/pull/640),
  [`bb4b0b7`](https://github.com/jamescrowley321/identity-model/commit/bb4b0b706f71653d0ea4cdba1d72d47f916bb2ac))

### Refactoring

- **tooling**: Separate repo infrastructure from the Python package
  ([#648](https://github.com/jamescrowley321/identity-model/pull/648),
  [`bae9d4f`](https://github.com/jamescrowley321/identity-model/commit/bae9d4ff4d34965ac62afc2b347703e4bf2af814))


## v3.18.0 (2026-09-05)

### Bug Fixes

- **config**: Reject non-positive http.timeout and contain non-str source values
  ([#605](https://github.com/jamescrowley321/identity-model/pull/605),
  [`a943cc9`](https://github.com/jamescrowley321/identity-model/commit/a943cc9dc0bdac143a351bdd8dd067ee17e2da14))

### Chores

- Sync uv.lock with 3.17.0
  ([`aee4da3`](https://github.com/jamescrowley321/identity-model/commit/aee4da3476ed3f2499d779621c78c9aaf0034f6b))

### Features

- **config**: Typed fail-closed Config with pluggable sources (Python)
  ([#605](https://github.com/jamescrowley321/identity-model/pull/605),
  [`a943cc9`](https://github.com/jamescrowley321/identity-model/commit/a943cc9dc0bdac143a351bdd8dd067ee17e2da14))

### Testing

- **config**: Drive shared spec vectors + real-env path against Config
  ([#605](https://github.com/jamescrowley321/identity-model/pull/605),
  [`a943cc9`](https://github.com/jamescrowley321/identity-model/commit/a943cc9dc0bdac143a351bdd8dd067ee17e2da14))


## v3.17.0 (2026-09-05)

### Bug Fixes

- **token-validation**: Raise IdTokenValidationException on non-ASCII hash inputs + c_hash wrapper
  test ([#631](https://github.com/jamescrowley321/identity-model/pull/631),
  [`37462c9`](https://github.com/jamescrowley321/identity-model/commit/37462c9fc97ee76a28bf6bc8baa86cc6b13d7575))

### Chores

- Sync uv.lock with 3.16.0
  ([`fd76bb6`](https://github.com/jamescrowley321/identity-model/commit/fd76bb67bdcd08e1618a719ab969a8e72d1865e6))

### Features

- **token-validation**: First-class validate_id_token (OIDC id-token profile)
  ([#631](https://github.com/jamescrowley321/identity-model/pull/631),
  [`37462c9`](https://github.com/jamescrowley321/identity-model/commit/37462c9fc97ee76a28bf6bc8baa86cc6b13d7575))


## v3.16.0 (2026-09-05)

### Bug Fixes

- **token-validation**: Raise IdTokenValidationException on non-ASCII hash inputs + c_hash wrapper
  test ([#632](https://github.com/jamescrowley321/identity-model/pull/632),
  [`2db6ba8`](https://github.com/jamescrowley321/identity-model/commit/2db6ba8dbbf26f9278d8c079535f794bdc917e2f))

### Chores

- Sync uv.lock with 3.15.0
  ([`d1f542a`](https://github.com/jamescrowley321/identity-model/commit/d1f542afd76710ec637f99aaf037d10dbd10169d))

### Features

- **token-validation**: First-class validate_id_token (OIDC id-token profile)
  ([#632](https://github.com/jamescrowley321/identity-model/pull/632),
  [`2db6ba8`](https://github.com/jamescrowley321/identity-model/commit/2db6ba8dbbf26f9278d8c079535f794bdc917e2f))


## v3.15.0 (2026-09-05)

### Bug Fixes

- **token-validation**: Raise IdTokenValidationException on non-ASCII hash inputs + c_hash wrapper
  test ([#630](https://github.com/jamescrowley321/identity-model/pull/630),
  [`e0046e1`](https://github.com/jamescrowley321/identity-model/commit/e0046e1b056d6265e8a3930686a5de82b4a3b1f5))

### Chores

- Sync uv.lock with 3.14.0
  ([`ad4a8ea`](https://github.com/jamescrowley321/identity-model/commit/ad4a8ea20df4b6785aa7e7369fb3b5058a3ec305))

### Features

- **token-validation**: First-class validate_id_token (OIDC id-token profile)
  ([#630](https://github.com/jamescrowley321/identity-model/pull/630),
  [`e0046e1`](https://github.com/jamescrowley321/identity-model/commit/e0046e1b056d6265e8a3930686a5de82b4a3b1f5))


## v3.14.0 (2026-09-05)

### Bug Fixes

- **token-validation**: Raise IdTokenValidationException on non-ASCII hash inputs + c_hash wrapper
  test ([#629](https://github.com/jamescrowley321/identity-model/pull/629),
  [`272987d`](https://github.com/jamescrowley321/identity-model/commit/272987d09aeae1e48efa51fcb5dd4fc9a2bee6a1))

### Chores

- Sync uv.lock with 3.13.0
  ([`a58e171`](https://github.com/jamescrowley321/identity-model/commit/a58e1717fec43ae5dd35a563b3defb349886e6e6))

### Features

- **token-validation**: First-class validate_id_token (OIDC id-token profile)
  ([#629](https://github.com/jamescrowley321/identity-model/pull/629),
  [`272987d`](https://github.com/jamescrowley321/identity-model/commit/272987d09aeae1e48efa51fcb5dd4fc9a2bee6a1))

### Testing

- **validation**: CLV-003 uses an unregistered claim for uniform null->missing
  ([#625](https://github.com/jamescrowley321/identity-model/pull/625),
  [`a225eb5`](https://github.com/jamescrowley321/identity-model/commit/a225eb560e09f5a37b80cfe7ca40ba12ed8a7a7d))

- **validation**: CLV-003 uses an unregistered claim for uniform null->missing
  ([#624](https://github.com/jamescrowley321/identity-model/pull/624),
  [`ed6d939`](https://github.com/jamescrowley321/identity-model/commit/ed6d939a16275c894082f0d03de92863accba113))


## v3.13.0 (2026-09-05)

### Bug Fixes

- **validation**: Log claims rejections, harden validators, add live integration
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))

### Chores

- Sync uv.lock with 3.12.0
  ([`3be9a48`](https://github.com/jamescrowley321/identity-model/commit/3be9a48b67a44d3675e0e2da6457cdb2f5686bdf))

### Continuous Integration

- Collapse per-job uv setup into a pinned composite action
  ([#634](https://github.com/jamescrowley321/identity-model/pull/634),
  [`23d85ba`](https://github.com/jamescrowley321/identity-model/commit/23d85baccc915c1a571e104cc81f0eb1df99a7f6))

- Harden supply chain and remediate conformance idna CVE
  ([#628](https://github.com/jamescrowley321/identity-model/pull/628),
  [`a27c947`](https://github.com/jamescrowley321/identity-model/commit/a27c9475f9061121dd66f89879dd04d04e4d107a))

- Install uv in integration-tests-ws job
  ([#604](https://github.com/jamescrowley321/identity-model/pull/604),
  [`6a88c56`](https://github.com/jamescrowley321/identity-model/commit/6a88c56f5798f2dbfda6a7c2c5f19535eea817ab))

- **security-gate**: Content-verify equivalent-mutant waivers (#615) + empty-set failopen
  ([#626](https://github.com/jamescrowley321/identity-model/pull/626),
  [`94c07ee`](https://github.com/jamescrowley321/identity-model/commit/94c07eea58c186dafeaa7a8881d175c79f21cde6))

- **security-gate**: Pre-filter mutmut to changed lines (fast feedback)
  ([#592](https://github.com/jamescrowley321/identity-model/pull/592),
  [`b4a173d`](https://github.com/jamescrowley321/identity-model/commit/b4a173dad818113bd32eba2316826f21567b577c))

### Features

- **validation**: First-class injectable, composable claims validators
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))

- **validation**: First-class injectable, composable claims validators (Python foundation for #603)
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))

### Testing

- **conformance**: Fix _Disco stub so FAPI2 token-request tests exercise real code
  ([#621](https://github.com/jamescrowley321/identity-model/pull/621),
  [`7d759dd`](https://github.com/jamescrowley321/identity-model/commit/7d759dd8203978672fb8cfc21ca5af2d7ed9357d))

- **validation**: Claims-validator conformance vectors, example, and docs
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))

- **validation**: CLV-003 uses an unregistered claim for uniform null->missing
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))

- **validation**: Mutation-gate claims_validation.py; kill all changed-line mutants
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))

- **validation**: Pin exact rejection-log message to satisfy the mutation gate
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))

- **validation**: Resolve claims vectors by walking up (mutmut-safe)
  ([#623](https://github.com/jamescrowley321/identity-model/pull/623),
  [`678946f`](https://github.com/jamescrowley321/identity-model/commit/678946fb4fa2784a6c3b405e919232a5e572ec5b))


## v3.12.0 (2026-09-04)

### Chores

- Sync uv.lock with 3.11.5
  ([`111f6fa`](https://github.com/jamescrowley321/identity-model/commit/111f6fad65b5b12746cb4edbc7ecc9a70ad33298))

### Continuous Integration

- **deps)(deps**: Bump actions/deploy-pages in the github-actions group
  ([#606](https://github.com/jamescrowley321/identity-model/pull/606),
  [`3c8336b`](https://github.com/jamescrowley321/identity-model/commit/3c8336b290f9ac740a5fb729b1bd2308c11d595a))

### Features

- **token-validation**: Make discovery policy injectable on the cached path
  ([#585](https://github.com/jamescrowley321/identity-model/pull/585),
  [`00fcac0`](https://github.com/jamescrowley321/identity-model/commit/00fcac0da0ae055393d1336362711b6d5b422d23))

### Testing

- **token-validation**: Prove injected discovery policy on rotation/retry paths
  ([#585](https://github.com/jamescrowley321/identity-model/pull/585),
  [`00fcac0`](https://github.com/jamescrowley321/identity-model/commit/00fcac0da0ae055393d1336362711b6d5b422d23))


## v3.11.5 (2026-09-04)

### Bug Fixes

- **token-validation**: Accept JsonWebKey and null-safe key dicts
  ([#587](https://github.com/jamescrowley321/identity-model/pull/587),
  [`80c7825`](https://github.com/jamescrowley321/identity-model/commit/80c78250d919a0500ef845b1be40b4f9b8fe7216))

### Chores

- Sync uv.lock with 3.11.4
  ([`f221801`](https://github.com/jamescrowley321/identity-model/commit/f2218010984450f4ec84c980de6975d6d956f5c5))

### Continuous Integration

- Remove adversarial-review merge gate (unstable)
  ([#591](https://github.com/jamescrowley321/identity-model/pull/591),
  [`2b9c688`](https://github.com/jamescrowley321/identity-model/commit/2b9c6887854aad3df9bf20588bcbaff2b1fb596c))

- **conformance**: Gate releases on conformance + run it daily off main
  ([#571](https://github.com/jamescrowley321/identity-model/pull/571),
  [`606dd32`](https://github.com/jamescrowley321/identity-model/commit/606dd32de37e1d65380cfe3150aa711f0b77ca8e))

- **conformance**: Pin OIDF suite image to release-v5.2.4 (stop :latest drift)
  ([#582](https://github.com/jamescrowley321/identity-model/pull/582),
  [`1b286c0`](https://github.com/jamescrowley321/identity-model/commit/1b286c0a22da05f55a1646bd26fce404bacbe565))

- **deps)(deps**: Bump softprops/action-gh-release
  ([#581](https://github.com/jamescrowley321/identity-model/pull/581),
  [`6008e2e`](https://github.com/jamescrowley321/identity-model/commit/6008e2e759207ace0e8c28d2090f2ddbc92db3e7))

- **deps)(deps**: Bump the github-actions group with 4 updates
  ([#580](https://github.com/jamescrowley321/identity-model/pull/580),
  [`27c3134`](https://github.com/jamescrowley321/identity-model/commit/27c313482f867d49f7ad901df338cdd9f2952cc7))

- **deps-dev**: Bump mkdocs-material from 9.7.6 to 9.7.7 in /py
  ([#589](https://github.com/jamescrowley321/identity-model/pull/589),
  [`b9a400c`](https://github.com/jamescrowley321/identity-model/commit/b9a400c7d73910de30715b244ca10576a78a6965))

- **release**: Auto-tag and publish Go and Rust releases
  ([#570](https://github.com/jamescrowley321/identity-model/pull/570),
  [`7be588e`](https://github.com/jamescrowley321/identity-model/commit/7be588e03a4f41b4f9a676acffb09753d0664511))

- **release**: Drop orphaned directory line from asset-upload step
  ([`e229748`](https://github.com/jamescrowley321/identity-model/commit/e229748831e89fde3259d1df356bf4ce43bd395b))

- **release**: Pin gitpython<3.1.60 in the fastapi-version job too
  ([`e87a31c`](https://github.com/jamescrowley321/identity-model/commit/e87a31c15a55590509a9d5ea54137d63aa58268c))

- **security-gate**: Scope mutation gate to changed lines, not whole functions
  ([#588](https://github.com/jamescrowley321/identity-model/pull/588),
  [`fde917a`](https://github.com/jamescrowley321/identity-model/commit/fde917a5448ecd31d971963994bc406b5a0511b3))


## v3.11.4 (2026-08-28)

### Bug Fixes

- **release**: Pin GitPython <3.1.60 to unblock semantic-release
  ([#567](https://github.com/jamescrowley321/identity-model/pull/567),
  [`748c09f`](https://github.com/jamescrowley321/identity-model/commit/748c09f29a7ddc44fc2acb8d3ad9dca0f3ae53cc))

- **token-validation**: Use JWT header alg when a kid-matched JWKS key omits alg
  ([#562](https://github.com/jamescrowley321/identity-model/pull/562),
  [`d646628`](https://github.com/jamescrowley321/identity-model/commit/d646628c7d8eba4489a7ed9446887102cd853e1c))

### Chores

- Sync uv.lock with 3.11.3
  ([`00a3f67`](https://github.com/jamescrowley321/identity-model/commit/00a3f67071dc1d2d97c0c51bb84637fc438caca3))

- **deps)(deps**: Bump the python-dependencies group with 4 updates
  ([#565](https://github.com/jamescrowley321/identity-model/pull/565),
  [`9bf6d70`](https://github.com/jamescrowley321/identity-model/commit/9bf6d707576378bb8a725f70fadd7cf7a2954111))

### Continuous Integration

- **deps)(deps**: Bump the github-actions group with 6 updates
  ([#566](https://github.com/jamescrowley321/identity-model/pull/566),
  [`4831b26`](https://github.com/jamescrowley321/identity-model/commit/4831b26d56c18a8b3b913379ee6c1ae4eafe4fc9))

### Testing

- **security**: Pin find_key_by_kid mutants; fix spec-conformance sandbox path
  ([#562](https://github.com/jamescrowley321/identity-model/pull/562),
  [`d646628`](https://github.com/jamescrowley321/identity-model/commit/d646628c7d8eba4489a7ed9446887102cd853e1c))


## v3.11.3 (2026-08-22)

### Bug Fixes

- **http**: Honor the documented HTTP_RETRY_COUNT env var
  ([`e7d7520`](https://github.com/jamescrowley321/identity-model/commit/e7d75205d7b920b3a80cc42ddf0b4c942fa3df19))

### Build System

- **moon**: Add moon workspace orchestration + reserve /node scaffold (CONS-2.3)
  ([`9141c0d`](https://github.com/jamescrowley321/identity-model/commit/9141c0d0b011fbcaf3a8182d8e0d316b0b278b42))

### Chores

- Sync uv.lock with 3.11.2
  ([`513f7e7`](https://github.com/jamescrowley321/identity-model/commit/513f7e7d3f95b8e9fe453132dd60e5bd07b38338))

- **rename**: Repoint references to jamescrowley321/identity-model
  ([`77a1a65`](https://github.com/jamescrowley321/identity-model/commit/77a1a65fcfee0d136c9912d9ab7bd85bff0cae8b))

### Continuous Integration

- Add adversarial review merge gate
  ([#552](https://github.com/jamescrowley321/identity-model/pull/552),
  [`56ea098`](https://github.com/jamescrowley321/identity-model/commit/56ea098bb7b50ec1e704ef79ccef0491c713391a))

- Fail the merge gate closed for fork/bot PRs
  ([#552](https://github.com/jamescrowley321/identity-model/pull/552),
  [`56ea098`](https://github.com/jamescrowley321/identity-model/commit/56ea098bb7b50ec1e704ef79ccef0491c713391a))

- Fix adversarial-review preflight check names
  ([#552](https://github.com/jamescrowley321/identity-model/pull/552),
  [`56ea098`](https://github.com/jamescrowley321/identity-model/commit/56ea098bb7b50ec1e704ef79ccef0491c713391a))

- Harden merge gate — fail closed on partial review, guard empty lens set
  ([#552](https://github.com/jamescrowley321/identity-model/pull/552),
  [`56ea098`](https://github.com/jamescrowley321/identity-model/commit/56ea098bb7b50ec1e704ef79ccef0491c713391a))

- **release**: Fix Go release (drop GoReleaser) + nightly native-suite skip (CONS-2.4 review)
  ([`9aadb05`](https://github.com/jamescrowley321/identity-model/commit/9aadb056f697521e7667b32306a2b56348a33b6b))

- **release**: Go + Rust release pipelines + change-detected CI (CONS-2.4)
  ([`fa75cc0`](https://github.com/jamescrowley321/identity-model/commit/fa75cc03274ae8888caab5df619456d926d36512))

- **release**: Make publish-parity directional + harden (CONS-2.5 review)
  ([`0198391`](https://github.com/jamescrowley321/identity-model/commit/019839103ae5cab05ddb19744282583edae0137b))

- **release**: Publish core py-identity-model to PyPI via OIDC Trusted Publishing
  ([`324fa54`](https://github.com/jamescrowley321/identity-model/commit/324fa5482420f6fdfa1de5508b78b1ff621c81df))

- **release**: Publishing-parity gate — prove /py packages byte-for-byte (CONS-2.5)
  ([`846fdcd`](https://github.com/jamescrowley321/identity-model/commit/846fdcd9febafde8d9532bc8ce04e270972a0e35))

- **release**: Py-v tag scheme + guard core release from cross-language commits (CONS-2.2)
  ([`fc09e50`](https://github.com/jamescrowley321/identity-model/commit/fc09e5017ed3aa9e560b94b4adb5d0f4f571c893))

### Documentation

- Write for users — drop process narration, call them native libraries
  ([#551](https://github.com/jamescrowley321/identity-model/pull/551),
  [`54b6dd6`](https://github.com/jamescrowley321/identity-model/commit/54b6dd6047e6a540a9427b16b56af1c16b14a48d))

- **readme**: Lead with the vision, not a directory listing
  ([#555](https://github.com/jamescrowley321/identity-model/pull/555),
  [`094e589`](https://github.com/jamescrowley321/identity-model/commit/094e58993dbc67ccbbe28c4967d01f43179964de))

- **readme**: Lead with what we have, drop the .NET framing
  ([#558](https://github.com/jamescrowley321/identity-model/pull/558),
  [`7d4c737`](https://github.com/jamescrowley321/identity-model/commit/7d4c7372967e96a55e93117b6334f5bb2746f244))

- **readme**: Surface the OpenID certification on the landing pages
  ([#559](https://github.com/jamescrowley321/identity-model/pull/559),
  [`d1fad88`](https://github.com/jamescrowley321/identity-model/commit/d1fad88795d328a0b17eda95c5f394c159d2d697))

- **release**: Correct release_parsers module docstring to py-v tag format
  ([`ecca6bb`](https://github.com/jamescrowley321/identity-model/commit/ecca6bbd8f003a5335149879a8f322bc00cc561c))


## v3.11.2 (2026-08-21)

### Bug Fixes

- **cons2.1**: Address adversarial review — un-break docs, un-vacuum security gate, fix
  release-asset upload
  ([`4954c30`](https://github.com/jamescrowley321/identity-model/commit/4954c30d5ec99af9512c0dd19789b35c4aa3427a))

- **cons2.1**: Make mutation-security gate rename-aware (exclude pure moves)
  ([`5a8ad60`](https://github.com/jamescrowley321/identity-model/commit/5a8ad604889fac3ba9446323ef871a8051f0c980))

### Refactoring

- **cons2.1**: Drop inline S603 noqas, scope subprocess policy properly
  ([`3b68213`](https://github.com/jamescrowley321/identity-model/commit/3b682130918d53f7051f3f644704df19afc57e20))

- **layout**: Relocate Python package into /py (CONS-2.1)
  ([`649b954`](https://github.com/jamescrowley321/identity-model/commit/649b95430e5b6c738d5ebf04d1ffdebcb5568157))


## v3.11.1 (2026-08-20)

### Bug Fixes

- **rust**: Remove dead RUSTSEC-2023-0071 allowlist from deny.toml
  ([#541](https://github.com/jamescrowley321/identity-model/pull/541),
  [`d683095`](https://github.com/jamescrowley321/identity-model/commit/d683095773c2bb478bee5a3c03c98bb38e9c59d9))

### Chores

- **rust**: Import Rust binding under /rust (CONS-1.2)
  ([#541](https://github.com/jamescrowley321/identity-model/pull/541),
  [`d683095`](https://github.com/jamescrowley321/identity-model/commit/d683095773c2bb478bee5a3c03c98bb38e9c59d9))

### Continuous Integration

- **load**: Upload PR-gate load-smoke summary as an artifact
  ([#542](https://github.com/jamescrowley321/identity-model/pull/542),
  [`b460611`](https://github.com/jamescrowley321/identity-model/commit/b46061150adeaf1e5fac6a5a85a94a2fc2b2122a))

### Refactoring

- **rust**: Drop rsa crate (RUSTSEC-2023-0071) via aws_lc_rs backend
  ([#541](https://github.com/jamescrowley321/identity-model/pull/541),
  [`d683095`](https://github.com/jamescrowley321/identity-model/commit/d683095773c2bb478bee5a3c03c98bb38e9c59d9))

### Testing

- **load**: Make S1 warm-cache proof request-count-independent
  ([#539](https://github.com/jamescrowley321/identity-model/pull/539),
  [`60cfdf4`](https://github.com/jamescrowley321/identity-model/commit/60cfdf4e90cc5964a0240ad3be76e8e9e3d57a4a))


## v3.11.0 (2026-08-18)

### Bug Fixes

- **go**: Narrow spec-fixture guards so non-fixture unit tests run (CONS-1.1)
  ([#538](https://github.com/jamescrowley321/identity-model/pull/538),
  [`6c8f12c`](https://github.com/jamescrowley321/identity-model/commit/6c8f12c58d4fc7c539d84fc549f27519f45fb0cd))

### Documentation

- Consolidation plan — identity-model into py-identity-model
  ([#533](https://github.com/jamescrowley321/identity-model/pull/533),
  [`a10c63a`](https://github.com/jamescrowley321/identity-model/commit/a10c63ab195b553bc424715ca7bf93582579029a))

- Design-of-record for consolidating identity-model into py-identity-model
  ([#533](https://github.com/jamescrowley321/identity-model/pull/533),
  [`a10c63a`](https://github.com/jamescrowley321/identity-model/commit/a10c63ab195b553bc424715ca7bf93582579029a))

- Refine plan — /py|/go|/rust layout, moon orchestrator, tag scheme
  ([#533](https://github.com/jamescrowley321/identity-model/pull/533),
  [`a10c63a`](https://github.com/jamescrowley321/identity-model/commit/a10c63ab195b553bc424715ca7bf93582579029a))

- **go**: Correct imported Go binding README for landed implementation
  ([#538](https://github.com/jamescrowley321/identity-model/pull/538),
  [`6c8f12c`](https://github.com/jamescrowley321/identity-model/commit/6c8f12c58d4fc7c539d84fc549f27519f45fb0cd))

### Features

- **go**: Import Go binding under /go (CONS-1.1)
  ([#538](https://github.com/jamescrowley321/identity-model/pull/538),
  [`6c8f12c`](https://github.com/jamescrowley321/identity-model/commit/6c8f12c58d4fc7c539d84fc549f27519f45fb0cd))


## v3.10.0 (2026-08-14)

### Bug Fixes

- Address delta-review findings in correctness matrix (TH-1.3)
  ([`5fced0d`](https://github.com/jamescrowley321/identity-model/commit/5fced0d7de18b22848c1edf5946d3e1ec53aaf19))

- Address review findings in correctness matrix (TH-1.3)
  ([`fe012df`](https://github.com/jamescrowley321/identity-model/commit/fe012dfb5b1f5d3d797c67ea6397ff48d0a3475e))

- Address review findings in load suite (TH-1.5)
  ([`51e3561`](https://github.com/jamescrowley321/identity-model/commit/51e3561cd6602022fbcccf63d563c34fc2370931))

- Address review findings in RS boot harness (TH-1.2)
  ([`f573ad6`](https://github.com/jamescrowley321/identity-model/commit/f573ad67bca6222e98f38efccbf089020f82359b))

- **cache**: Count cache miss/refresh only on successful upstream fetch
  ([`003724c`](https://github.com/jamescrowley321/identity-model/commit/003724ccf39af04b42ca88739861ea9cb8a05342))

- **harness**: Gate RS-boot suite to node-oidc in the CI matrix (TH-1.2)
  ([`c373ed8`](https://github.com/jamescrowley321/identity-model/commit/c373ed888e3cee1cc77613d58d360982b2ce74b9))

- **token-validation**: Count upstream fetches that FAILED. The
  ([`51e3561`](https://github.com/jamescrowley321/identity-model/commit/51e3561cd6602022fbcccf63d563c34fc2370931))

### Continuous Integration

- **load**: Run CI-short load in PR CI + add nightly soak workflow
  ([`93c5534`](https://github.com/jamescrowley321/identity-model/commit/93c5534a94fe20a8fd005f6e880a66a89766c8f1))

### Documentation

- Add load/soak suite README and CLAUDE.md test command (TH-1.5)
  ([`8115079`](https://github.com/jamescrowley321/identity-model/commit/811507974ce143d035ddcdf723ca4cb7a09e7533))

- Correct CLAUDE.md caching strategy to TTL+LRU cache (T299)
  ([`4a2b33c`](https://github.com/jamescrowley321/identity-model/commit/4a2b33cfb6f37c7cb6e587035a4706a8d0bc8e3a))

- Document Descope multi-tenant harness env vars
  ([`c93b1da`](https://github.com/jamescrowley321/identity-model/commit/c93b1da7029a597e94923a164a1b25b7b6e19a12))

- **performance**: Correct stale lru_cache/cache_info docs to TTL-LRU reality
  ([`54e93f3`](https://github.com/jamescrowley321/identity-model/commit/54e93f34690cf2b83f1276aa0f0cd8f33a3337df))

### Features

- **cache**: Add per-process cache observability counters
  ([`84a2548`](https://github.com/jamescrowley321/identity-model/commit/84a2548cbadb8ce8c79a13bde72d0ce7a736a4fc))

- **harness**: Mock-OP upstream-fetch counters + RS /metrics readout
  ([`9302509`](https://github.com/jamescrowley321/identity-model/commit/930250926e82c0670dc3aba89f903f0ea5db8323))

### Testing

- Cover LoadResult p999 + cache_hit_rate + alg_cost_ratio (TH-1.5)
  ([`6315c79`](https://github.com/jamescrowley321/identity-model/commit/6315c7999ccdb7a6a9faab3d3d5e54c79b551fe0))

- **benchmarks**: Add validate_token warm-path micro-benchmark
  ([`dfaad6f`](https://github.com/jamescrowley321/identity-model/commit/dfaad6f715c6fcdf8e9d144f72c886e3141ee7ed))

- **cache**: Pin kid-miss cooldown in amplification tests to remove wall-clock flake
  ([`e84880d`](https://github.com/jamescrowley321/identity-model/commit/e84880dbcc3a8dd178f9e86d5a2f54bd4c6d12f9))

- **harness**: Add token_source fixture + real-IdP DoD test (TH-1.1)
  ([`bdb0dd6`](https://github.com/jamescrowley321/identity-model/commit/bdb0dd613a3956731e065c8a07b1f0627957c94f))

- **harness**: Add TokenSource minter, mock OP + forged corpus (TH-1.1)
  ([`c506ca4`](https://github.com/jamescrowley321/identity-model/commit/c506ca432269560b84480de2ff983e29d9f09738))

- **harness**: Boot fastapi-identity-model as a real resource server (TH-1.2)
  ([`57b3068`](https://github.com/jamescrowley321/identity-model/commit/57b3068092fd5028fce15d6a740a6f1dbd5ba260))

- **harness**: Close uvicorn stdout pipe in boot_rs teardown
  ([`ae119da`](https://github.com/jamescrowley321/identity-model/commit/ae119da737d0550f5450b2ea36c05a7e2686ca52))

- **harness**: Crash-harden mock OP + real Descope multi-tenant exchange (TH-1.1, #463)
  ([`b689aed`](https://github.com/jamescrowley321/identity-model/commit/b689aedfc4f3ca11ce87fce38211160533faa00b))

- **harness**: Delete descope access-key even on empty-cleartext response (TH-1.1, #463)
  ([`c7f47a1`](https://github.com/jamescrowley321/identity-model/commit/c7f47a1d2a567aaca3f8e2eec787f151471fc313))

- **harness**: Serve mock OP over real HTTP for out-of-proc RS (TH-1.3)
  ([`607d5e0`](https://github.com/jamescrowley321/identity-model/commit/607d5e05be575965befd8905a9d956bb5b2d95fa))

- **harness**: Token correctness assertion matrix through booted RS (TH-1.3)
  ([`cd9f39e`](https://github.com/jamescrowley321/identity-model/commit/cd9f39e3248bfc66a1c4f2b66e2250ef8ca126cf))

- **harness**: Waive equivalent log-string mutants in _refresh_jwks (TH-1.5)
  ([`52eeb54`](https://github.com/jamescrowley321/identity-model/commit/52eeb547b11672371d98f3cfe6f30ebe52359954))

- **load**: Locust scenario framework + pre-minted pool replay (S1-S8 CI-short)
  ([`aa87eb7`](https://github.com/jamescrowley321/identity-model/commit/aa87eb7e6899ece3a8622206ef644d685b114002))

- **security**: Fail-closed tests for aio cache fetch controls (T299)
  ([`43be93b`](https://github.com/jamescrowley321/identity-model/commit/43be93bc942f255d6066bdbc82b941a1beb35c4b))


## v3.9.0 (2026-08-10)

### Features

- **security**: Opt-in multi-tenant issuer pinning via allowed_issuers (R.9)
  ([#512](https://github.com/jamescrowley321/identity-model/pull/512),
  [`428e139`](https://github.com/jamescrowley321/identity-model/commit/428e139303c2119c8713c8cd72c8efc2785ceba5))


## v3.8.7 (2026-08-10)

### Bug Fixes

- **discovery**: Close IP-encoding SSRF bypass + surface off-host escape hatch (F-05/F-06)
  ([#506](https://github.com/jamescrowley321/identity-model/pull/506),
  [`ef812e6`](https://github.com/jamescrowley321/identity-model/commit/ef812e6bb28d6b2a1482fe3b37f8f5939ec8df5b))

### Chores

- Sync uv.lock with 3.8.6
  ([`afd1b46`](https://github.com/jamescrowley321/identity-model/commit/afd1b4678f1fe82973f79b1a198883cf96782bda))


## v3.8.6 (2026-08-10)

### Bug Fixes

- **security**: Reject HS*/none against an asymmetric key with a typed error (F-01)
  ([#507](https://github.com/jamescrowley321/identity-model/pull/507),
  [`3d3b49a`](https://github.com/jamescrowley321/identity-model/commit/3d3b49ae29596126d771d45f08a6c90c161b66f9))


## v3.8.5 (2026-08-09)

### Bug Fixes

- **ci**: Anchor version sed so it can't corrupt the cryptography pin
  ([#505](https://github.com/jamescrowley321/identity-model/pull/505),
  [`ab7f992`](https://github.com/jamescrowley321/identity-model/commit/ab7f992f5bfc04914098f178790972ead8dd96c7))


## v3.8.4 (2026-08-09)

### Bug Fixes

- **ci**: Pin uv to 0.11.29 to unbreak PyPI publish
  ([#504](https://github.com/jamescrowley321/identity-model/pull/504),
  [`e5e3137`](https://github.com/jamescrowley321/identity-model/commit/e5e3137605b03d32687d57c57807b62b10cc1ab2))

### Chores

- Sync uv.lock with 3.8.3
  ([`80c1f4b`](https://github.com/jamescrowley321/identity-model/commit/80c1f4b998cdda50aad19a4fc6e977e3253dfe23))


## v3.8.3 (2026-08-09)

### Bug Fixes

- **discovery**: Reject internal-IP mtls_endpoint_aliases (F-05)
  ([`5d60410`](https://github.com/jamescrowley321/identity-model/commit/5d60410a2bfdccf0f41f9e48acb3bc94c73233c1))

- **discovery**: Validate pushed_authorization_request_endpoint (F-06)
  ([`d9ee46c`](https://github.com/jamescrowley321/identity-model/commit/d9ee46c31ab7b0a3575233b4db10e1b3bcadcf3d))

### Testing

- **integration**: Clear stale cross-run provider cache at session start
  ([#495](https://github.com/jamescrowley321/identity-model/pull/495),
  [`6beb9ad`](https://github.com/jamescrowley321/identity-model/commit/6beb9ad21b9d4b4bda8615bbee7a6d38c501e5c7))

- **integration**: Surface characterization table via CI step summary + artifact
  ([#499](https://github.com/jamescrowley321/identity-model/pull/499),
  [`f89427c`](https://github.com/jamescrowley321/identity-model/commit/f89427c326d51882e5b9f473b93ca29a648be777))

- **integration**: Token characterization harness for F-07 discriminator
  ([#499](https://github.com/jamescrowley321/identity-model/pull/499),
  [`f89427c`](https://github.com/jamescrowley321/identity-model/commit/f89427c326d51882e5b9f473b93ca29a648be777))


## v3.8.2 (2026-08-05)

### Bug Fixes

- **mtls**: Make CertificateBindingError a TokenValidationException subclass
  ([`65f2cc6`](https://github.com/jamescrowley321/identity-model/commit/65f2cc64d7f51bd0feca006abb353f57f8ed5e1e))

### Testing

- **mtls**: Integration proof that cert-binding mismatch fails closed
  ([`71116dd`](https://github.com/jamescrowley321/identity-model/commit/71116dde010c6f7de8b5b48cdbad977fb6e0a1e0))


## v3.8.1 (2026-08-05)

### Bug Fixes

- **deps**: Require cryptography>=50 to patch PYSEC-2026-3552/3553/3554
  ([`7a2c0c7`](https://github.com/jamescrowley321/identity-model/commit/7a2c0c7514214f1f696d4bba71304aa911989edd))

### Continuous Integration

- **prerelease**: Anchor version sed to the project.version line
  ([`3915d42`](https://github.com/jamescrowley321/identity-model/commit/3915d42c2fa715bd0c40a715edc8cb9dd58a2351))


## v3.8.0 (2026-08-02)

### Continuous Integration

- **conformance**: Install cryptography for the test runner
  ([`fc8d8e9`](https://github.com/jamescrowley321/identity-model/commit/fc8d8e90827fefd7222dbdae2f0c82105d8032a1))

### Features

- **conformance**: OIDF RP conformance harness — new profiles + FAPI2/JARM/mTLS
  ([`17650e1`](https://github.com/jamescrowley321/identity-model/commit/17650e1a0da6e681b6be0be08820a445d60fb908))


## v3.7.0 (2026-08-02)

### Bug Fixes

- **jarm**: Harden response parsing per review findings
  ([#218](https://github.com/jamescrowley321/identity-model/pull/218),
  [`91697b8`](https://github.com/jamescrowley321/identity-model/commit/91697b8c812670f7a3d8fe541aee36cea906eca4))

### Documentation

- Document JARM support in feature tables and examples
  ([`8def841`](https://github.com/jamescrowley321/identity-model/commit/8def841d6f03663435cfc29d98e4f34689cf35a5))

- **conformance**: Add repeatable process for adding new profiles
  ([`e70b358`](https://github.com/jamescrowley321/identity-model/commit/e70b3587b76073a8b23ed726152bd31ceb918fab))

### Features

- **jarm**: Add JWT-secured authorization response mode (JARM)
  ([`333b82d`](https://github.com/jamescrowley321/identity-model/commit/333b82d8d7ce388753868741cafb22df8e513716))

- **jarm**: Thread response_mode through the PAR request path
  ([`4e2f9c2`](https://github.com/jamescrowley321/identity-model/commit/4e2f9c2c8a16dc656fa5912b4018cbe7771de204))

### Testing

- **jarm**: Add unit + integration tests for JARM response mode
  ([`7b2bd97`](https://github.com/jamescrowley321/identity-model/commit/7b2bd97ef962d87522ebf4f3fe66cad9f8710fdf))


## v3.6.0 (2026-08-02)

### Bug Fixes

- **mtls**: Address review findings — example, conflict guard, ASCII guard
  ([#215](https://github.com/jamescrowley321/identity-model/pull/215),
  [`545a402`](https://github.com/jamescrowley321/identity-model/commit/545a4027cf42e4a385a7359c190df4dc5afcea18))

- **mtls**: Present client cert on httpx 0.28 + thread mTLS through UserInfo
  ([`528a474`](https://github.com/jamescrowley321/identity-model/commit/528a4745a4c29e2c104c986ef1496522713b3150))

### Documentation

- Document mTLS client auth and cert-bound tokens (RFC 8705)
  ([`8c39748`](https://github.com/jamescrowley321/identity-model/commit/8c39748b09ae3b00b82105837bd0808619bd9216))

### Features

- **mtls**: Add mTLS client auth + certificate-bound token validation (RFC 8705, #215)
  ([`55c2ba0`](https://github.com/jamescrowley321/identity-model/commit/55c2ba09a3e6a220f44a87374913af614448bd06))

### Testing

- **mtls**: Add unit + integration tests for mTLS client auth (RFC 8705, #215)
  ([`4c00748`](https://github.com/jamescrowley321/identity-model/commit/4c0074868bb6cf119190ddacbe026f88f4ccf993))


## v3.5.0 (2026-08-02)

### Bug Fixes

- **auth**: Form-urlencode HTTP Basic client credentials (RFC 6749 §2.3.1)
  ([`ab9e5a5`](https://github.com/jamescrowley321/identity-model/commit/ab9e5a5df9c00f5430b83212784a415ffd25e4f4))

### Features

- **discovery**: Expose pushed_authorization_request_endpoint (RFC 9126 §5)
  ([`21f85e0`](https://github.com/jamescrowley321/identity-model/commit/21f85e0aaa279660a4b7c2c72f400f360efc6363))

- **dpop**: Thread DPoP proofs through PAR + auth-code token requests
  ([`2aabb62`](https://github.com/jamescrowley321/identity-model/commit/2aabb62f8e7f7287e7245001a5a01679747a56c3))

- **dpop**: Thread DPoP proofs through UserInfo resource requests
  ([`e48beba`](https://github.com/jamescrowley321/identity-model/commit/e48bebac34fd10634e4831ff663f9ee7f3ef8e23))


## v3.4.3 (2026-08-02)

### Bug Fixes

- **models**: Guard DeviceAuthorizationResponse repr + redact device_code
  ([#479](https://github.com/jamescrowley321/identity-model/pull/479),
  [`392794a`](https://github.com/jamescrowley321/identity-model/commit/392794ac65e96dbfbd9a13c1f0aaa169bd4f4139))

- **models**: Redact secrets in all token/credential response reprs
  ([#479](https://github.com/jamescrowley321/identity-model/pull/479),
  [`392794a`](https://github.com/jamescrowley321/identity-model/commit/392794ac65e96dbfbd9a13c1f0aaa169bd4f4139))

- **models**: Redact secrets in RefreshTokenResponse/PushedAuthorizationResponse repr
  ([#479](https://github.com/jamescrowley321/identity-model/pull/479),
  [`392794a`](https://github.com/jamescrowley321/identity-model/commit/392794ac65e96dbfbd9a13c1f0aaa169bd4f4139))

- **models**: Redact secrets in response repr (#431)
  ([#479](https://github.com/jamescrowley321/identity-model/pull/479),
  [`392794a`](https://github.com/jamescrowley321/identity-model/commit/392794ac65e96dbfbd9a13c1f0aaa169bd4f4139))

### Testing

- **models**: Assert repr/str redaction for RefreshTokenResponse + PushedAuthorizationResponse
  ([#479](https://github.com/jamescrowley321/identity-model/pull/479),
  [`392794a`](https://github.com/jamescrowley321/identity-model/commit/392794ac65e96dbfbd9a13c1f0aaa169bd4f4139))


## v3.4.2 (2026-07-31)

### Bug Fixes

- **jwks-cache**: Guard write-path reinsert with the structure lock too
  ([#461](https://github.com/jamescrowley321/identity-model/pull/461),
  [`4627094`](https://github.com/jamescrowley321/identity-model/commit/4627094452275516cefa168d71579e48fc5a1db7))

- **jwks-cache**: LRU eviction — refresh recency on read hits
  ([#461](https://github.com/jamescrowley321/identity-model/pull/461),
  [`4627094`](https://github.com/jamescrowley321/identity-model/commit/4627094452275516cefa168d71579e48fc5a1db7))

- **jwks-cache**: Serialize cache clear() under the structure lock too
  ([#461](https://github.com/jamescrowley321/identity-model/pull/461),
  [`4627094`](https://github.com/jamescrowley321/identity-model/commit/4627094452275516cefa168d71579e48fc5a1db7))

- **jwks-cache**: Serialize LRU reorder vs eviction with a process-wide lock
  ([#461](https://github.com/jamescrowley321/identity-model/pull/461),
  [`4627094`](https://github.com/jamescrowley321/identity-model/commit/4627094452275516cefa168d71579e48fc5a1db7))

- **jwks-cache**: Switch JWKS/disco caches to LRU eviction (T236, #397)
  ([#461](https://github.com/jamescrowley321/identity-model/pull/461),
  [`4627094`](https://github.com/jamescrowley321/identity-model/commit/4627094452275516cefa168d71579e48fc5a1db7))

### Testing

- **jwks-cache**: Add end-to-end discovery-cache LRU eviction test
  ([#461](https://github.com/jamescrowley321/identity-model/pull/461),
  [`4627094`](https://github.com/jamescrowley321/identity-model/commit/4627094452275516cefa168d71579e48fc5a1db7))


## v3.4.1 (2026-07-27)

### Bug Fixes

- **conformance**: Surface exc.message instead of str(exc) in logout error
  ([#459](https://github.com/jamescrowley321/identity-model/pull/459),
  [`edce8ca`](https://github.com/jamescrowley321/identity-model/commit/edce8ca3485574efcaed1b2f2b2601404c5043a5))


## v3.4.0 (2026-07-27)

### Bug Fixes

- Address review findings for RFC 9207 issuer validation
  ([#457](https://github.com/jamescrowley321/identity-model/pull/457),
  [`5c2fed7`](https://github.com/jamescrowley321/identity-model/commit/5c2fed70008a9a9c4fbdd25bb38ac3850b54cfb0))

### Documentation

- Surface RFC 9207 issuer identification in README and API nav
  ([#457](https://github.com/jamescrowley321/identity-model/pull/457),
  [`5c2fed7`](https://github.com/jamescrowley321/identity-model/commit/5c2fed70008a9a9c4fbdd25bb38ac3850b54cfb0))

- Surface RFC 9207 issuer validator in API reference
  ([#457](https://github.com/jamescrowley321/identity-model/pull/457),
  [`5c2fed7`](https://github.com/jamescrowley321/identity-model/commit/5c2fed70008a9a9c4fbdd25bb38ac3850b54cfb0))

### Features

- **state-validation**: Add RFC 9207 authorization-response issuer validation
  ([#457](https://github.com/jamescrowley321/identity-model/pull/457),
  [`5c2fed7`](https://github.com/jamescrowley321/identity-model/commit/5c2fed70008a9a9c4fbdd25bb38ac3850b54cfb0))

### Testing

- **state-validation**: Cover RFC 9207 issuer validation + iss discovery field
  ([#457](https://github.com/jamescrowley321/identity-model/pull/457),
  [`5c2fed7`](https://github.com/jamescrowley321/identity-model/commit/5c2fed70008a9a9c4fbdd25bb38ac3850b54cfb0))


## v3.3.0 (2026-07-21)

### Bug Fixes

- Address review findings in live logout/registration tests
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- Address review findings in live logout/registration tests
  ([#453](https://github.com/jamescrowley321/identity-model/pull/453),
  [`3fbd6e3`](https://github.com/jamescrowley321/identity-model/commit/3fbd6e33569e19ac1418454ec2468a5b987d3040))

- Harden Keycloak fixture healthcheck (bash -c + anchored status match)
  ([`60aada0`](https://github.com/jamescrowley321/identity-model/commit/60aada00f744817ca693cba10c854ea5a7157e66))

- Relax over-specified identity assertions in matrix tests
  ([`8330f21`](https://github.com/jamescrowley321/identity-model/commit/8330f21677aeda9ad123fc2d6f33b4cf13e5725e))

- **jwks**: Serialize x5t#S256 with the RFC 7517 member name
  ([`ff3a290`](https://github.com/jamescrowley321/identity-model/commit/ff3a29029cd35b1ccac0284389b634f5116ad55f))

- **keycloak**: Harden login-form parser and identifier handling
  ([`bb0f0cd`](https://github.com/jamescrowley321/identity-model/commit/bb0f0cdf5df350493d43896eb2663851f59ee61d))

- **logout**: Address RP-initiated logout review findings
  ([`4a55e0c`](https://github.com/jamescrowley321/identity-model/commit/4a55e0c8c6901fe0854ec20409a6aedae05d2d71))

- **logout**: Return 400 for malformed logout tokens; snapshot flow context
  ([`337a463`](https://github.com/jamescrowley321/identity-model/commit/337a4639f926005a1a006ae618fde0acf08bf325))

- **registration**: Guard client_secret and truncate error-body echo
  ([`9276901`](https://github.com/jamescrowley321/identity-model/commit/927690148d476d56fd3d40edf89d49b366dd7e87))

### Build System

- **keycloak**: Add keycloak integration tests to make pre-push
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **keycloak**: Add local Keycloak test fixture (docker-compose + realm + README)
  ([`0382826`](https://github.com/jamescrowley321/identity-model/commit/03828266ff6498dd94d4c37069cfe9e89b8130f0))

- **keycloak**: Enable device grant + token exchange; fix test-user password
  ([`4189692`](https://github.com/jamescrowley321/identity-model/commit/41896927990afee034c0ad0b21d354762882dbdd))

- **keycloak**: Grant test-user offline_access role
  ([`545c898`](https://github.com/jamescrowley321/identity-model/commit/545c898ac09bb4cbca0330b838e28fe6685d6971))

### Continuous Integration

- **deps)(deps**: Bump actions/setup-python in the github-actions group
  ([#445](https://github.com/jamescrowley321/identity-model/pull/445),
  [`f68891f`](https://github.com/jamescrowley321/identity-model/commit/f68891f3f31c691558b00bb1220f3cf26bbce138))

- **keycloak**: Add Keycloak integration CI job, pre-push, and docs
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **keycloak**: Add Keycloak integration job mirroring node-oidc
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **release**: Automate fastapi-identity-model releases with scope-routed semantic-release
  ([#444](https://github.com/jamescrowley321/identity-model/pull/444),
  [`52dfcba`](https://github.com/jamescrowley321/identity-model/commit/52dfcba7724798eadb5dc6b2dd4f4516b9f23571))

### Documentation

- **keycloak**: Document Keycloak provider + capability matrix in integration guide
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

### Features

- **integration**: Detect end_session/registration/backchannel caps
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **integration**: Detect end_session/registration/backchannel caps
  ([#453](https://github.com/jamescrowley321/identity-model/pull/453),
  [`3fbd6e3`](https://github.com/jamescrowley321/identity-model/commit/3fbd6e33569e19ac1418454ec2468a5b987d3040))

- **integration**: Wire Keycloak fixture into integration harness
  ([`934c2e6`](https://github.com/jamescrowley321/identity-model/commit/934c2e6fb3186d814b711e83a246bf1e0507ac9f))

- **integration**: Wire Keycloak fixture into integration harness
  ([#447](https://github.com/jamescrowley321/identity-model/pull/447),
  [`1c89c1e`](https://github.com/jamescrowley321/identity-model/commit/1c89c1edc1fb0efec5c475907aa862597fa62a80))

- **logout**: Add backchannel_logout discovery fields + exception
  ([`f4bcc2b`](https://github.com/jamescrowley321/identity-model/commit/f4bcc2b9d9b0ace3372681d0694edd2994d9dad7))

- **logout**: Add build_end_session_url + post-logout state validation
  ([`e044eeb`](https://github.com/jamescrowley321/identity-model/commit/e044eeb59f717dfb59c2091bb4317a06131cb433))

- **logout**: Add end_session_endpoint discovery field
  ([`51c24b3`](https://github.com/jamescrowley321/identity-model/commit/51c24b3289717f4fdb36d3da66a7e5f57d406d49))

- **logout**: Add validate_logout_token (core logic + sync/aio wrappers)
  ([`67fe9e6`](https://github.com/jamescrowley321/identity-model/commit/67fe9e610dae122b5ac057d385acae7a73c0105e))

- **logout**: Conformance harness backchannel-logout receiver + config
  ([`2cdc398`](https://github.com/jamescrowley321/identity-model/commit/2cdc3982dee4665219573744ee85d1cbb18711d8))

- **logout**: Conformance harness RP-initiated logout redirect + callback + config
  ([`4389644`](https://github.com/jamescrowley321/identity-model/commit/4389644fc2482ac40700c4033f785774615d3a00))

- **matrix**: Add logout/registration columns to provider capability matrix
  ([`993e9c2`](https://github.com/jamescrowley321/identity-model/commit/993e9c22fcbcd322afb5308f4070eba7a0fbd41a))

- **registration**: Add dynamic client registration models
  ([`e1ccb91`](https://github.com/jamescrowley321/identity-model/commit/e1ccb91fad0873569c6f93660daec66ffc817598))

- **registration**: Conformance harness dynamic registration endpoint + config
  ([`b57d4f7`](https://github.com/jamescrowley321/identity-model/commit/b57d4f7e4c64fb18f1f1e0115c8cd0eaed5215c4))

- **registration**: Dynamic client registration logic + sync/async APIs
  ([`08068ad`](https://github.com/jamescrowley321/identity-model/commit/08068ad1e85088d1891cb1c69e04a14b24fc3659))

### Testing

- **keycloak**: Gate private_key_jwt to node-oidc; skip KC token-exchange cleanly
  ([`d74fd5e`](https://github.com/jamescrowley321/identity-model/commit/d74fd5ef4dc61295f92df96b4db17e988da27590))

- **keycloak**: Key integration session caches by provider
  ([`7d98170`](https://github.com/jamescrowley321/identity-model/commit/7d981709d02dba42c05fad62ae0d990a907f689f))

- **keycloak**: Live back-channel logout token validation
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **keycloak**: Live back-channel logout token validation
  ([#453](https://github.com/jamescrowley321/identity-model/pull/453),
  [`3fbd6e3`](https://github.com/jamescrowley321/identity-model/commit/3fbd6e33569e19ac1418454ec2468a5b987d3040))

- **keycloak**: Live dynamic client registration CRUD
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **keycloak**: Live dynamic client registration CRUD
  ([#453](https://github.com/jamescrowley321/identity-model/pull/453),
  [`3fbd6e3`](https://github.com/jamescrowley321/identity-model/commit/3fbd6e33569e19ac1418454ec2468a5b987d3040))

- **keycloak**: Live logout + dynamic registration integration tests
  ([#453](https://github.com/jamescrowley321/identity-model/pull/453),
  [`3fbd6e3`](https://github.com/jamescrowley321/identity-model/commit/3fbd6e33569e19ac1418454ec2468a5b987d3040))

- **keycloak**: Live RP-initiated logout end-session round-trip
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **keycloak**: Live RP-initiated logout end-session round-trip
  ([#453](https://github.com/jamescrowley321/identity-model/pull/453),
  [`3fbd6e3`](https://github.com/jamescrowley321/identity-model/commit/3fbd6e33569e19ac1418454ec2468a5b987d3040))

- **keycloak**: Make live logout/registration tests exercise the flow
  ([#454](https://github.com/jamescrowley321/identity-model/pull/454),
  [`36f6e3e`](https://github.com/jamescrowley321/identity-model/commit/36f6e3ecf9944a7d585f31efcaf9937ab3dc1f9b))

- **keycloak**: Make live logout/registration tests exercise the flow
  ([#453](https://github.com/jamescrowley321/identity-model/pull/453),
  [`3fbd6e3`](https://github.com/jamescrowley321/identity-model/commit/3fbd6e33569e19ac1418454ec2468a5b987d3040))

- **keycloak**: Send Secure auth-session cookies over http in auth-code flow
  ([`50eb4ce`](https://github.com/jamescrowley321/identity-model/commit/50eb4cec1737ea31db2d8fb5ffeabfacc1fe4a0c))

- **keycloak**: Support Keycloak login form in auth-code flow helper
  ([`d2684d9`](https://github.com/jamescrowley321/identity-model/commit/d2684d9ee0c10a84eafab56ac0ae89943a44165f))

- **logout**: Unit tests for logout token validation + discovery fields
  ([`c6947b5`](https://github.com/jamescrowley321/identity-model/commit/c6947b51a0c0fe18850643aa7c1b932bb06dfb4b))

- **logout**: Unit tests for RP-initiated logout URL + state (LOGOUT-001/002/003)
  ([`e1dd338`](https://github.com/jamescrowley321/identity-model/commit/e1dd3386b3b1d2fa6bc150174042238f010ff9d9))

- **registration**: Unit tests for dynamic client registration CRUD
  ([`c1f0575`](https://github.com/jamescrowley321/identity-model/commit/c1f05759506bd8cb7ba777cbbe01c82b31ddff9a))


## v3.2.0 (2026-07-06)

### Bug Fixes

- **client-auth**: Redact private_key repr and harden assertion guards
  ([`2dd6420`](https://github.com/jamescrowley321/identity-model/commit/2dd642093d4f6d423d19969529d73db7cf15377b))

- **client-auth**: Route private_key_jwt signing failures through error handlers
  ([`901d4ed`](https://github.com/jamescrowley321/identity-model/commit/901d4ed88184a82fb650a09102130164d67456f1))

### Documentation

- **client-auth**: Add private_key_jwt usage example
  ([`f2acf0c`](https://github.com/jamescrowley321/identity-model/commit/f2acf0c9afdd4f76f84e7ea6585fcdf9065897c4))

### Features

- **client-auth**: Add private_key_jwt (RFC 7523) client authentication
  ([`acbc529`](https://github.com/jamescrowley321/identity-model/commit/acbc529eb248c6acd9bc5dc4e879ef1d79921d17))

### Testing

- **client-auth**: Integration tests for private_key_jwt against node-oidc
  ([`0191f65`](https://github.com/jamescrowley321/identity-model/commit/0191f652715215972243f6163a95272c7f915cea))


## v3.1.1 (2026-06-30)

### Bug Fixes

- **integration**: Exercise real discovery/JWKS fetch instead of fake-primed caches
  ([`0bfe060`](https://github.com/jamescrowley321/identity-model/commit/0bfe060ba4c8fd3222618632159fff26c99980b2))


## v3.1.0 (2026-06-29)

### Bug Fixes

- **conformance**: Download signed plan export, not the certification package
  ([`006e603`](https://github.com/jamescrowley321/identity-model/commit/006e6038d809c1caaabfce04ad4e01c325af9a47))

- **conformance**: Harden RP log path against path injection (CodeQL py/path-injection)
  ([`c1a7e05`](https://github.com/jamescrowley321/identity-model/commit/c1a7e05a0de7699abdf89c373f72c9717c64bcbd))

- **conformance**: Harden submission-artifact gating and log routing
  ([`30a3da2`](https://github.com/jamescrowley321/identity-model/commit/30a3da2f0be16e5b88d2e67952b8963cf9f66599))

- **token-exchange**: Surface raw error body when no standard OAuth error field
  ([`1e50877`](https://github.com/jamescrowley321/identity-model/commit/1e50877b1ba39dd9c52a5923bfba78c28f3f8b5d))

### Documentation

- **certification**: Add OIDC certification guide
  ([`f8e24cc`](https://github.com/jamescrowley321/identity-model/commit/f8e24cc335975fd80a03b5256fda913abc8ffa16))

- **certification**: Correct submission flow — payment code gate, sourced waiver
  ([`50e5c87`](https://github.com/jamescrowley321/identity-model/commit/50e5c87e6ccc47a3ef82ccad7f46e6c523416861))

### Features

- **conformance**: Capture per-test RP client-side logs (clientSideData)
  ([`0b439f5`](https://github.com/jamescrowley321/identity-model/commit/0b439f5afb34f0c98257b9dd2d19d9d7fbfd5bcb))

- **conformance**: Download OIDF certification package for hosted runs
  ([`f3a8bb5`](https://github.com/jamescrowley321/identity-model/commit/f3a8bb543d90359388e6cd5af5a12f89af933484))

### Testing

- **conformance**: Add live hosted plan results as evidence
  ([`ff81387`](https://github.com/jamescrowley321/identity-model/commit/ff8138748df68dabb3c6cbb14aadab3df0b48fbc))

- **conformance**: Refresh hosted evidence from full local run
  ([`d9906dc`](https://github.com/jamescrowley321/identity-model/commit/d9906dcfd3b96fb82bdd656cebf11ab977b81901))

- **integration**: Skip token exchange when provider advertises but rejects grant
  ([`b10618f`](https://github.com/jamescrowley321/identity-model/commit/b10618f3bea05904eaff66c1b87e1caff33a27f2))

- **integration**: Skip token exchange when provider rejects grant as unsupported
  ([`c924385`](https://github.com/jamescrowley321/identity-model/commit/c924385d9dcd58f9c48de589970b6c2aae03a936))


## v3.0.2 (2026-05-23)

### Bug Fixes

- **jwks-cache**: Surface retained cache on empty refresh (#403) (#417)
  ([#417](https://github.com/jamescrowley321/identity-model/pull/417),
  [`bd19d74`](https://github.com/jamescrowley321/identity-model/commit/bd19d741310c040e40b3da1440211460f4ddceee))


## v3.0.1 (2026-05-23)

### Bug Fixes

- **aio**: Per-event-loop async locks (#399)
  ([#399](https://github.com/jamescrowley321/identity-model/pull/399),
  [`94ceddc`](https://github.com/jamescrowley321/identity-model/commit/94ceddcdac559bdbe56bba90d75e0e2d8f461334))

### Testing

- **jwks-cache**: Pin _distinct_lock_per_uri at class level (#398)
  ([#398](https://github.com/jamescrowley321/identity-model/pull/398),
  [`6eb301f`](https://github.com/jamescrowley321/identity-model/commit/6eb301f77178d22b767453c5271d8c164bd7a583))


## v3.0.0 (2026-05-21)

### Bug Fixes

- **jwks-cache**: Convert aio clear_*_cache helpers to async
  ([`06e4236`](https://github.com/jamescrowley321/identity-model/commit/06e4236dd316e4e4f837a757fb3fe3c1fc32793b))

### Breaking Changes

- **jwks-cache**: Callers of ``py_identity_model.aio.token_validation``'s ``clear_discovery_cache``
  and ``clear_jwks_cache`` must now ``await`` them. The sync mirrors in
  ``py_identity_model.sync.token_validation`` are unchanged.


## v2.19.14 (2026-05-21)

### Bug Fixes

- **jwks-cache**: Use monotonic clock and capture request_time inside fetch lock
  ([`d00dcb3`](https://github.com/jamescrowley321/identity-model/commit/d00dcb308861b2e739232f57e22e2166b302ace3))

- **tests**: Backdate cached_at via time.monotonic for stale-entry test
  ([`c724a93`](https://github.com/jamescrowley321/identity-model/commit/c724a932258ba0eb90d1f41f72044c00df440f3d))


## v2.19.13 (2026-05-17)

### Bug Fixes

- **tests**: Unblock CI — Ory 429 in fixture + per-URI lock test flake
  ([`c476753`](https://github.com/jamescrowley321/identity-model/commit/c476753b71acb1d0e2ccdbda694155d7b2929491))


## v2.19.12 (2026-05-17)

### Bug Fixes

- **jwks-cache**: Cap DoS amplification, clamp env config, bound cache size
  ([`d9dfde2`](https://github.com/jamescrowley321/identity-model/commit/d9dfde24852fc88885e04bf7cc461e93f33b8ae9))

- **jwks-cache**: Close second-review findings on cooldown lifecycle
  ([`616f5d7`](https://github.com/jamescrowley321/identity-model/commit/616f5d7c5b6146494d33814bf4bc8201d6c25e78))

- **jwks-cache**: Invalidate stale entry on uncacheable refresh and reject empty keys
  ([`86b5d12`](https://github.com/jamescrowley321/identity-model/commit/86b5d1233c5e747e6ef5034a4ddeac92e0a62b85))

- **jwks-cache**: Respect HTTP cache headers for no-store, no-cache, and failed responses
  ([`e54d503`](https://github.com/jamescrowley321/identity-model/commit/e54d503c227cdee7fe6f0bbed0bc264a5622e88f))

- **jwks-cache**: Use per-URI lock striping so distinct issuers fetch in parallel
  ([`c6cf4d5`](https://github.com/jamescrowley321/identity-model/commit/c6cf4d502ebe836399ac2cccecdd86a61f1497be))

- **token-validation**: Harden kid-miss refresh path with diagnostic, fixed test priming, and
  negative regression
  ([`df9c881`](https://github.com/jamescrowley321/identity-model/commit/df9c88111ce29f19d586cd9bb137729ef8383b3b))

- **token-validation**: Refresh JWKS on cached kid miss
  ([`4f02bfc`](https://github.com/jamescrowley321/identity-model/commit/4f02bfcb2a3ffa5ec5815b3da72b031cf66b14fc))

### Build System

- **conformance**: Wait for app-level readiness in conformance-up
  ([`b901cea`](https://github.com/jamescrowley321/identity-model/commit/b901cea9e1f9d7f0e75c678158cdb7cbbb67406e))

### Testing

- **integration**: Skip caching benchmarks when provider sends no-store/no-cache
  ([`bf22ae6`](https://github.com/jamescrowley321/identity-model/commit/bf22ae650c74fdf0caef96b30bc106a1bbea132a))

- **token-validation**: Pin kid-miss stampede protection
  ([`3dd72d7`](https://github.com/jamescrowley321/identity-model/commit/3dd72d7186e43b4e4098dcb97d5169cc5498d55c))


## v2.19.11 (2026-04-19)

### Bug Fixes

- **security**: Prevent cache stampede on TTL expiry
  ([`58026c4`](https://github.com/jamescrowley321/identity-model/commit/58026c433a6d084c0bd5d4a24f3e32459ecc42bf))

- **security**: Prevent redundant sequential fetches in _refresh_jwks
  ([`0283782`](https://github.com/jamescrowley321/identity-model/commit/028378291f1cfd86ba3d7bd7564791a4d02a778a))

- **security**: Reject JWKS responses with missing Content-Type
  ([`19bc96a`](https://github.com/jamescrowley321/identity-model/commit/19bc96ae0d2fc459b37a498136ba29e5a74d425f))

### Testing

- **security**: Add _refresh_jwks freshness guard coverage
  ([`7a570f1`](https://github.com/jamescrowley321/identity-model/commit/7a570f161acdfa54f2863e23ac6a788d06d4c61b))


## v2.19.10 (2026-04-19)

### Bug Fixes

- **security**: Address review findings for require_https wiring
  ([`dde0341`](https://github.com/jamescrowley321/identity-model/commit/dde03418a24a8ef46a7ace48932e266dc0db3dea))

- **security**: Wire require_https through to DiscoveryPolicy
  ([`372e20e`](https://github.com/jamescrowley321/identity-model/commit/372e20e4aeff3c5dc70556f5d940b5d8e7da0a48))

### Testing

- **security**: Add require_https wiring tests for token validation
  ([`28f2b8a`](https://github.com/jamescrowley321/identity-model/commit/28f2b8ab6d873a91390ca73fc723badf5f2cb946))


## v2.19.9 (2026-04-18)

### Bug Fixes

- Use deepcopy to prevent mutable list field leakage in deprecated function
  ([`84c73f2`](https://github.com/jamescrowley321/identity-model/commit/84c73f2fda42b3c3fe4a6256a64cc2b3c12958d1))

- **security**: Add JWKS max key count limit and KeyError guard
  ([`ba97325`](https://github.com/jamescrowley321/identity-model/commit/ba97325b83695f11e5bcb8f9d5d6afb28acb663a))

- **security**: Address review findings for JWKS key count limit
  ([`a69c477`](https://github.com/jamescrowley321/identity-model/commit/a69c477518d942c12e005c85d44b2e7c6cc1a3aa))

- **security**: Deprecate get_public_key_from_jwk to prevent cached key mutation
  ([`d74be8e`](https://github.com/jamescrowley321/identity-model/commit/d74be8ebd36dfdd456d4faef83161b93a2e59a8e))

- **security**: Log warning on malformed Content-Length header
  ([`4691f06`](https://github.com/jamescrowley321/identity-model/commit/4691f068c5e237af466259474c13530617d5c25b))

### Testing

- **security**: Add key count limit and KeyError guard tests
  ([`312a797`](https://github.com/jamescrowley321/identity-model/commit/312a797d3cc045bc3e0228e6ec1c3c6a8fb59087))

- **security**: Add tests for cached key mutation prevention
  ([`c7fd2c0`](https://github.com/jamescrowley321/identity-model/commit/c7fd2c013389f38240c8c900d0bfa0897fc98a06))


## v2.19.8 (2026-04-13)

### Bug Fixes

- **conformance**: Fix 7 CodeQL alerts in harness — stack traces and sensitive logging
  ([`9f09a55`](https://github.com/jamescrowley321/identity-model/commit/9f09a55e09f5cf1a31e34ee3821b4ddbd8480841))

- **conformance**: Remove token logging and --show-token flag
  ([`4728e4b`](https://github.com/jamescrowley321/identity-model/commit/4728e4b20d152f1fa77f8add8b41f81153ff8798))


## v2.19.7 (2026-04-13)

### Bug Fixes

- **security**: Add JWKS size limit and fix async cleanup lock race
  ([`da859e3`](https://github.com/jamescrowley321/identity-model/commit/da859e3ff2e57fe876939ec909c278a97f11ac75))

- **security**: Enforce key type / algorithm consistency to prevent algorithm confusion
  ([`d02d523`](https://github.com/jamescrowley321/identity-model/commit/d02d52384fa40303017aeb5724c5201e05ef111b))


## v2.19.6 (2026-04-13)

### Bug Fixes

- **security**: Auto-trust discovery URL authority for endpoint validation
  ([`2f173ec`](https://github.com/jamescrowley321/identity-model/commit/2f173ecfe03fd2cf2d769cf7470e7543f92523db))

- **security**: HTTP hardening — disable redirects, enforce HTTPS, validate JWKS Content-Type,
  derive endpoint authority from issuer
  ([`93f7ce5`](https://github.com/jamescrowley321/identity-model/commit/93f7ce5421605d99f46f8e82ec75397339fab32f))

- **security**: Thread discovery_policy through validate_token for endpoint authority control
  ([`95124ca`](https://github.com/jamescrowley321/identity-model/commit/95124ca3383874f24cc72e1942257e73e3e2d4c0))


## v2.19.5 (2026-04-13)

### Bug Fixes

- **jwt**: Block options pass-through from disabling signature verification
  ([`0378f19`](https://github.com/jamescrowley321/identity-model/commit/0378f19be88759a50bb1d750b66605ed6e46de5b))

### Continuous Integration

- Remove pre-push hook from pre-commit config
  ([`8e212b8`](https://github.com/jamescrowley321/identity-model/commit/8e212b83f677d479f956e654f54c05f333a9143e))

### Documentation

- Update CLAUDE.md to reflect pre-push hook removal
  ([`65f82f2`](https://github.com/jamescrowley321/identity-model/commit/65f82f224b50ab2c02dd048ce0ffa6ca7d539e78))


## v2.19.4 (2026-04-13)

### Bug Fixes

- **cache**: Overhaul caching — TTL-based discovery, remove JWT/PyJWK caches
  ([`8d84620`](https://github.com/jamescrowley321/identity-model/commit/8d846204c3528f6ac7243fd57a08a0c69276bedd))

- **conformance**: Update cache clearing to use clear_discovery_cache()
  ([`7042913`](https://github.com/jamescrowley321/identity-model/commit/7042913020c43cb56ba072a7b58438ad48b49434))


## v2.19.3 (2026-04-12)

### Bug Fixes

- **conformance**: Make UserInfo sub mismatch fatal and display claims
  ([`47a86ed`](https://github.com/jamescrowley321/identity-model/commit/47a86edda2d11e779ce74a18a5476b02aae6187a))


## v2.19.2 (2026-04-12)

### Bug Fixes

- **conformance**: Add cert-init service for SSL cert sharing (#343)
  ([#343](https://github.com/jamescrowley321/identity-model/pull/343),
  [`928e9ad`](https://github.com/jamescrowley321/identity-model/commit/928e9ad5b1823939e703b1249e18d855e9c8b97f))

- **conformance**: Add SAN extension and nginx dependency to cert-init (#343)
  ([#343](https://github.com/jamescrowley321/identity-model/pull/343),
  [`5ccc88d`](https://github.com/jamescrowley321/identity-model/commit/5ccc88d14c746d73b4eb5d4af8ca41abe743e486))

- **conformance**: Allow config-rp to continue on known signing-key-rotation timeout (#343)
  ([#343](https://github.com/jamescrowley321/identity-model/pull/343),
  [`dff76bc`](https://github.com/jamescrowley321/identity-model/commit/dff76bc7e5e3e967e091a9a1d079c3f116c4884a))

- **conformance**: Clear discovery and JWKS caches between test modules (#343)
  ([#343](https://github.com/jamescrowley321/identity-model/pull/343),
  [`924e39f`](https://github.com/jamescrowley321/identity-model/commit/924e39fce360fb83f4c5427396e01b461337472e))


## v2.19.1 (2026-04-12)

### Bug Fixes

- **conformance**: Switch token rotation from UI selectors to REST API (#342)
  ([#342](https://github.com/jamescrowley321/identity-model/pull/342),
  [`39ce7d9`](https://github.com/jamescrowley321/identity-model/commit/39ce7d94454f0ce581c4580e4dde5a09bc83882c))

### Chores

- Sync uv.lock with 2.19.0
  ([`52ff89b`](https://github.com/jamescrowley321/identity-model/commit/52ff89b449486f836e87b9c61d7468bc3856d1d5))


## v2.19.0 (2026-04-12)


## v2.18.1 (2026-04-10)

### Bug Fixes

- **infra**: Make sonar_token optional so apply works without it
  ([#318](https://github.com/jamescrowley321/identity-model/pull/318),
  [`c72df52`](https://github.com/jamescrowley321/identity-model/commit/c72df52823d5befbbfeb28dd3c129e2b1da5cccd))

### Continuous Integration

- **deps)(deps**: Bump the github-actions group with 8 updates
  ([#317](https://github.com/jamescrowley321/identity-model/pull/317),
  [`07cccb9`](https://github.com/jamescrowley321/identity-model/commit/07cccb95cdd63459fd68c7da4dd6175df01a0cec))


## v2.18.0 (2026-04-10)

### Features

- **token-validation**: Add JWKS cache TTL with forced refresh on signature failure
  ([#310](https://github.com/jamescrowley321/identity-model/pull/310),
  [`bae53a5`](https://github.com/jamescrowley321/identity-model/commit/bae53a5d7e48672af51f3c487b378ff1f0ed9eee))


## v2.17.4 (2026-04-07)

### Bug Fixes

- **userinfo**: Add sub claim mismatch validation per OIDC Core 5.3.4
  ([`e97555c`](https://github.com/jamescrowley321/identity-model/commit/e97555c00d8a0679d0558a4fd96b6b2dd962e2f0))


## v2.17.3 (2026-04-07)

### Bug Fixes

- **parsers**: Handle missing kid in JWT header per OIDC Core Section 10.1
  ([`fbd6d1e`](https://github.com/jamescrowley321/identity-model/commit/fbd6d1e77e5faf96c8212675dd60ce7775ef184f))


## v2.17.2 (2026-04-05)

### Bug Fixes

- **test**: Extract mutable DEFAULT_OPTIONS to shared fixture and use cache_info.hits
  ([#302](https://github.com/jamescrowley321/identity-model/pull/302),
  [`0ae7a08`](https://github.com/jamescrowley321/identity-model/commit/0ae7a08cacc1470f29e091897cd461ab3260cfea))


## v2.17.1 (2026-03-30)

### Bug Fixes

- **ci**: Add git identity config to uv.lock sync step in release workflow
  ([`5167464`](https://github.com/jamescrowley321/identity-model/commit/51674649062f960f2be795b063330a41aff6991e))


## v2.17.0 (2026-03-30)

### Refactoring

- **test**: Provider-agnostic integration tests with discovery-driven capabilities
  ([#281](https://github.com/jamescrowley321/identity-model/pull/281),
  [`02ff38a`](https://github.com/jamescrowley321/identity-model/commit/02ff38a8d786816b2e6446ba65e932082762f6bf))


## v2.16.0 (2026-03-30)


## v2.15.0 (2026-03-30)


## v2.14.0 (2026-03-30)


## v2.13.0 (2026-03-30)


## v2.12.0 (2026-03-30)


## v2.11.0 (2026-03-30)

### Features

- **par**: Implement Pushed Authorization Requests (RFC 9126)
  ([#230](https://github.com/jamescrowley321/identity-model/pull/230),
  [`aa655ba`](https://github.com/jamescrowley321/identity-model/commit/aa655bae0d1f5230895dcb453903e923bcf1ab79))


## v2.10.0 (2026-03-30)

### Features

- **dpop**: Implement DPoP proof creation and key management (RFC 9449)
  ([#229](https://github.com/jamescrowley321/identity-model/pull/229),
  [`994012e`](https://github.com/jamescrowley321/identity-model/commit/994012ed746bd5e6ee6ef4f59f298ee34f7bb830))


## v2.9.0 (2026-03-30)

### Features

- **refresh**: Implement OAuth 2.0 Refresh Token Grant
  ([#228](https://github.com/jamescrowley321/identity-model/pull/228),
  [`c0eae00`](https://github.com/jamescrowley321/identity-model/commit/c0eae004b9b33e2e2d4ad658d772cdcae4e3fccc))


## v2.8.0 (2026-03-30)


## v2.7.0 (2026-03-30)

### Features

- **introspection**: Implement OAuth 2.0 Token Introspection (RFC 7662)
  ([#226](https://github.com/jamescrowley321/identity-model/pull/226),
  [`6870781`](https://github.com/jamescrowley321/identity-model/commit/6870781318a6163e1e2f8dc1add185ec7eee85d2))


## v2.6.0 (2026-03-30)

### Features

- **auth-code**: Implement Authorization Code Grant with PKCE
  ([#225](https://github.com/jamescrowley321/identity-model/pull/225),
  [`f3ea096`](https://github.com/jamescrowley321/identity-model/commit/f3ea0966930a5408e4d6c581790637f4c49b041d))


## v2.5.0 (2026-03-30)

### Features

- **token-validation**: Add enhanced validation and base request/response classes
  ([#224](https://github.com/jamescrowley321/identity-model/pull/224),
  [`c137b27`](https://github.com/jamescrowley321/identity-model/commit/c137b272852cf8c6c449c9acef0477f44cca74ac))


## v2.4.1 (2026-03-30)

### Bug Fixes

- **ci**: Remove tracked worktree directory breaking CI checkout
  ([`4fbaa7e`](https://github.com/jamescrowley321/identity-model/commit/4fbaa7e68572a9c8feb56cee0518cc58f1cf42c0))


## v2.4.0 (2026-03-30)

### Features

- **http-client**: Add dependency injection support for HTTP client management
  ([#222](https://github.com/jamescrowley321/identity-model/pull/222),
  [`4ad60f2`](https://github.com/jamescrowley321/identity-model/commit/4ad60f2cffbddc149ed307b93fbb427235008dff))


## v2.3.0 (2026-03-30)

### Bug Fixes

- **authorize**: Address code review and security findings
  ([`1976416`](https://github.com/jamescrowley321/identity-model/commit/197641689b20b4b6236cc6c9a66c958397598035))

- **authorize**: Guard against None inputs in callback parsing and state validation
  ([`2e696c5`](https://github.com/jamescrowley321/identity-model/commit/2e696c50d733aef2bfd528470b4c7c61ef8039bc))

- **authorize**: Make state accessible on error responses per RFC 6749
  ([`1a77957`](https://github.com/jamescrowley321/identity-model/commit/1a77957654c8f6241a115e000b13ee500bbc8eba))

- **test**: Make authorization_endpoint HTTPS assertion conditional on require_https
  ([`2cd2801`](https://github.com/jamescrowley321/identity-model/commit/2cd2801c55021e3ad47248d3dddf2c1950f11c79))

### Chores

- Auto-commit before merge (loop primary)
  ([`7e42771`](https://github.com/jamescrowley321/identity-model/commit/7e42771145d9a7781e5a42fce16bcf69781e23b3))

- Exclude __init__.py from SonarCloud duplication analysis
  ([`7886657`](https://github.com/jamescrowley321/identity-model/commit/78866576731b343f917e08aa8d4c375d175224c9))

- **deps**: Automated dependency update
  ([`244735d`](https://github.com/jamescrowley321/identity-model/commit/244735da8b1e988e1cef909ba82c892f61e8831e))

- **deps**: Automated dependency update
  ([`b0ed1fe`](https://github.com/jamescrowley321/identity-model/commit/b0ed1fef76bb3af607dd8fadb393485f68bcd63f))

- **deps**: Automated dependency update
  ([`104cb62`](https://github.com/jamescrowley321/identity-model/commit/104cb62ffcc74e27c05553a80809e525d0d67584))

### Continuous Integration

- Add pull_request trigger to build workflow
  ([`30399f9`](https://github.com/jamescrowley321/identity-model/commit/30399f9225db4d4fb5e68404359c823aaebf0a62))

### Documentation

- **authorize**: Add API docs for callback response and state validation
  ([`41b63b6`](https://github.com/jamescrowley321/identity-model/commit/41b63b6463880cdc61e5bb9f552234bf46582ec5))

- **authorize**: Add authorization callback usage examples
  ([`530cec6`](https://github.com/jamescrowley321/identity-model/commit/530cec6c65ab305d83cae416446ba7b18c9e2bf0))

### Features

- **authorize**: Add AuthorizeCallbackResponse model and parser
  ([`4d8351f`](https://github.com/jamescrowley321/identity-model/commit/4d8351f1024a534ad95963a4e5bbac180312baea))

- **authorize**: Add state parameter validation
  ([`2f4f826`](https://github.com/jamescrowley321/identity-model/commit/2f4f826c5144990ae6c528fef77ab2ff21025d5e))

- **authorize**: Export callback response and state validation API
  ([`6c3ddd9`](https://github.com/jamescrowley321/identity-model/commit/6c3ddd93fcf359eb3b339c67de440e7eb7f94f7f))

- **exceptions**: Add AuthorizeCallbackException
  ([`4804ae2`](https://github.com/jamescrowley321/identity-model/commit/4804ae25c728238f259968b07ac318296faa4f58))

### Refactoring

- **test**: Reduce code duplication in authorize callback tests
  ([`76dfc6c`](https://github.com/jamescrowley321/identity-model/commit/76dfc6c69f35026cd9caa06346fdfa71ad77a819))

### Testing

- Add coverage for review fix findings
  ([`e4a396a`](https://github.com/jamescrowley321/identity-model/commit/e4a396a2bf6193ba340a614a4229aff2e294da3e))

- **authorize**: Add integration tests for callback parsing and state validation
  ([`02a9f94`](https://github.com/jamescrowley321/identity-model/commit/02a9f94b9491bc35780ab46ffcf080c8e18c8c65))

- **authorize**: Add unit tests for callback response and state validation
  ([`1b83e10`](https://github.com/jamescrowley321/identity-model/commit/1b83e10f7e5c2247d34da4c2772a6ebd51484598))


## v2.2.0 (2026-03-14)

### Features

- Add guarded field access on failed response models
  ([#200](https://github.com/jamescrowley321/identity-model/pull/200),
  [`1e2b7ba`](https://github.com/jamescrowley321/identity-model/commit/1e2b7ba3622492ffa0715437decc030e632f3ad8))


## v2.1.5 (2026-03-10)

### Bug Fixes

- Add Terraform and TFLint setup to release workflow
  ([#189](https://github.com/jamescrowley321/identity-model/pull/189),
  [`d76de12`](https://github.com/jamescrowley321/identity-model/commit/d76de12a5cd07473c32394d478f0263be7b660f6))


## v2.1.4 (2026-02-24)

### Bug Fixes

- **hooks**: Remove unnecessary bash -c wrappers from pre-commit config
  ([#183](https://github.com/jamescrowley321/identity-model/pull/183),
  [`e2bab26`](https://github.com/jamescrowley321/identity-model/commit/e2bab26b44a654ea2c77e1d737c4c3a2d8e7686b))


## v2.1.3 (2026-02-24)

### Bug Fixes

- **test**: Warm lru_cache before benchmark to avoid 429 rate limits
  ([#182](https://github.com/jamescrowley321/identity-model/pull/182),
  [`ee6fa2f`](https://github.com/jamescrowley321/identity-model/commit/ee6fa2faadd601b019d70dba0343072c80e982dd))


## v2.1.2 (2026-02-24)

### Bug Fixes

- **docs**: Switch GitHub Pages to Actions deployment and add docs targets
  ([#181](https://github.com/jamescrowley321/identity-model/pull/181),
  [`7ba1135`](https://github.com/jamescrowley321/identity-model/commit/7ba11351bdb926829dad1655e7839bcecff2070a))


## v2.1.1 (2026-02-24)

### Bug Fixes

- **docs**: Resolve MkDocs strict mode build failures
  ([#179](https://github.com/jamescrowley321/identity-model/pull/179),
  [`bec22b4`](https://github.com/jamescrowley321/identity-model/commit/bec22b4dba82b8725578494461b40bc2482c23c5))


## v2.1.0 (2026-02-18)

### Build System

- Consolidate dependabot dependency updates
  ([#175](https://github.com/jamescrowley321/identity-model/pull/175),
  [`e9ae811`](https://github.com/jamescrowley321/identity-model/commit/e9ae81150ee005c68d6de5291b3a02f5a7b7baaa))

### Features

- **userinfo**: Add OpenID Connect UserInfo endpoint support
  ([`9e35dce`](https://github.com/jamescrowley321/identity-model/commit/9e35dce4ead829c2b0676d4c9180714685f24cd2))


## v2.0.0 (2026-01-29)


## v2.0.0-rc.1 (2026-01-17)

### Bug Fixes

- Add retry logic to token client endpoint
  ([`8ec1cc6`](https://github.com/jamescrowley321/identity-model/commit/8ec1cc69e6bc4de45eec7d9276987a87be2c59b3))

- Add thread-safe SSL certificate backward compatibility for httpx
  ([`55b8fe4`](https://github.com/jamescrowley321/identity-model/commit/55b8fe4c4b717046c78052be95f0ba7d0a9f39d6))

- Address high priority issues from PR #108 code review
  ([`15ccf1d`](https://github.com/jamescrowley321/identity-model/commit/15ccf1d75f5ca58c5ef788b353e27c22349ff77c))

- Centralize HTTP default constants and improve content-type handling
  ([`0989b59`](https://github.com/jamescrowley321/identity-model/commit/0989b5985887cb8b3f816634aeb3cd105d1e5869))

- Export to_principal in root __init__.py
  ([`6443dec`](https://github.com/jamescrowley321/identity-model/commit/6443deca1fcb5dad4fc5e9e436c4deb7e079a310))

- Optimize token validation with multi-layer caching
  ([`e42dbb4`](https://github.com/jamescrowley321/identity-model/commit/e42dbb413bc20b81d3ade948798cc72ac614c6eb))

- Reduce code duplication and improve test coverage
  ([`3de5c0a`](https://github.com/jamescrowley321/identity-model/commit/3de5c0a9e755e02cac38613a20f92e6c9acea051))

- Remove private reset functions from public __all__ exports
  ([`a9bf2ef`](https://github.com/jamescrowley321/identity-model/commit/a9bf2efb6b1619373a773e40a7f14de81d175113))

- Sonar quality issues ([#126](https://github.com/jamescrowley321/identity-model/pull/126),
  [`34ab94b`](https://github.com/jamescrowley321/identity-model/commit/34ab94b880cbc6f3a6b581b5cc334ceedae8a7e0))

- Sonarcloud Quality Issues ([#115](https://github.com/jamescrowley321/identity-model/pull/115),
  [`7f74d78`](https://github.com/jamescrowley321/identity-model/commit/7f74d7811324bd1b7d4f765931df5193b1fc779c))

### Chores

- Remove implementation plan before PR merge
  ([`5ea55b4`](https://github.com/jamescrowley321/identity-model/commit/5ea55b4ec5965fd695f52f3f3b0a25007ae4352d))

### Continuous Integration

- Trigger prerelease on PR events with auto-versioning
  ([`bbd1fc7`](https://github.com/jamescrowley321/identity-model/commit/bbd1fc783b2ebc8cca7cc1d9b376c7de5354243c))

- Unify release workflow with workflow_dispatch for prereleases
  ([`735690c`](https://github.com/jamescrowley321/identity-model/commit/735690cf3e715edf391846df34957d06dd535913))

### Documentation

- Add httpx performance note to cached functions
  ([`05d969e`](https://github.com/jamescrowley321/identity-model/commit/05d969e593075b8da617505fc37fba393b35ed97))

- Add Phase 8 architecture improvements to roadmap
  ([`abe7397`](https://github.com/jamescrowley321/identity-model/commit/abe73975850376d2722772550c712c02b10abc9a))

- Complete Phase 5 documentation and examples
  ([`306e99f`](https://github.com/jamescrowley321/identity-model/commit/306e99f5db0275666f1e0d9df639b24a409a8063))

### Features

- Add async support and modular architecture
  ([`55af9f3`](https://github.com/jamescrowley321/identity-model/commit/55af9f37f32c7fccf639cdd463dbd79ad818360c))

- Add retry logic with exponential backoff for rate limiting
  ([`ef667e0`](https://github.com/jamescrowley321/identity-model/commit/ef667e071428bfc336b9e0fdcb8e9ae23566d38a))

- Add SSL certificate backward compatibility and fix Docker examples
  ([`808b16c`](https://github.com/jamescrowley321/identity-model/commit/808b16cc0f160b5d6f11e58f53bde02a146b0ddf))

- Complete async optimizations and add coverage reporting
  ([`155d682`](https://github.com/jamescrowley321/identity-model/commit/155d682adb861f9119a8581f34b6d133d32fa52d))

- Complete async support and add SonarCloud integration
  ([`70f5031`](https://github.com/jamescrowley321/identity-model/commit/70f5031f3a3879741ff4687b26ebc2c9293ff07c))

- Optimize integration tests with session-scoped fixtures
  ([`c01b691`](https://github.com/jamescrowley321/identity-model/commit/c01b69147ef326d343cf7ed2031be83925fafb53))

### Performance Improvements

- Add httpx connection pooling for sync HTTP requests
  ([`54952ee`](https://github.com/jamescrowley321/identity-model/commit/54952eef7cf55edf6870fa193b07721ffa8734ac))

- Add parallel test execution to all test commands
  ([`7496d72`](https://github.com/jamescrowley321/identity-model/commit/7496d7212348cc020a9c1b5cb7445b540c10f425))

- Add public key caching to async token validation
  ([`c34fbd3`](https://github.com/jamescrowley321/identity-model/commit/c34fbd3bcc3dfe6032ddb53a28856dced0d8cc46))

- Add selective parallel test execution to avoid rate limiting
  ([`7b88001`](https://github.com/jamescrowley321/identity-model/commit/7b8800110946b7c819cfad09c722b6e4cfe50b50))

### Refactoring

- Eliminate code duplication with shared response processors
  ([`5c023c6`](https://github.com/jamescrowley321/identity-model/commit/5c023c6a791b405976859ff5215a753df77de9b4))

- Extract common token validation logic to reduce duplication
  ([`b28779b`](https://github.com/jamescrowley321/identity-model/commit/b28779b062b711e03b169934d8e983a07c2c2781))

- Fix Sonar code quality issues
  ([`d52a03f`](https://github.com/jamescrowley321/identity-model/commit/d52a03f09d8b7dc787b2727bae30cd5f8b1d6ee0))

- Reduce code duplication by extracting shared logic
  ([`ea66a42`](https://github.com/jamescrowley321/identity-model/commit/ea66a42fc97d423054ec865ea89ed86068260364))

- Reduce cognitive complexity and eliminate string duplication
  ([`452ea1a`](https://github.com/jamescrowley321/identity-model/commit/452ea1ae9e0212012af24b885e0140ae68c36927))

### Testing

- Add cache validation tests and restore benchmark threshold
  ([`3c5de99`](https://github.com/jamescrowley321/identity-model/commit/3c5de99c987923c1a959bf50574c0a068acc2eb5))

- Add comprehensive coverage for parsers module
  ([`d1645f4`](https://github.com/jamescrowley321/identity-model/commit/d1645f417acbe08f86b9d2509de41b8e96ca87b4))

- Update network error test to handle both error types
  ([`41743e5`](https://github.com/jamescrowley321/identity-model/commit/41743e5b764ba347db3b32a05b77eeaa9023bcb3))


## v1.2.0 (2025-11-08)

### Features

- **Async/Await Support** - Full asynchronous API via `py_identity_model.aio` module
  - Async versions of all client methods (discovery, JWKS, token validation, token client)
  - Async caching with `async-lru` for discovery and JWKS
  - Full backward compatibility maintained (sync API unchanged)
  - Comprehensive async test suite (10 new async tests)
  - Examples for both FastAPI and concurrent operations

- **Modular Architecture** - Clean separation between HTTP layer and business logic
  - Extracted shared business logic to `core/` module
  - Eliminated code duplication between sync/async implementations
  - Major code reduction: sync/jwks.py (390→78 lines), sync/discovery.py (378→246 lines)
  - All 146 tests passing with zero regressions

- **HTTP Client Migration** - Migrated from `requests` to `httpx`
  - Single library supporting both sync and async operations
  - Configurable timeouts (30s default on all HTTP calls)
  - Automatic connection pooling

- Add comprehensive logging and exception handling
  ([#107](https://github.com/jamescrowley321/identity-model/pull/107),
  [`98f88d6`](https://github.com/jamescrowley321/identity-model/commit/98f88d6c9def9f6bff9f7d8625acf258395a2275))

### Documentation

- Consolidate documentation into mkdocs instead of Wiki
  ([#99](https://github.com/jamescrowley321/identity-model/pull/99),
  [`71f5fcb`](https://github.com/jamescrowley321/identity-model/commit/71f5fcb9616c173be26864689bf4e3ba0351c52e))

- Add comprehensive async examples and architecture documentation
- Update roadmap to reflect completed features


## v1.1.1 (2025-10-21)

### Bug Fixes

- **docs**: Remove awesome-pages plugin to fix navigation
  ([`95904d7`](https://github.com/jamescrowley321/identity-model/commit/95904d750959ad8c4151134c8bef3103fc3b3fc3))

### Documentation

- Add CONTRIBUTING.md and fix documentation
  ([#98](https://github.com/jamescrowley321/identity-model/pull/98),
  [`68b266d`](https://github.com/jamescrowley321/identity-model/commit/68b266d4f93b8605a9acdc1a5b8958e6c66a52a3))


## v1.1.0 (2025-10-21)

### Chores

- Updates deps and docs ([#80](https://github.com/jamescrowley321/identity-model/pull/80),
  [`47c4ce2`](https://github.com/jamescrowley321/identity-model/commit/47c4ce2192316a6c1c7b3e2746c9ae22f1d69811))

### Features

- Put in some identity ([#82](https://github.com/jamescrowley321/identity-model/pull/82),
  [`a61cb9b`](https://github.com/jamescrowley321/identity-model/commit/a61cb9b8fbe95671ac9e84677051f3af42601fc7))


## v1.0.0 (2025-05-31)


## v1.0.0-rc.1 (2025-05-31)

### Chores

- Adds release automation
  ([`bd882e3`](https://github.com/jamescrowley321/identity-model/commit/bd882e3473fe4c8d41a01136a0467504da0f187c))

- Adds release automation
  ([`1d0ebad`](https://github.com/jamescrowley321/identity-model/commit/1d0ebadee9a7311577cbef9f8fd66553fa7adb4a))

- Adds release automation
  ([`d2f22cc`](https://github.com/jamescrowley321/identity-model/commit/d2f22cc42905bf0692889f79bad3f107283535ff))

- Fixes makefile
  ([`34096c3`](https://github.com/jamescrowley321/identity-model/commit/34096c36d558d12dd043e14a7fc7f5e7b4d226bc))

- Fixes makefile
  ([`b2ace65`](https://github.com/jamescrowley321/identity-model/commit/b2ace65b9c7f18be41f369a3b2675bbc095f85a4))

- Fixes workflow
  ([`cb2003b`](https://github.com/jamescrowley321/identity-model/commit/cb2003b720e1b9c59ae934a859c55eaaf5743904))

- Fixes workflow
  ([`ce5ed88`](https://github.com/jamescrowley321/identity-model/commit/ce5ed88d4cbd1550116acda3996922b393d80238))

- Fixes workflow
  ([`0e73021`](https://github.com/jamescrowley321/identity-model/commit/0e7302149d314216e532372231a35b3f8a9ab4dd))

- Updates cryptography to latest version
  ([#72](https://github.com/jamescrowley321/identity-model/pull/72),
  [`ea23f0d`](https://github.com/jamescrowley321/identity-model/commit/ea23f0d0d340d454a7f58490cd14a6b46a762a5c))

### Features

- Adds automated versioning
  ([`c4f9846`](https://github.com/jamescrowley321/identity-model/commit/c4f9846a51d3414ab57e1668decd6cf351f6e0b6))

- Adds automated versioning
  ([`05549ab`](https://github.com/jamescrowley321/identity-model/commit/05549abdbc1d8eeb82b41da0778db311782c75ac))

- Cleans up workflow files
  ([`425ed08`](https://github.com/jamescrowley321/identity-model/commit/425ed0840fd1224d87eb84ff708b23dea8499c47))

- Cleans up workflow files
  ([`b612011`](https://github.com/jamescrowley321/identity-model/commit/b61201148de7582d2f2c6b5ed24c067bb9998aed))

- Cleans up workflow files
  ([`f906d8c`](https://github.com/jamescrowley321/identity-model/commit/f906d8c5876408df9e3501d5cde5a891379fa72d))

- Cleans up workflow files
  ([`6febcbe`](https://github.com/jamescrowley321/identity-model/commit/6febcbe53ec61c2b0a7f00f9c3d9cce99ac61b68))

- Cleans up workflow files
  ([`38bff6f`](https://github.com/jamescrowley321/identity-model/commit/38bff6fef5ff58b149604f1e750b825fdff61890))

- Cleans up workflow files
  ([`30451ec`](https://github.com/jamescrowley321/identity-model/commit/30451ec38f691cedce7ad30ecff1aeda4011e3bf))

- Moves from poetry to uv
  ([`33cac19`](https://github.com/jamescrowley321/identity-model/commit/33cac199e25e635dd228cbcf9d34f935ce45582b))

- Moves from poetry to uv
  ([`1d5920e`](https://github.com/jamescrowley321/identity-model/commit/1d5920e14b1a4b5229c8f10909fc375e193510bb))


## v0.11.4 (2024-06-20)

- Initial Release
