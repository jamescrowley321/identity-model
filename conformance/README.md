# OIDC RP Conformance Test Harness

Test infrastructure for running the [OpenID Foundation conformance suite](https://openid.net/certification/testing/) against py-identity-model.

> Adding a *new* profile (not just running an existing one)? Follow the
> repeatable playbook in [`adding-conformance-profiles.md`](adding-conformance-profiles.md).

## Architecture

- **Conformance suite** — OIDF Java server + MongoDB + nginx (TLS termination),
  pinned in `docker-compose.yml` to the release
  `registry.gitlab.com/openid/conformance-suite:release-v5.3.6`
- **RP harness** — Thin FastAPI app using py-identity-model's sync API
- **Package RP harness** (`app_fastapi.py`, port 8889) — drives the real
  `fastapi_identity_model.build_oidc_router` through the same plans, one
  in-process router per test issuer (regression stage, not a certification target)
- **Test runner** — Python script that orchestrates test plans via the suite's REST API

## Quick Start

```bash
# From the repo root:
make conformance-build    # Build containers
make conformance-up       # Start the suite + RP harness
make conformance-down     # Tear down

# Run conformance tests (from the repo root, in the harness's locked env):
make conformance-test
# or one plan at a time:
uv run --frozen --project conformance python conformance/run_tests.py --plan basic-rp

# The harness's own unit tests (conformance/tests):
make conformance-test-harness
```

### Several worktrees at once

The `make` targets run the suite as a compose project named after the checkout
(`im-<path hash>-conformance`) and pass the runner the suite and RP URLs for
this checkout's ports. To run a second worktree beside the first, offset its
host ports:

```bash
make conformance-test IM_PORT_OFFSET=100   # suite on :8543 (mTLS :8544), RP :8988, fastapi RP :8989
make stack-info IM_PORT_OFFSET=100         # print the project names and ports
make conformance-down IM_PORT_OFFSET=100
```

`IM_PORT_OFFSET` defaults to 0 (8443/8444/8888/8889). nginx listens on the same
port inside the compose network, so the suite's `BASE_URL` resolves from both
the host and the RP container. The ports can also be set one by one
(`IM_CONF_SUITE_PORT`, `IM_CONF_MTLS_PORT`, `IM_CONF_RP_PORT`,
`IM_CONF_RP_FASTAPI_PORT`). `conformance-up` exits with an error naming the
owning compose project when one of these ports is published by another
project's container.

## Dependencies

`conformance/` is a uv project with its **own lockfile**, `conformance/uv.lock`.
Every install path uses it with `--frozen`: both Dockerfiles
(`uv sync --frozen --no-dev`), the `conformance.yml` and `conformance-hosted.yml`
workflows, and the `make conformance-*` targets. There is no `requirements.txt`.

- **Runtime** (`[project] dependencies`) — what the RP apps and `run_tests.py`
  import: fastapi, uvicorn, httpx, python-multipart, cryptography, plus floors on
  transitive idna, anyio and certifi that keep fixed advisories fixed.
- **`fastapi-rp` group** — `fastapi-identity-model`, installed only by
  `Dockerfile.fastapi`, so the plain RP image stays free of it.
- **`dev` group** — the harness tests' extras (pytest, respx, PyJWT, playwright)
  and `fastapi-rp`. Installed by `uv run`/`uv sync` by default; the images and
  CI runs of the suite pass `--no-dev`.
- **The code under test** — `py-identity-model` and `fastapi-identity-model` are
  path sources (`../py`, `../py/packages/fastapi-identity-model`), so the
  harness always tests the libraries in this tree, never a PyPI release.

**Why its own lock and not a member of the `py/` workspace.** The Docker build
context is the repo root, and `uv sync --frozen` against a workspace lock needs
every member's `pyproject.toml` present — `py/`, `fastapi-identity-model`, and
both `py/examples/*` apps — so each image would have to copy those just to
install. With its own lock, an image copies `conformance/pyproject.toml` and
`conformance/uv.lock` for the dependency layer, then only the package sources
it actually tests. It also keeps the harness's web-server stack (uvicorn,
python-multipart, playwright) out of the published library's resolution, the
same reason `conformance/tests` is kept out of `py/src/tests`. Dependabot has a
`uv` entry for `/conformance`, and osv-scanner reads `conformance/uv.lock`.

To change a dependency, edit `conformance/pyproject.toml` and run
`uv lock --project conformance`; commit both files.

## SSL Certificate Sharing

The local conformance suite uses a self-signed TLS certificate for `localhost.emobix.co.uk` (port 8443 by default).
A `cert-init` Docker service generates this certificate at compose-up time and shares it with
both the nginx proxy and the RP harness via a named volume.

The RP container sets `SSL_CERT_FILE=/certs/nginx-selfsigned.crt`; httpx (with its default
`trust_env=True`) reads it when the library builds its default client, so that client trusts the self-signed cert when making discovery and JWKS fetches to the
conformance suite.

No certificate files are committed to the repository — they are generated dynamically on each run.

## DNS

The conformance suite uses `localhost.emobix.co.uk` which resolves to `127.0.0.1`. No `/etc/hosts` changes needed.

## Test Plans

| Plan | Config | Description |
|------|--------|-------------|
| `basic-rp` | `configs/basic-rp.json` | Basic RP certification (code flow, client_secret_basic) |
| `config-rp` | `configs/config-rp.json` | Config RP certification (discovery-based config) |
| `config-client-secret-post-rp` | `configs/config-client-secret-post-rp.json` | Config RP, `client_secret_post` |
| `config-private-key-jwt-rp` | `configs/config-private-key-jwt-rp.json` | Config RP, `private_key_jwt` (RFC 7523) |
| `config-tls-client-auth-rp` | `configs/config-tls-client-auth-rp.json` | Config RP, `tls_client_auth` (RFC 8705 §2.1) |
| `config-self-signed-tls-client-auth-rp` | `configs/config-self-signed-tls-client-auth-rp.json` | Config RP, `self_signed_tls_client_auth` (RFC 8705 §2.2) |
| `form-post-basic-rp` | `configs/form-post-basic-rp.json` | Basic RP with `form_post` response mode |
| `refresh-token-rp` | `configs/refresh-token-rp.json` | Refresh Token RP (`oidcc-client-refreshtoken-test-plan`): the refreshed ID Token must keep the original `iss`/`sub`/`aud`, and a present `auth_time` must be the original's (OIDC Core §12.2) |
| `comprehensive-rp` | `configs/comprehensive-rp.json` | Comprehensive RP (`oidcc-client-test-plan`, not certifiable), code flow + `client_secret_basic`: 26 of the 29 modules that apply (see below) |
| `comprehensive-form-post-rp` | `configs/comprehensive-form-post-rp.json` | Comprehensive RP, `form_post` response mode: the `login_required` error response |
| `comprehensive-mtls-rp` | `configs/comprehensive-mtls-rp.json` | Comprehensive RP, `self_signed_tls_client_auth`: the token endpoint in `mtls_endpoint_aliases` |
| `fapi2-rp` | `configs/fapi2-rp.json` | FAPI 2.0 Security Profile RP (PAR + PKCE S256 + private_key_jwt + DPoP + RFC 9207 `iss`) |
| `fapi2-mtls-rp` | `configs/fapi2-mtls-rp.json` | FAPI 2.0 Security Profile RP, mTLS variant (`self_signed_tls_client_auth` + certificate-bound tokens) |
| `fapi2-private-key-jwt-mtls-rp` | `configs/fapi2-private-key-jwt-mtls-rp.json` | FAPI 2.0 Security Profile RP, `private_key_jwt` + certificate-bound tokens |
| `fapi2-mtls-dpop-rp` | `configs/fapi2-mtls-dpop-rp.json` | FAPI 2.0 Security Profile RP, `self_signed_tls_client_auth` + DPoP-bound tokens |
| `fapi2-message-signing-rp` | `configs/fapi2-message-signing-rp.json` | FAPI 2.0 Message Signing RP, `private_key_jwt` + DPoP-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-plain-response-rp` | `configs/fapi2-message-signing-plain-response-rp.json` | FAPI 2.0 Message Signing RP, `private_key_jwt` + DPoP-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-unsigned-rp` | `configs/fapi2-message-signing-unsigned-rp.json` | FAPI 2.0 Message Signing RP, `private_key_jwt` + DPoP-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-private-key-jwt-mtls-rp` | `configs/fapi2-message-signing-private-key-jwt-mtls-rp.json` | FAPI 2.0 Message Signing RP, `private_key_jwt` + certificate-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-private-key-jwt-mtls-plain-response-rp` | `configs/fapi2-message-signing-private-key-jwt-mtls-plain-response-rp.json` | FAPI 2.0 Message Signing RP, `private_key_jwt` + certificate-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-private-key-jwt-mtls-unsigned-rp` | `configs/fapi2-message-signing-private-key-jwt-mtls-unsigned-rp.json` | FAPI 2.0 Message Signing RP, `private_key_jwt` + certificate-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-mtls-dpop-rp` | `configs/fapi2-message-signing-mtls-dpop-rp.json` | FAPI 2.0 Message Signing RP, `self_signed_tls_client_auth` + DPoP-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-mtls-dpop-plain-response-rp` | `configs/fapi2-message-signing-mtls-dpop-plain-response-rp.json` | FAPI 2.0 Message Signing RP, `self_signed_tls_client_auth` + DPoP-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-mtls-dpop-unsigned-rp` | `configs/fapi2-message-signing-mtls-dpop-unsigned-rp.json` | FAPI 2.0 Message Signing RP, `self_signed_tls_client_auth` + DPoP-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-mtls-rp` | `configs/fapi2-message-signing-mtls-rp.json` | FAPI 2.0 Message Signing RP, `self_signed_tls_client_auth` + certificate-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-mtls-plain-response-rp` | `configs/fapi2-message-signing-mtls-plain-response-rp.json` | FAPI 2.0 Message Signing RP, `self_signed_tls_client_auth` + certificate-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-mtls-unsigned-rp` | `configs/fapi2-message-signing-mtls-unsigned-rp.json` | FAPI 2.0 Message Signing RP, `self_signed_tls_client_auth` + certificate-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-rar-rp` | `configs/fapi2-message-signing-rar-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + DPoP-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-rar-plain-response-rp` | `configs/fapi2-message-signing-rar-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + DPoP-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-rar-unsigned-rp` | `configs/fapi2-message-signing-rar-unsigned-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + DPoP-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-rar-unsigned-plain-response-rp` | `configs/fapi2-message-signing-rar-unsigned-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + DPoP-bound tokens: unsigned requests, plain responses |
| `fapi2-message-signing-private-key-jwt-mtls-rar-rp` | `configs/fapi2-message-signing-private-key-jwt-mtls-rar-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + certificate-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-private-key-jwt-mtls-rar-plain-response-rp` | `configs/fapi2-message-signing-private-key-jwt-mtls-rar-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + certificate-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-rp` | `configs/fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + certificate-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-plain-response-rp` | `configs/fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `private_key_jwt` + certificate-bound tokens: unsigned requests, plain responses |
| `fapi2-message-signing-mtls-dpop-rar-rp` | `configs/fapi2-message-signing-mtls-dpop-rar-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + DPoP-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-mtls-dpop-rar-plain-response-rp` | `configs/fapi2-message-signing-mtls-dpop-rar-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + DPoP-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-mtls-dpop-rar-unsigned-rp` | `configs/fapi2-message-signing-mtls-dpop-rar-unsigned-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + DPoP-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-mtls-dpop-rar-unsigned-plain-response-rp` | `configs/fapi2-message-signing-mtls-dpop-rar-unsigned-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + DPoP-bound tokens: unsigned requests, plain responses |
| `fapi2-message-signing-mtls-rar-rp` | `configs/fapi2-message-signing-mtls-rar-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + certificate-bound tokens: signed request objects and JARM responses |
| `fapi2-message-signing-mtls-rar-plain-response-rp` | `configs/fapi2-message-signing-mtls-rar-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + certificate-bound tokens: signed request objects, plain responses |
| `fapi2-message-signing-mtls-rar-unsigned-rp` | `configs/fapi2-message-signing-mtls-rar-unsigned-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + certificate-bound tokens: unsigned requests, JARM responses |
| `fapi2-message-signing-mtls-rar-unsigned-plain-response-rp` | `configs/fapi2-message-signing-mtls-rar-unsigned-plain-response-rp.json` | FAPI 2.0 Message Signing RP with `authorization_details`, `self_signed_tls_client_auth` + certificate-bound tokens: unsigned requests, plain responses |
| `fastapi-basic-rp` | `configs/fastapi-basic-rp.json` | Basic RP regression for the fastapi-identity-model router (`--rp-url http://localhost:8889`) |
| `fastapi-config-rp` | `configs/fastapi-config-rp.json` | Config RP regression for the fastapi-identity-model router |
| `fastapi-form-post-basic-rp` | `configs/fastapi-form-post-basic-rp.json` | Form Post Basic RP regression for the fastapi-identity-model router |
| `dynamic-rp` | `configs/dynamic-rp.json` | Dynamic RP (RFC 7591 registration, `request_uri` request objects). The two WebFinger modules are declared unsupported |
| `rpinitiated-logout-rp` | `configs/rpinitiated-logout-rp.json` | RP-Initiated Logout RP |
| `backchannel-logout-rp` | `configs/backchannel-logout-rp.json` | Back-Channel Logout RP |

CI runs every plan on each pull request and on each push to `release/v5`: the
basic, five config, form-post, refresh-token and three comprehensive plans (`conformance` job), the four FAPI 2.0
Security Profile plans (`conformance-fapi2` job), the 28 FAPI 2.0 Message Signing plans
(`conformance-fapi2-message-signing` job, two legs per client: without and with
`authorization_details`), the dynamic and two logout plans
(`conformance-dynamic-logout` job, locally `make
conformance-test-dynamic-logout`) and the three `fastapi-*` plans
(`conformance-fastapi` job).

### Committed evidence

`conformance/results/<plan>-latest.json` is the last local run of each plan,
committed. It records each module's status and detail. Its `log_url`s and
`suite_url` point at the local suite that produced it
(`https://localhost.emobix.co.uk:8443`, or another port when the run used
`IM_PORT_OFFSET`), which is torn down after the run, so
they cannot be opened. The JSON files in a run's CI artifact carry the same
dead `log_url`s: what a CI artifact holds that can be read on its own is each
module's status and detail, the server and RP logs under `logs/`, and, for the
basic job, the suite's HTML report zip.

Every file has one owner: the job that writes it is the only job that uploads
it. Each job deletes the committed `*-latest.json` files before it runs a plan
(the go/rust harness job deletes its own `<harness>-*` files), so a plan that
never writes its file fails rather than uploading a stale pass, and each upload
step names its files explicitly. A glob would also match the committed files of
other jobs' plans.

| Job (`conformance.yml`) | Artifact | Files |
|---|---|---|
| `conformance` | `conformance-results` | `basic-rp`, `config-rp`, `form-post-basic-rp`, `refresh-token-rp`, `comprehensive-rp`, `comprehensive-form-post-rp`, `comprehensive-mtls-rp`, `config-client-secret-post-rp`, `config-private-key-jwt-rp`, `config-tls-client-auth-rp`, `config-self-signed-tls-client-auth-rp` (`-latest.json` and `-report.zip`) |
| `conformance-fapi2` | `conformance-fapi2-results` | `fapi2-rp`, `fapi2-mtls-rp`, `fapi2-private-key-jwt-mtls-rp`, `fapi2-mtls-dpop-rp` |
| `conformance-fapi2-message-signing (private_key_jwt + dpop)` | `conformance-fapi2-message-signing-results` | `fapi2-message-signing-rp`, `fapi2-message-signing-plain-response-rp`, `fapi2-message-signing-unsigned-rp` |
| `conformance-fapi2-message-signing (private_key_jwt + mtls)` | `conformance-fapi2-message-signing-private-key-jwt-mtls-results` | `fapi2-message-signing-private-key-jwt-mtls-rp`, `fapi2-message-signing-private-key-jwt-mtls-plain-response-rp`, `fapi2-message-signing-private-key-jwt-mtls-unsigned-rp` |
| `conformance-fapi2-message-signing (mtls + dpop)` | `conformance-fapi2-message-signing-mtls-dpop-results` | `fapi2-message-signing-mtls-dpop-rp`, `fapi2-message-signing-mtls-dpop-plain-response-rp`, `fapi2-message-signing-mtls-dpop-unsigned-rp` |
| `conformance-fapi2-message-signing (mtls + mtls)` | `conformance-fapi2-message-signing-mtls-results` | `fapi2-message-signing-mtls-rp`, `fapi2-message-signing-mtls-plain-response-rp`, `fapi2-message-signing-mtls-unsigned-rp` |
| `conformance-fapi2-message-signing (private_key_jwt + dpop, rar)` | `conformance-fapi2-message-signing-rar-results` | `fapi2-message-signing-rar-rp`, `fapi2-message-signing-rar-plain-response-rp`, `fapi2-message-signing-rar-unsigned-rp`, `fapi2-message-signing-rar-unsigned-plain-response-rp` |
| `conformance-fapi2-message-signing (private_key_jwt + mtls, rar)` | `conformance-fapi2-message-signing-private-key-jwt-mtls-rar-results` | `fapi2-message-signing-private-key-jwt-mtls-rar-rp`, `fapi2-message-signing-private-key-jwt-mtls-rar-plain-response-rp`, `fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-rp`, `fapi2-message-signing-private-key-jwt-mtls-rar-unsigned-plain-response-rp` |
| `conformance-fapi2-message-signing (mtls + dpop, rar)` | `conformance-fapi2-message-signing-mtls-dpop-rar-results` | `fapi2-message-signing-mtls-dpop-rar-rp`, `fapi2-message-signing-mtls-dpop-rar-plain-response-rp`, `fapi2-message-signing-mtls-dpop-rar-unsigned-rp`, `fapi2-message-signing-mtls-dpop-rar-unsigned-plain-response-rp` |
| `conformance-fapi2-message-signing (mtls + mtls, rar)` | `conformance-fapi2-message-signing-mtls-rar-results` | `fapi2-message-signing-mtls-rar-rp`, `fapi2-message-signing-mtls-rar-plain-response-rp`, `fapi2-message-signing-mtls-rar-unsigned-rp`, `fapi2-message-signing-mtls-rar-unsigned-plain-response-rp` |
| `conformance-dynamic-logout` | `conformance-dynamic-logout-results` | `dynamic-rp`, `rpinitiated-logout-rp`, `backchannel-logout-rp` |
| `conformance-fastapi` | `conformance-fastapi-results` | `fastapi-basic-rp`, `fastapi-config-rp`, `fastapi-form-post-basic-rp` |
| `conformance-harness (go\|rust)` | `conformance-<harness>-results` | `<harness>-<plan>-latest.json` (not committed) |

`conformance/results/hosted/` belongs to `conformance-hosted.yml`; no job of
the local workflow uploads it.

### Refresh token coverage

`refresh-token-rp` runs `oidcc-client-refreshtoken-test-plan` (code flow,
static client, `client_secret_basic`). The harness exchanges the code,
validates the ID Token, refreshes (RFC 6749 §6), and validates the refreshed
ID Token with `validate_id_token(..., nonce=RefreshNonce(original),
original_claims=<original claims>)` before it calls UserInfo with the
refreshed access token. A rejected refresh means no UserInfo call, which is
what the two negative modules wait for.

| Module | Expect | Reason | Why |
|---|---|---|---|
| `oidcc-client-test-refresh-token` | accept | — | §12.2 continuity holds; UserInfo runs with the refreshed token |
| `oidcc-client-test-refresh-token-invalid-issuer` | reject | `invalid_issuer` | The suite appends `1` to `iss`. The §3.1.3.7 step 2 issuer check rejects it before the §12.2 continuity check runs |
| `oidcc-client-test-refresh-token-invalid-sub` | reject | `invalid_subject` | The suite appends `1` to `sub`; `IdTokenRefreshContinuityError` (`RefreshContinuityClaim.SUB`, §12.2) |

### Comprehensive plan coverage

`oidcc-client-test-plan` holds 39 modules, most of them also in the Basic,
Config and Dynamic plans. 29 apply to `comprehensive-rp`'s variant (static
client, `client_secret_basic`, `response_type=code`, default response mode,
plain request), and it runs 26 of them. The other three need a feature the
library does not have:

- `oidcc-client-test-distributed-claims`: the RP must call the endpoint in
  `_claim_sources` (OIDC Core §5.6.2, OPTIONAL). Tracked in
  [#1401](https://github.com/jamescrowley321/identity-model/issues/1401).
- `oidcc-client-test-discovery-webfinger-acct` and `-url`: WebFinger issuer
  discovery (OIDC Discovery §2, OPTIONAL). Tracked in
  [#1330](https://github.com/jamescrowley321/identity-model/issues/1330).

The ten that do not apply need another response type, response mode, client
registration, request type or client authentication method. The `form_post` and
mTLS ones run in the two plans below.

A plan config may name the modules it runs in a
`modules` list: the runner keeps exactly those, and fails the run when a
listed module is not in the plan for the config's variant. The manifest lists
the same modules.

A config may also set `prompt` (a string: space-delimited OIDC Core §3.1.2.1
values, `none` alone) and `max_age` (a non-negative integer). The RP sends them
on the plain code-flow authorization request and validates the ID Token with
that `max_age`, so the library requires a recent enough `auth_time`
(§3.1.3.7 step 12). A refreshed ID Token is not held to `max_age`: it bounds the
original authentication, and §12.2 lets a refreshed token omit `auth_time`. A
value of the wrong type, either key on a logout plan, or either key on a flow
that cannot carry it (request object, FAPI 2.0) fails the run.

The suite registers the client with one `id_token_signed_response_alg` per
module. For a module that uses HS256, HS384 or HS512, map its name to the
algorithm in `module_id_token_signed_response_alg`. The RP then verifies that
module's ID Token with `client_secret` (`ClientSecretKey`, OIDC Core §3.1.3.7
step 8); every other module keeps the OP's published keys. The secret must be at
least as long as the hash output (256 bits for HS256, RFC 7518 §3.2), so
`comprehensive-rp` sets a longer one than the other plans. A module the plan does
not run, a logout or FAPI 2.0 plan, another algorithm or a shorter secret fails
the run.

The access token goes in the `Authorization` header of the UserInfo request. For
a module that requires it as a form-encoded body parameter, map its name to
`form_body` in `module_userinfo_token_placement`. The RP then sends that module's
UserInfo request with `UserInfoTokenPlacement.FORM_BODY` (RFC 6750 §2.2). A
module the plan does not run or that sends no UserInfo request, a logout or FAPI
2.0 plan, or another value fails the run.

The RP authenticates with the method in the variant's `client_auth_type`; see
[Client authentication coverage](#client-authentication-coverage).

The table lists the modules no certification plan runs, and `userinfo-signed`,
which `dynamic-rp` runs with a registered client. The rest have the same
expectation as in `basic-rp` and `config-rp`.

| Plan | Module | Expect | Reason | Why |
|---|---|---|---|---|
| `comprehensive-rp` | `oidcc-client-test-missing-aud` | reject | `invalid_audience` | The ID Token has no `aud`; OIDC Core §3.1.3.7 step 3 |
| `comprehensive-rp` | `oidcc-client-test-invalid-sig-es256` | reject | `invalid_signature` | ES256 ID Token with a broken signature; §3.1.3.7 step 6 |
| `comprehensive-rp` | `oidcc-client-test-userinfo-bearer-header` | accept | — | UserInfo access token sent as `Authorization: Bearer` (RFC 6750 §2.1), not as a parameter |
| `comprehensive-rp` | `oidcc-client-test-userinfo-bearer-body` | accept | — | UserInfo access token sent as the form-encoded `access_token` of a `POST` (RFC 6750 §2.2), without an `Authorization` header |
| `comprehensive-rp` | `oidcc-client-test-invalid-sig-hs256` | reject | `invalid_signature` | HS256 ID Token with a broken MAC, verified with the client secret; §3.1.3.7 step 8 |
| `comprehensive-rp` | `oidcc-client-test-aggregated-claims` | accept | — | UserInfo carries `_claim_names` and `_claim_sources`, and the RP still accepts its `sub` and other claims. The aggregated JWT is signed with `alg: none`; the RP neither decodes nor accepts it, so this is not evidence of aggregated claims support (§5.6.2) |
| `comprehensive-rp` | `oidcc-client-test-userinfo-signed` | accept | — | RS256-signed UserInfo response, verified with the OP's keys (§5.3.2) |
| `comprehensive-form-post-rp` | `oidcc-client-test-form-post-error` | reject | `login_required` | The RP sends `prompt=none` and `max_age=0` (§3.1.2.1); the OP posts back a `login_required` error (§3.1.2.6) |
| `comprehensive-mtls-rp` | `oidcc-client-test-mtls-endpoint-aliases` | accept | — | Token request sent with the client certificate to `mtls_endpoint_aliases.token_endpoint` (RFC 8705 §5); the plain `token_endpoint` receives no certificate, so the suite refuses a request there |

### Client authentication coverage

The Config plan runs once for each client authentication method the library
implements (`ClientAuthMethod`), with the same six modules and expectations. The
suite checks the client on each token request:

| Plan | Method | The suite checks | Registered client |
|---|---|---|---|
| `config-rp` | `client_secret_basic` | client ID and secret in the `Authorization` header | `client_secret` in the config |
| `config-client-secret-post-rp` | `client_secret_post` | client ID and secret in the form body | `client_secret` in the config |
| `config-private-key-jwt-rp` | `private_key_jwt` | the assertion's signature, type, claims and `jti` reuse (RFC 7523 §3) | `jwks`, which the runner reads from the RP's `/fapi2-jwks` |
| `config-tls-client-auth-rp` | `tls_client_auth` | the certificate's subject DN (RFC 8705 §2.1) | `tls_client_auth_subject_dn` in the config |
| `config-self-signed-tls-client-auth-rp` | `self_signed_tls_client_auth` | the certificate against `x5c` (RFC 8705 §2.2) | `jwks`, which the runner reads from the RP's `/fapi2-mtls-jwks` |

- `client_secret_jwt` is not run: the library does not implement it. `none` is
  not run: the suite checks nothing for it, so a pass would show nothing.
- A client whose method uses no secret is registered without one, and the RP is
  given none.
- Both mTLS plans use the RP's one self-signed certificate. For
  `tls_client_auth` the suite compares only the subject and checks no
  certificate chain, so the plan does not show PKI validation, which is the OP's
  part.
- The RP presents the certificate (`MtlsClientAuth`) on the token request only,
  at the endpoint `resolve_mtls_endpoint` returns. The access token is not
  certificate-bound, so UserInfo is called without the certificate.
- In the Config plan the suite puts the plain `token_endpoint` on its mTLS
  origin and advertises no `mtls_endpoint_aliases`. The library refuses an
  endpoint outside the issuer's origin by default, so for the two mTLS methods
  the RP allows that one origin
  (`DiscoveryPolicy.additional_endpoint_base_addresses`). Every other method
  keeps the default.

### Logout coverage

The suite's logout plans live under `openid/client/logout/plan/`. Two of them
cover what the library implements, and both block CI. `release.yml`'s `release`
job needs this workflow, so they gate every release too:

| Suite plan | Harness plan | Covers |
|---|---|---|
| `oidcc-client-rp-initiated-logout-rp-basic` | `rpinitiated-logout-rp` | `build_end_session_url` and `validate_post_logout_state` (RP-Initiated Logout 1.0 §2, §3): a missing or altered `state` is refused |
| `oidcc-client-back-channel-logout-rp-basic` | `backchannel-logout-rp` | `validate_logout_token` (Back-Channel Logout 1.0 §2.6): an unsigned or wrongly signed token, a wrong `iss`, `aud` or `events`, and a `nonce` are refused |

The other logout plans are not run:

- **Front-Channel Logout and Session Management** (every response type
  variant), and the non-certifiable `oidcc-client-logout-test-plan`
  ("Comprehensive"), which bundles their modules. The library has no
  front-channel logout receiver or session management (`check_session_iframe`)
  support; it only names their metadata fields.
- **The Hybrid and Implicit variants** of the RP-initiated and back-channel
  plans. The harness registers `response_types: ["code"]` only.
- **fastapi-identity-model**. The router's `POST /logout` clears the local
  session and never calls the provider's `end_session_endpoint`, and the
  router has no back-channel receiver, so there is no `fastapi-*` logout plan.

### Dynamic and logout plans on the hosted suite

In these three plans the OP calls the RP **server-to-server**, which the hosted
suite (`certification.openid.net`) cannot do at a runner's `localhost:8888`:

| Plan | What the OP calls on the RP |
| --- | --- |
| `dynamic-rp` | `GET /request-object/{id}`: the plan forces `request_type=request_uri`, so the OP fetches every signed request object (6 modules) |
| `rpinitiated-logout-rp` | `POST /backchannel-logout`: the suite stops the module unless the client registers a back- or front-channel logout URI, and the harness implements back-channel |
| `backchannel-logout-rp` | `POST /backchannel-logout` with a Logout Token (all 8 modules) |

The browser-facing URLs (`redirect_uri`, `post_logout_redirect_uri`) stay on
`localhost:8888`, since `run_tests.py` itself plays the user agent. So a hosted
run needs the harness reachable from the internet at some base URL, given as
`--rp-public-url` (env `CONFORMANCE_RP_PUBLIC_URL`), with the harness started
with `RP_INTERNAL_BASE_URL` set to that same URL. `run_tests.py` then registers
`<url>/backchannel-logout` instead of the docker-network address in the config,
and before it creates the plan checks that `<url>/health` answers and reports
that base as its `op_facing_base_url`. Without a public URL it refuses these
plans on a hosted suite rather than run them to a guaranteed failure.

```bash
RP_INTERNAL_BASE_URL=https://rp.example.org uvicorn app:app --port 8888  # in conformance/
make conformance-test-dynamic-logout HOSTED=1 \
  CONFORMANCE_SERVER=https://www.certification.openid.net/ \
  RP_PUBLIC_URL=https://rp.example.org
```

In CI, `conformance-hosted.yml` runs them only on `workflow_dispatch` with
`dynamic_logout: true` and `rp_public_url` set. A GitHub-hosted runner has no
inbound address, so that URL has to be routed to the runner by something else
(a tunnel started in the job, or a self-hosted runner with public ingress);
the workflow does not set one up.

Expose **only** `GET /health`, `GET /request-object/*` and
`POST /backchannel-logout` through that ingress, and only for the run. The
harness is unauthenticated: `/discover` and `/register` make the runner fetch
any issuer they are given (SSRF), `/register` and `/clear-cache` change the
harness's state, and `/logout` redirects with an `id_token_hint`. Anyone who
could reach them could tamper with a run's results. The URL is also visible in
the dispatch inputs and the run log.

## How a module passes

The suite judges the RP from the OP side: for a negative module it only sees
that the RP stopped. A harness crash looks the same, so `run_tests.py` combines
the suite's verdict with what the harness recorded for the module.

`expected_modules.json` lists, for every plan, each module the plan must contain
and what the RP has to do in it. A plan's entry can instead be the name of
another plan (`"fapi2-message-signing-plain-response-rp": "fapi2-rp"`): the same
modules, outcomes and reasons. A module's entry has:

- `"expect": "accept"` — the harness completed the flow (`/results/{test_id}`
  reports `status: success`).
- `"expect": "reject"` with `"reasons"` — the harness refused the flow
  (`status: error`), and the reason class (the text before the first `:` of
  `error`, such as `id_token_validation` or `state_validation`) is one of the
  listed reasons.
- `"expect": "none"` — the module records no harness verdict (the declared
  unsupported `request-uri-signed-none`, or `dynamic-registration`, which is
  satisfied by registration alone).
- `"allow"` — the SKIPPED or WARNING statuses the module may end in, each with
  the reason it is acceptable.

A module is FAILED when:

- the suite reports FAILED, REVIEW, INTERRUPTED or a timeout, or reports
  FINISHED with no result;
- the suite reports SKIPPED or WARNING and the module does not allowlist it;
- the harness answered with an HTTP 5xx other than its deliberate 502, or could
  not be reached;
- the harness recorded nothing, or recorded an outcome other than the expected
  one;
- the harness recorded a `conflict`: a rejection it could not tie to a flow
  (unknown callback state, failed JARM, unparseable callback) arrived after the
  module's flow had succeeded. Such a rejection never replaces an earlier
  rejection. A logout rejection is the exception: it follows the module's login
  by design, so it does replace the login's success.

The plan fails before running anything when its modules differ from the
manifest (a module missing, unexpected or listed twice). After a suite upgrade,
review the new module list and update the manifest deliberately.

The `fastapi-*` plans run the identical suite plans against the package harness
(`make conformance-test-fastapi`). They are a CI regression shield for the
package — the core library remains the OIDF certification target (#242).

## FAPI 2.0 Security Profile RP

The `fapi2-rp` plan drives the OIDF **`fapi2-security-profile-final`** client
test plan against the harness's FAPI 2.0 flow (#475). It exercises the FAPI 2.0
sender-constrained (DPoP) path end-to-end through the library's public API:

- **PAR** (RFC 9126) — every authorization request is pushed; the front channel
  carries only `client_id` + `request_uri`.
- **PKCE `S256`** — mandatory.
- **`private_key_jwt`** client authentication (RFC 7523) — the RP's ES256 signing
  key. The harness serves the **public** JWKS at `GET /fapi2-jwks`; `run_tests.py`
  fetches it and registers it as the client's `jwks` when creating the plan
  (`token_endpoint_auth_method=private_key_jwt`). The private key never leaves the
  RP.
- **DPoP** (RFC 9449) — a per-flow key binds the PAR, token, and UserInfo
  requests. The token-endpoint proof carries no `ath`; the resource (UserInfo)
  proof does. The RFC 9449 §8 `use_dpop_nonce` challenge is honoured with a
  single retry.
- **RFC 9207 `iss`** — the authorization-response issuer is validated
  (`require=True`) to close the mix-up attack class.
- **PS256 / ES256 only** — enforced by the library's FAPI validators.

### Library seams this profile depends on

The FAPI 2.0 DPoP path required threading DPoP through request execution (the
building blocks previously only *produced* proofs):

- `PushedAuthorizationRequest.dpop_key` / `AuthorizationCodeTokenRequest.dpop_key`
  / `UserInfoRequest.dpop_key` — attach a DPoP proof and honour the nonce retry.
- `DiscoveryDocumentResponse.pushed_authorization_request_endpoint` — discover the
  PAR endpoint (RFC 9126 §5) through the typed model.

### Running

```bash
# Local suite (brings up the OP + RP harness):
python run_tests.py --plan fapi2-rp

# One module only (substring match on the module name):
python run_tests.py --plan fapi2-rp --only-module invalid-alternate-alg

# Hosted suite (evidence run — requires CONFORMANCE_TOKEN):
python run_tests.py --plan fapi2-rp \
  --suite-url https://www.certification.openid.net \
  --export-zip results/hosted/fapi2-rp-export.zip \
  --rp-logs-zip results/hosted/fapi2-rp-rp-logs.zip
```

The conformance workflow runs every FAPI 2.0 plan in full on each pull request,
in the `conformance-fapi2` and `conformance-fapi2-message-signing` jobs.

Variants, as pinned in `configs/`:

| Plan | Suite plan | Variant |
|---|---|---|
| `fapi2-rp` | `fapi2-security-profile-final-client-test-plan` | `client_auth_type=private_key_jwt`, `sender_constrain=dpop`, `authorization_request_type=simple`, `fapi_client_type=oidc`, `fapi_profile=plain_fapi` |
| `fapi2-mtls-rp` | `fapi2-security-profile-final-client-test-plan` | `client_auth_type=mtls`, `sender_constrain=mtls`, `authorization_request_type=simple`, `fapi_client_type=oidc`, `fapi_profile=plain_fapi` |
| `fapi2-private-key-jwt-mtls-rp` | `fapi2-security-profile-final-client-test-plan` | as `fapi2-mtls-rp`, with `client_auth_type=private_key_jwt` |
| `fapi2-mtls-dpop-rp` | `fapi2-security-profile-final-client-test-plan` | as `fapi2-mtls-rp`, with `sender_constrain=dpop` |
| `fapi2-message-signing-rp` | `fapi2-message-signing-final-client-test-plan` | `client_auth_type=private_key_jwt`, `sender_constrain=dpop`, `authorization_request_type=simple`, `fapi_request_method=signed_non_repudiation`, `fapi_client_type=oidc`, `fapi_profile=plain_fapi`, `fapi_response_mode=jarm` |
| `fapi2-message-signing-private-key-jwt-mtls-rp` | `fapi2-message-signing-final-client-test-plan` | as `fapi2-message-signing-rp`, with `sender_constrain=mtls` |
| `fapi2-message-signing-mtls-dpop-rp` | `fapi2-message-signing-final-client-test-plan` | as `fapi2-message-signing-rp`, with `client_auth_type=mtls` |
| `fapi2-message-signing-mtls-rp` | `fapi2-message-signing-final-client-test-plan` | as `fapi2-message-signing-rp`, with `client_auth_type=mtls`, `sender_constrain=mtls` |

Each of the four Message Signing plans has two more, for its two parts alone:

| Plan name ends in | `fapi_request_method` | `fapi_response_mode` |
|---|---|---|
| `-rp` | `signed_non_repudiation` | `jarm` |
| `-plain-response-rp` | `signed_non_repudiation` | `plain_response` |
| `-unsigned-rp` | `unsigned` | `jarm` |

Unsigned with plain responses is the Security Profile, which the first four
plans run.

Each of the four also runs with `authorization_request_type=rar`, where the
request carries `authorization_details` (RFC 9396): put `-rar` before the ending,
as in `fapi2-message-signing-mtls-rar-unsigned-rp`. No Security Profile plan uses
`rar`, so these have a fourth ending, `-unsigned-plain-response-rp`. The runner
names one type for both sides: it goes into the plan's
`resource.authorization_details_types_supported` and to the RP, which sends one
object of that type. The suite refuses a request without `authorization_details`
or with another type. For `plain_fapi`, `rar` is not a separate certification
profile.

The runner takes the client authentication, the sender constraint, the request
type, the request method and the response mode from the variant, so the RP and
the suite cannot be set to different ones. It fails a plan whose variant lacks a
supported value, and one that sets a choice the plan does not use. The first two
decide where the RP presents its certificate:

| Request | The certificate is presented when |
|---|---|
| PAR | `client_auth_type=mtls` |
| Token | `client_auth_type=mtls` or `sender_constrain=mtls` |
| UserInfo and the `accounts` resource | `sender_constrain=mtls` |

A client registers the certificate or the `private_key_jwt` key as its `jwks`. An
mTLS client that signs its requests registers both: the suite verifies the
request object with a key from that set.

The suite does not check which response mode the client asked for, so the RP
does: a flow that asked for JARM refuses a response without the `response` JWT,
and a flow that did not refuses one with it.

| Plans | `sender_constrain=dpop` | `sender_constrain=mtls` |
|---|---|---|
| Plain responses (Security Profile, `-plain-response`) | 23 modules | 21 modules |
| JARM responses | 29 modules | 27 modules |

The DPoP nonce and `DPoP` scheme modules do not apply to certificate-bound
tokens. JARM adds eight modules for the response JWT and drops the two for the
RFC 9207 `iss` parameter.

#### Not tested yet

The suite also certifies these `plain_fapi` and client credentials variants. No
plan here runs them:

| Variant | Tracked in |
|---|---|
| `fapi_client_type=plain_oauth` | #1409 |
| `fapi_profile=fapi_client_credentials_grant` | #1410 |
| `grant_management=enabled` | not tracked: the library does not support Grant Management |

The FAPI 2.0 plans are regression tests; the library holds no FAPI 2.0
certification.

## Profile Test Counts

### Basic RP

The Basic RP certification plan runs a variable number of tests depending on variant
configuration (response type, client auth type, etc.). With the `code` response type and
`client_secret_basic` auth, the plan produces the standard set of tests covering token
validation, key rotation, scope handling, and userinfo.

### Config RP

The Config RP certification plan contains exactly **6 tests**. This is the complete profile
for our variant configuration, as defined by the conformance suite source
([`OIDCCClientConfigTestPlan.java`](https://gitlab.com/openid/conformance-suite/-/blob/release-v5.3.6/src/main/java/net/openid/conformance/openid/client/OIDCCClientConfigTestPlan.java))
and the [OpenID Connect Conformance Profiles v3.0](https://openid.net/wordpress-content/uploads/2018/06/OpenID-Connect-Conformance-Profiles.pdf).

#### Variant configuration

Our `config-rp.json` runs the plan with these variant parameters (see [`configs/config-rp.json`](configs/config-rp.json)):

| Variant parameter | Our value | Effect on test selection |
|---|---|---|
| `client_registration` | `static_client` | Excludes dynamic client registration tests |
| `client_auth_type` | `client_secret_basic` | Standard HTTP Basic auth at the token endpoint |
| `request_type` | `plain_http_request` | Plain authorization requests (not `request_object` / `request_uri`) |
| `response_mode` | `default` | Default response mode for the Config RP profile |

These are the cert-grade variant settings for a Config RP submission — they are the same
values used by other certified RP libraries (see e.g. `erlef/oidcc_conformance`'s submitted
certifications). Changing any of them would narrow or broaden the test set.

#### Test matrix

| Test | Description | Expected Result |
|------|-------------|-----------------|
| `oidcc-client-test-discovery-openid-config` | Fetch and parse discovery document | PASS |
| `oidcc-client-test-discovery-issuer-mismatch` | Detect issuer mismatch in discovery | PASS |
| `oidcc-client-test-discovery-jwks-uri-keys` | Fetch and parse JWKS from discovery | PASS |
| `oidcc-client-test-idtoken-sig-none` | Handle unsigned ID tokens (alg:none) | SKIP (secure default) |
| `oidcc-client-test-signing-key-rotation` | Handle OP signing key rotation | PASS |
| `oidcc-client-test-signing-key-rotation-just-before-signing` | Handle key rotation immediately before signing | PASS |

The SKIP on `oidcc-client-test-idtoken-sig-none` is expected — py-identity-model correctly
rejects unsigned tokens, which is the secure default. The conformance suite auto-skips this
test when the RP does not advertise support for `alg:none`.

#### Tests excluded by this variant

Three additional test classes exist in the suite's `openid/client/config/` directory but
are excluded from our plan because of the `static_client` variant choice and the Config RP
profile's scope:

- **`OIDCCClientTestDynamicRegistration`** — excluded because our variant is
  `client_registration=static_client`. This test requires the RP to dynamically register
  itself with the OP per RFC 7591. It is `@VariantNotApplicable` when `client_registration`
  is `static_client`, so the conformance suite omits it from the plan automatically. This
  test belongs to the **Dynamic RP** profile.
- **`OIDCCClientTestDiscoveryWebfingerAcct`** — excluded because Config RP uses static
  `.well-known/openid-configuration` discovery. WebFinger discovery (RFC 7033) is a
  separate mechanism where the RP discovers the OP from a user-supplied `acct:` URI. It
  is not part of Config RP's scope regardless of variant choice.
- **`OIDCCClientTestDiscoveryWebfingerURL`** — excluded for the same reason as the `Acct`
  variant: WebFinger URL-style discovery is out of scope for Config RP, which tests the
  `.well-known/openid-configuration` discovery path only.

If we wanted to certify WebFinger discovery behavior, it would require a separate
profile and test plan — py-identity-model does not currently implement WebFinger discovery
and it is not in the current certification scope (see [#242](https://github.com/jamescrowley321/identity-model/issues/242)).

## Endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `GET /` | GET | Health check |
| `GET /authorize` | GET | Start auth flow (redirect to OP) |
| `GET /callback` | GET | Handle authorization callback |
| `POST /callback` | POST | Handle form_post callback |
| `GET /results/{test_id}` | GET | Retrieve test flow results |

## Hosted certification token rotation

For cert-grade runs against `https://www.certification.openid.net/` (the hosted
OIDF suite) the runner needs a Bearer token. The token is created by an
interactive browser session against the hosted suite — there is no headless
API to create one because the creation endpoint itself requires an
OIDC-authenticated browser session.

`scripts/rotate_conformance_token.py` automates the non-interactive parts of
that flow: persistent browser profile, token creation via the suite's REST API,
and pushing the resulting value straight into the GitHub repository secret. The
token is never printed and never written to disk, and a repository secret cannot
be read back — so rotating gives CI a fresh token but gives you no local copy.

```bash
# First run — interactive Google/GitLab sign-in in the browser window
uv run conformance/scripts/rotate_conformance_token.py

# Subsequent runs — persistent profile keeps you signed in
uv run conformance/scripts/rotate_conformance_token.py --headless

# Dry run — confirm the login/session works; mints nothing, writes nothing
uv run conformance/scripts/rotate_conformance_token.py --dry-run
```

**Prerequisites:**
- `uv` (PEP 723 inline dependency support)
- Playwright Chromium binary: `uv run --with playwright playwright install chromium`
- `gh` authenticated against the repository, with permission to set Actions secrets

See the script's module docstring for full design notes and flag reference.

## Plan exports vs. the certification package

Two distinct artifacts — don't confuse them:

### Plan export (automated, safe)

A passing run prints a pass/fail summary; `--export-zip PATH` additionally
downloads the suite's **signed plan export** (`GET /api/plan/export/{plan_id}` —
JSON + RSA signature, the format the suite recommends for CI). It's a read-only
evidence/regression artifact: no publish, no freeze.

```bash
# Hosted run that also downloads the signed plan export per profile
make conformance-test HOSTED=1 CONFORMANCE_SERVER=https://www.certification.openid.net/
# -> conformance/results/hosted/<plan>-export.zip
```

`--export-kind` selects `export` (default, JSON+signature) or `exporthtml`
(human-readable). Exports are only downloaded for a **hosted** suite when
**every test passes**; `--export-zip` is ignored (with a warning) for the local
Docker suite. The zips are git-ignored binaries — in CI they're retained via the
`conformance-hosted` workflow's uploaded artifacts
(`gh run download -n conformance-hosted-results`).

### RP client-side logs (`clientSideData`)

OIDF RP certification additionally requires **one log file per test** (named by the
suite test module name), showing the RP's behaviour — in particular that negative
tests are *rejected* ([connect_rp_submission](https://openid.net/certification/connect_rp_submission/)).
The conformance suite only logs the OP side, so the RP harness produces these:

- The harness (`app.py`) routes its own + `py_identity_model` log records to
  `<RP_LOG_DIR>/<profile>/<test_name>.log` for whichever test the runner has
  active, logging explicit `ACCEPTED` / `REJECTED: <reason>` decision lines.
- `run_tests.py --rp-logs-zip PATH` resets that per-profile directory before the
  run and zips it after — one zip per profile, the `clientSideData` you submit.

```bash
make conformance-test HOSTED=1 CONFORMANCE_SERVER=https://www.certification.openid.net/
# -> conformance/results/hosted/<plan>-rp-logs.zip  (one <test_name>.log per test)
```

`RP_LOG_DIR` defaults to `conformance/results/hosted/rp-logs` (an absolute path
derived from the source location, so the harness and the separately-launched
runner agree regardless of working directory); override it for *both* processes
if you change it. The logs are captured regardless of pass/fail — the logs for a
failed test are exactly what you'd want to inspect.

### Submission (manual — the actual OIDF certification)

Submission is **not automated here**. The current OIDF flow is portal-based:
fill the web form at <https://submissions.openid.net/>, upload the test result
zips (`*-export.zip`) + client data (`*-rp-logs.zip`) per profile, and OIDF
generates the Certification of Conformance and emails a **DocuSign** signature
request — there is no PDF template to fill manually.

(The suite's `scripts/conformance.py` also exposes a programmatic
`POST /api/plan/{plan_id}/certificationpackage` taking a *pre-signed* PDF +
`clientSideData`, which **publishes and permanently freezes** the plan. The
portal is the standard route.)

This is the owner-driven step tracked in **#331**. See the full write-up in
[`docs/certification.md`](../docs/certification.md).

`--publish {none,summary,everything}` (default `none`) is independent: it only
controls whether a *run* is listed on the public published-tests list. The
hosted CI workflow exposes the same choice as a `workflow_dispatch` input.
