# Shared Test Infrastructure

A local, multi-provider OIDC stack, run via Docker Compose, that **all**
language suites (Python under `/py`, `/go`, `/rust`) run their
integration tests against — plus cloud provider profiles (Ory, Descope) that
reuse the same test suites. Testing every change against heterogeneous
providers catches provider-specific behavior a single fixture cannot.

| Provider | Where | Issuer | Fixture |
|----------|-------|--------|---------|
| [`node-oidc-provider`](https://github.com/panva/node-oidc-provider) | local compose | `http://localhost:9010` | [`node-oidc-provider/`](node-oidc-provider/) |
| node-oidc-provider over HTTPS, with mTLS and RAR | same container | `https://localhost:9011` | [`tls-provider.js`](node-oidc-provider/tls-provider.js) |
| [Duende IdentityServer](https://duendesoftware.com/products/identityserver) | local compose | `http://localhost:9001` | [`identityserver/`](identityserver/) |
| [Keycloak](https://www.keycloak.org/) | local compose | `http://localhost:8080/realms/py-identity-model` | [`keycloak/`](keycloak/) |
| [Zitadel](https://zitadel.com/) | local compose | `http://localhost:9020` | [`zitadel/`](zitadel/) |
| Ory Network | cloud | per project | CI secrets / ambient `TEST_*` env |
| Descope | cloud | per project | `.env.descope` (repo root) |

> `descope/` in this directory is unrelated **Terraform** (Descope project +
> GitHub CI wiring), not a docker fixture. A separate Duende IdentityServer
> stack under `py/examples/` (ports 5000/5001) serves the packaged examples via
> `make test-examples`; the `identityserver/` fixture here (port 9001) is the
> Go/Rust cross-provider profile.

## Run

```bash
make infra-up      # node-oidc-provider :9010 + IdentityServer :9001 (Go/Rust default pair)
make infra-down    # stop them

# Or start exactly what you need:
docker compose -f infra/docker-compose.yml up -d --build --wait node-oidc-provider
docker compose -f infra/docker-compose.yml up -d --build --wait keycloak
docker compose -f infra/docker-compose.yml up -d --build --wait zitadel-setup   # Zitadel + its provisioner
docker compose -f infra/docker-compose.yml up -d --build --wait   # everything
docker compose -f infra/docker-compose.yml down
```

Each provider is healthy once its `/.well-known/openid-configuration`
responds (Compose `healthcheck`s gate `--wait`, so CI can't race a
half-booted provider; the Keycloak probe additionally waits for the realm
import to finish, and `zitadel-setup` turns healthy only once Zitadel is
provisioned).

> All fixtures share one compose project per checkout, so every fixture-backed `make`
> target's teardown (`test-integration-node-oidc`, `-keycloak`, `-zitadel`, `-go`, `-rust`,
> the `test-harness-*` targets that boot a provider) runs `docker compose down`
> for the whole project —
> including providers you started separately with `make infra-up`. Re-run
> `make infra-up` afterwards if you need them back.

### Several worktrees at once

The `make` targets run the stack as a compose project named after the
checkout (`im-<path hash>-infra`), so a teardown in one worktree never stops
another's providers. Two worktrees can't publish the same host ports, so give
the second one an offset:

```bash
make test-integration-node-oidc IM_PORT_OFFSET=100   # node-oidc on :9110, Keycloak :8180, ...
make test-integration-node-oidc IM_PORT_OFFSET=auto  # offset derived from the checkout path
make stack-info IM_PORT_OFFSET=100                   # print the project names and ports
```

`IM_PORT_OFFSET` defaults to 0 (the ports above). Each port can also be set on
its own (`IM_NODE_OIDC_PORT`, `IM_NODE_OIDC_TLS_PORT`, `IM_IDENTITYSERVER_PORT`,
`IM_KEYCLOAK_PORT`, `IM_ZITADEL_PORT`), and `IM_STACK` or `COMPOSE_PROJECT_NAME` replaces the
project-name stem. The `.env.*` profiles and the spec-vector runners read the
same variables, falling back to the default ports. A target exits with an error
naming the owning compose project when one of its ports is published by another
project's container; it never reuses that container.

## Test selection

All suites read the shared `TEST_*` environment convention:

- **Python** (`/py`, via the repo-root `Makefile`): `make test-integration-node-oidc` /
  `make test-integration-keycloak` source the per-provider profiles
  `.env.node-oidc` / `.env.keycloak` at the repo root.
  `make test-integration-zitadel` copies its profile, `.env.zitadel`, out of
  the `zitadel-setup` container first: Zitadel generates client IDs and
  secrets, so that profile is not committed.
- **Go** (`/go`): with no `TEST_*` env at all, `go test -tags=integration ./...`
  defaults to the node-oidc-provider profile (`:9010`). Source
  `.env.identityserver` (repo root) to run the same suite against
  IdentityServer, or export `TEST_*` for a cloud provider.
- **Rust** (`/rust`): live tests are `#[ignore]`-gated; run
  `cargo test -- --ignored` with `.env.node-oidc` sourced (they skip cleanly
  when `TEST_DISCO_ADDRESS` is unset).

Pre-registered clients: `test-client-credentials`, `test-auth-code`, and
`test-pkce-public` (public, PKCE) are **mirrored** across node-oidc-provider
and IdentityServer so the same `TEST_CLIENT_ID`/`TEST_CLIENT_SECRET` work
against both. `test-opaque` (opaque tokens for introspection/revocation),
`test-userinfo` (auth-code tokens the UserInfo endpoint accepts),
`test-device`, `test-token-exchange`, and `test-private-key-jwt` are
**node-oidc-provider only**. Keycloak registers `py-identity-model-client`,
`test-auth-code`, and `test-pkce-public` in the imported `py-identity-model`
realm. Zitadel is provisioned with `py-identity-model-client` (a service
user), `test-auth-code`, `test-pkce-public`, and `test-device`; see
[`zitadel/README.md`](zitadel/README.md). Custom multi-tenant claims (`dct`, `tenants`) are injected by the
node-oidc fixture; see
[`node-oidc-provider/provider.js`](node-oidc-provider/provider.js).

## HTTPS provider (mTLS and RAR)

The node-oidc-provider container runs a second provider on
`https://localhost:9011`, for clients that need TLS: mutual TLS (RFC 8705) and
FAPI 2.0 clients, which accept only https URLs. It asks for a client
certificate, issues certificate-bound and DPoP-bound tokens, and supports
`authorization_details` (RFC 9396) with the type `payment_initiation`. The
plain HTTP provider and its metadata are not affected.

Its certificates are made when the container starts.
`GET http://localhost:9010/tls-provider` returns what a test client needs, as
JSON: `issuer`, `server_certificate` (trust this one), and `client_certificate`
and `client_key` (the certificate registered for the mTLS clients), all PEM.

| Client | Authentication | Access token |
|---|---|---|
| `test-mtls` | `self_signed_tls_client_auth` | JWT, certificate-bound (client credentials) |
| `test-fapi-certificate-bound` | `private_key_jwt` | opaque, certificate-bound |
| `test-fapi-mtls-dpop` | `self_signed_tls_client_auth` | opaque, DPoP-bound |
| `test-fapi-rar` | `private_key_jwt` | JWT, DPoP-bound, with `authorization_details` |

The `private_key_jwt` clients use the same key as `test-private-key-jwt`. The
UserInfo endpoint accepts the opaque tokens and checks their binding.

## Spec vector routes

node-oidc-provider also serves the canned HTTP vectors in
[`../spec/vectors/`](../spec/vectors/) (copied into the image at build time, so run compose with `--build` after changing them), ahead of
the real OP — see
[`node-oidc-provider/vectors.js`](node-oidc-provider/vectors.js):

- `http://localhost:9010/v/{run}/{capability}/{case_id}/{vector}/{path}` answers
  with `vector.http[path]`, or the n-th entry of `vector.http_sequence[path]`
  for the n-th request (the last response repeats). Both
  `https://server.example.com` and `https://provider.example.com` in a fixture
  become the vector's base URL. `{vector}` is the vector's name (index when
  unnamed); `{run}` must be a **unique token per suite invocation**, using
  `[A-Za-z0-9_.-]`. Use a UUID or random token, including when multiple
  language suites share the container; a vector name alone is not unique.
- `http://localhost:9010/.well-known/oauth-authorization-server/v/{run}/{capability}/{case_id}/{vector}`
  is the RFC 8414 §3.1 metadata location of the issuer
  `http://localhost:9010/v/{run}/{capability}/{case_id}/{vector}`; it answers
  as that vector's `/.well-known/oauth-authorization-server` path.
- `.../_check` returns `{"ok": bool, "diffs": [...]}`, comparing the requests
  received against the vector's `expect_request` and `expect_calls`. It checks
  every recorded request to `expect_request.path` and preserves the records
  and sequence position, so repeated checks return the same result. An expected
  `""` header or form value requires the field to be absent; present-but-empty
  fails. Nonempty form expectations require exactly one matching value, so
  duplicate parameters fail. Request positions are reserved on arrival, so
  concurrent response sequences follow arrival order. Checks fail while any
  request body is pending.
- `.../_requests` returns `{"requests": {path: [{method, headers, form}]}}`
  for runners inspecting generated values such as DPoP proofs. It preserves
  records, counts and sequence positions, and follows the same run capacity
  and inactivity limits as `_check`. Unused, reset or expired runs have no
  recorded requests.
- **POST** `.../_reset` clears this vector's records, fixture errors and
  sequence position. Use it after a completed run to release capacity, or
  before intentionally restarting the vector. GET returns 405.

Request bodies are limited to 16 KiB (413 on overflow), records to 64 requests
per vector run (429), and retained vector runs to 256 (503 for new runs when
full). Existing active runs are preserved. Records expire after 10 minutes of
inactivity; use a fresh run token for a new execution after expiry. `_check`
fails when records are missing, except for explicit zero-call expectations.
Fixture read errors and per-run limit failures also make `_check` fail until
reset, so a negative vector cannot pass because its fixture is broken.
Missing fixtures return 404, other fixture read failures return 500; the error
names the capability, case, vector and fixture path.

The fixture-owned fields are validated against
[`../spec/http-vector.schema.json`](../spec/http-vector.schema.json) before
requests or checks run. Malformed fields return HTTP 500 with their schema
location; they cannot pass a zero-call check. Capability inputs and results
are validated by their language runners.

Run the fixture's Node tests with `make test-infra-vectors` (requires Node 22
or later). CI runs the same target before the node-oidc integration suite.
To build the image outside Compose, supply the spec build context:

```bash
docker build --build-context spec=./spec -t node-oidc-provider infra/node-oidc-provider
```

Everything outside `/v/` is the real provider.
