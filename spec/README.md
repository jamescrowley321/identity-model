# Cross-Language Specification

This directory is the **single source of truth** for what every identity-model library must do. It is language-agnostic: no implementation code lives here.

## Contents

| Path | Purpose |
|------|---------|
| [`capabilities.md`](capabilities.md) | Canonical capability matrix with normative (MUST/SHOULD/MAY) behavior and per-language status |
| [`config.md`](config.md) | Configuration: every setting's name in Python, Go and Rust, its default and valid range, and the cache rules |
| `vectors/*.json` | Machine-readable, language-agnostic test-case definitions (one file per capability) |
| `test-fixtures/` | Shared input data (discovery documents, JWK sets, tokens) referenced by internal spec-vector tests |

## How It's Used

1. A capability is specified in `capabilities.md` with RFC references and normative requirements.
2. Its observable behaviors become test cases in `vectors/<capability>.json`. Each case carries the human contract (`id`, `title`, `given`, `when`, `then`, `references`) and, where expressible, one or more **executable `vectors`** (see below).
3. Each language implements a **thin internal spec-vector runner** that loads these JSON files and executes the vectors against its own implementation — using `test-fixtures/` for static inputs and the shared provider in [`../infra`](../infra) for live integration. It is *thin* because the vectors carry both inputs and expected outcomes; only the mapping of canonical outcomes to that language's API/error types is per-language. Go's runner lives in [`../go/internal/spectest`](../go/internal/spectest).
4. CI gates merges: a language that marks a capability `implemented` in `capabilities.md` MUST pass its spec vectors, and each runner asserts **full coverage** — every case id must be executed, so a language cannot silently skip a case.

## Spec-Vector Test Definition Shape

```json
{
  "capability": "discovery",
  "spec": "OpenID Connect Discovery 1.0",
  "tests": [
    {
      "id": "DISC-003",
      "title": "Detect issuer mismatch",
      "given": "A discovery document whose issuer differs from the requested issuer",
      "when": "Discovery is invoked",
      "then": "An issuer-mismatch error is raised",
      "references": ["§4.3"]
    }
  ]
}
```

Besides `tests`, a capability file may carry `notes` (prose that says how its vectors are read:
input keys, defaults and conventions) and `required_fields` (the members a response MUST carry).
`required_fields` documents the requirement; runners enforce it only through the reject vectors
that omit those members. Each executable vector may carry a `name`, which labels it in runner
output and forms the Python parametrize id (`<id>-<name>`) that known gaps are keyed by.

### Executable vectors

A case becomes machine-checkable by adding `vectors`. Expected outcomes use **canonical, language-neutral** codes — `malformed`, `alg_none`, `unsupported_alg`, `signature`, `key_conversion`, `weak_key`, `claim_validation`, `token_type`, `weak_client_secret` — that each runner maps to its own error type, so the expected result lives in the shared spec rather than in per-language test code. Time-based claims (`exp`/`nbf`/`iat`) are duration strings resolved against `options.now` at run time, so minted tokens stay fresh. `literal_claims` are emitted verbatim, with no duration resolution, and override `claims`, so a vector can carry a non-numeric time claim (JWT-020).

```json
{
  "id": "JWT-005",
  "title": "Reject expired token",
  "given": "...", "when": "...", "then": "...",
  "vectors": [
    {
      "token": { "signing_key": "fixture", "alg": "RS256",
                 "claims": { "iss": "...", "aud": "...", "exp": "-1h", "iat": "-2h" } },
      "options": { "now": "2023-11-14T22:13:20Z" },
      "expect": { "outcome": "reject", "error": "claim_validation", "claim": "exp" }
    }
  ]
}
```

See [`vectors/validation.json`](vectors/validation.json) for the full set.

## Current Coverage

| Capability | Vector file | Fixtures |
|------------|-----------------|----------|
| OIDC Discovery | `vectors/discovery.json` (DISC-001..010) — **executable vectors** | `test-fixtures/discovery/` |
| JWKS | `vectors/jwks.json` (JWKS-001..013) — **executable vectors** | `test-fixtures/jwks/` |
| Validation | `vectors/validation.json` (JWT-001..021) — **executable vectors** | `test-fixtures/validation/` |
| ID Token | `vectors/id-token.json` (IDT-001..019) — **executable vectors** | `test-fixtures/validation/` |
| Revocation | `vectors/revocation.json` (REV-001..005) — **executable vectors** | `test-fixtures/revocation/` |
| UserInfo | `vectors/userinfo.json` (UI-001..007, UI-009) — **executable vectors** | `test-fixtures/userinfo/` |
| Token Introspection | `vectors/introspection.json` (INTR-001..006) — **executable vectors** | `test-fixtures/introspection/` |
| Token Exchange | `vectors/token-exchange.json` (EXCH-001..006) — **executable vectors** | `test-fixtures/token-exchange/` |
| Client Credentials | `vectors/client-credentials.json` (CC-001..006) — **executable vectors** | `test-fixtures/token/` |
| Authorization Code + PKCE | `vectors/authorization-code.json` (ACG-001..005) — **executable vectors** | `test-fixtures/authorization-code/` |
| DPoP | `vectors/dpop.json` (DPOP-001..008) — **executable vectors** | `test-fixtures/dpop/` |
| Configuration errors (contract rule 3) | `vectors/configuration-errors.json` (CFG-001..017) — **executable vectors**, one case per `must` input in [`contract/`](contract/) | — |

These capabilities carry executable vectors and a runner in **every language
that implements them**:

| capability | cases | vectors | Go | Python | Rust |
| --- | --- | --- | --- | --- | --- |
| validation | 14 | 16 | `go/internal/spectest/validation_test.go` | `py/src/tests/unit/test_spec_internal.py` | `rust/tests/it/internal/validation.rs` |
| id-token | 14 | 72 | `go/internal/spectest/idtoken_spec_test.go` | `py/src/tests/unit/test_id_token_internal.py` | `rust/tests/it/internal/id_token.rs` |
| revocation | 5 | 7 | `go/internal/spectest/httpvector_test.go` (adapter: `revocation_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs` |
| userinfo | 7 | 9 | `go/internal/spectest/httpvector_test.go` (adapter: `userinfo_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs` |
| jwks | 12 | 28 | `go/internal/spectest/httpvector_test.go` (adapter: `jwks_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs` |
| discovery | 10 | 16 | `go/internal/spectest/httpvector_test.go` (adapter: `discovery_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs` |
| introspection | 6 | 11 | `go/internal/spectest/httpvector_test.go` (adapter: `introspection_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs` |
| token-exchange | 6 | 14 | `go/internal/spectest/httpvector_test.go` (adapter: `token_exchange_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs` |
| client-credentials | 6 | 8 | `go/internal/spectest/httpvector_test.go` (adapter: `client_credentials_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs` |
| authorization-code | 5 | 6 | `go/internal/spectest/httpvector_test.go` (adapter: `authorization_code_test.go`), `logic_test.go` | `py/src/tests/spec_vectors/test_spec_http_vectors.py`, `py/src/tests/unit/test_spec_logic_vectors.py` | `rust/tests/it/live/spec_http_vectors.rs`, `rust/tests/it/internal/spec_logic_vectors.rs` |
| dpop | 8 | 27 | `go/internal/spectest/httpvector_test.go` (adapter: `dpop_test.go`), `logic_test.go` (operations: `dpop_logic_test.go`) | `py/src/tests/spec_vectors/test_spec_http_vectors.py`, `py/src/tests/unit/test_spec_logic_vectors.py` | — (no Rust DPoP, [#675](https://github.com/jamescrowley321/identity-model/pull/675)) |
| configuration-errors | 17 | 32 | `go/internal/contract/vectors_test.go` | `py/src/tests/unit/test_contract_vectors.py` | `rust/tests/it/local/contract.rs` |

Token vector runners run in their language's ordinary unit suite. HTTP vector
runners need the node-oidc fixture (see [HTTP vectors](#http-vectors)) and run
in that language's node-oidc integration target: Python in
`make test-integration-node-oidc`, Go in `make test-integration-go`, Rust in
`make test-integration-rust`. Each runner fails if any case in the file is not
executed, or runs fewer vectors than the spec carries for it; in a file with an
HTTP adapter, a vector that is neither HTTP nor pure logic (`input.operation`)
fails too.
A case a language does not meet yet is marked in that language's runner as an
expected failure (Python: `xfail(strict=True)`) with a linked issue, so the
suite fails once it starts passing.

### HTTP vectors

Capabilities that call an endpoint use HTTP vectors. Each vector carries:

- `input`: the call's arguments (capability-specific).
- `http`: canned responses keyed by request path: `status`, optional `headers`
  and optional `body_fixture` (relative to `test-fixtures/`). The node-oidc
  fixture serves them under a per-vector base URL
  (`/v/{run}/{capability}/{case_id}/{vector}`) and replaces the literal
  `https://server.example.com` in a fixture with that base URL; see
  [`../infra/README.md`](../infra/README.md#spec-vector-routes).
- `http_sequence` (optional): a list of responses per path; the n-th request to
  the path gets the n-th response and the last one repeats.
- `expect_request`: the request the client must send (`path`, `method`, and
  optional `headers` and `form`). An empty expected header or form value means
  it must be absent.
- `expect_calls` (optional): the exact number of requests per path.
- `expect`: `outcome` `accept` or `reject`; a reject carries the canonical
  `error` code, and optionally the HTTP `status`, the `fields` it names, and the
  OAuth `error_description` and `error_uri`; an
  accept may carry `result` fields compared by exact equality (with
  `https://server.example.com` read as the vector's base URL). A JWKS accept
  carries the resulting `keys`. UserInfo adds `www_authenticate` (the expected
  challenge; absent means the error response must carry no challenge) to a
  reject. UserInfo and introspection accepts may carry `claims` (typed standard
  members) and `custom_claims` (overflow-map entries).

The fixture checks `expect_request` and `expect_calls` itself (`{base}/_check`),
so a runner only calls the client and maps its result to `expect`.

The fixture validates these response and request-assertion fields against
[`http-vector.schema.json`](http-vector.schema.json) before serving a vector,
including checks and resets. Invalid fields return an attributed HTTP 500;
unknown files, cases and vector names return 404. Response sequences must be
nonempty, counts must be nonnegative integers, and one path cannot appear in
both `http` and `http_sequence`. Response and request-assertion objects reject
unknown fields. Capability-specific `input` and `expect` remain the language
runner's responsibility.

Expected nonempty form values require exactly one matching parameter: duplicate
parameters fail even when their first value matches. An expected empty string
continues to mean the field must be absent.

#### Pure-logic vectors

A pure-logic case in an HTTP capability (e.g. PKCE) is a vector with
`input.operation` **and no `http` or `http_sequence`**: `input.operation` names
the function and `expect` carries its outcome. A vector that has `http` or
`http_sequence` is an HTTP vector even when it names an operation.
Each language runs them in-process in its unit suite — Python
`py/src/tests/unit/test_spec_logic_vectors.py`, Go
`go/internal/spectest/logic_test.go`, Rust `rust/tests/it/internal/spec_logic_vectors.rs`
— and fails on an operation it has no runner for. A language skips a
capability it does not implement by name (Rust: `dpop`, #675) rather than
failing.
