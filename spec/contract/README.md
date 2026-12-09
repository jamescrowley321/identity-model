# Public Contract Manifest

This directory describes the public interface every identity-model library exposes, one JSON
file per capability. Python, Go and Rust are separate native libraries; the manifest is what
makes them one interface.

## Rules

1. **Python 5.0 sets the shape.** The Python 5.0 public API is the reference: its entry points,
   required inputs, defaults, what a missing or empty input means, and its error kinds. Go and
   Rust express the same contract in their own idiom (functional options in Go, builders in
   Rust), with the same semantics.
2. **The spec sets the semantics.** Where Python 5.0 is weaker than a spec MUST, the manifest
   follows the spec text, and Python is the language marked as diverging until it is fixed.
3. **Inputs a spec MUST depends on are required.** A call that leaves one out, or passes it
   empty, fails with a typed configuration error before any network call. No option turns
   such a check off.

## Files

| File | Capability |
|------|------------|
| [`contract.schema.json`](contract.schema.json) | JSON Schema for every manifest file |
| [`discovery.json`](discovery.json) | OIDC Discovery |
| [`jwks.json`](jwks.json) | JWKS fetch and signing-key selection |
| [`jwt-validation.json`](jwt-validation.json) | JWT (access token) validation |
| [`claims-validators.json`](claims-validators.json) | Injectable claims validators |
| [`id-token-validation.json`](id-token-validation.json) | ID Token validation |
| [`userinfo.json`](userinfo.json) | UserInfo |
| [`client-authentication.json`](client-authentication.json) | Token endpoint client authentication methods |
| [`client-credentials.json`](client-credentials.json) | Client credentials grant |
| [`authorization-code.json`](authorization-code.json) | Authorization code grant with PKCE |
| [`pkce.json`](pkce.json) | PKCE verifier and challenge |
| [`authorization-url.json`](authorization-url.json) | Authorization request URL |
| [`refresh-token.json`](refresh-token.json) | Refresh token grant |
| [`token-exchange.json`](token-exchange.json) | Token exchange |
| [`introspection.json`](introspection.json) | Token introspection |
| [`revocation.json`](revocation.json) | Token revocation |
| [`dpop.json`](dpop.json) | DPoP keys, proofs and proof verification |

A capability is listed when Python 5.0 ships it and Go or Rust implements it, or is expected to
(refresh token and the authorization URL are listed so the missing entry points are on record).

## Format

Each file follows [`contract.schema.json`](contract.schema.json):

```json
{
  "$schema": "./contract.schema.json",
  "capability": "userinfo",
  "title": "UserInfo",
  "spec": [{ "ref": "OIDC Core 1.0 §5.3", "url": "https://openid.net/specs/openid-connect-core-1_0.html#UserInfo" }],
  "vectors": ["spec/vectors/userinfo.json"],
  "python": {
    "entry_points": [
      {
        "sync": "py_identity_model.get_userinfo",
        "aio": "py_identity_model.aio.get_userinfo",
        "signature": "get_userinfo(request: UserInfoRequest, http_client: HTTPClient | None = None) -> UserInfoResponse",
        "failure": "response"
      }
    ]
  },
  "go": { "package": "go/pkg/userinfo", "entry_points": [{ "name": "userinfo.Fetch", "status": "matches" }] },
  "rust": { "package": "rust/src/userinfo", "entry_points": [{ "name": "UserInfoClient::fetch_with_subject", "status": "matches" }] },
  "inputs": [
    {
      "name": "expected_sub",
      "python": "UserInfoRequest.expected_sub (keyword-only, no default)",
      "required": "always",
      "missing": "TypeError at construction; the request cannot be built.",
      "must": true,
      "spec": [{ "ref": "OIDC Core 1.0 §5.3.2" }],
      "go": { "name": "WithSubjectValidation", "status": "diverges", "note": "Optional; omitted skips the check.", "issues": [1137] },
      "rust": { "name": "UserInfoClient::fetch_with_subject", "status": "diverges", "note": "fetch skips the check.", "issues": [1137] }
    }
  ],
  "errors": [],
  "todo": []
}
```

### Fields

- `python.entry_points[]`: the public function, under `py_identity_model` (`sync`) and
  `py_identity_model.aio` (`aio`). `failure` says how failures arrive: `raises` (exceptions) or
  `response` (HTTP and protocol failures are returned on the response's `is_successful`,
  `error` and `error_kind`; configuration errors still raise).
- `inputs[]`: one entry per contract input.
  - `required`: `always`, `conditional` (with a `condition`) or `optional`.
  - `default`: the value an optional input takes when left out.
  - `missing` / `empty`: what leaving the input out, or passing `""` (or an empty list), means.
  - `must`: a spec MUST depends on the input, so rule 3 applies.
  - `spec`: the citations that make the input required or define its meaning.
- `rules[]`: behaviour that belongs to the capability rather than to one input (a key-selection
  rule, a claim rule), with its spec citations and the `spec/vectors` case ids that cover it.
- `errors[]`: the error kinds a caller can tell apart. `kind` is a language-neutral name;
  `python` names the exception type or the `…ErrorKind` member.
- `go` / `rust`: on every entry point, input and error, the language's equivalent `name` and a
  `status`:
  - `matches`: same inputs, defaults, empty-value meaning and error kind.
  - `diverges`: present but different; `note` says how in one line.
  - `missing`: no equivalent; `note` says what is absent.

  `issues` lists the identity-model issues that track a divergence. A divergence without one is
  still recorded; it has no `issues` member.
- `python_status`: on an input, rule or error where Python 5.0 is weaker than the spec text
  (rule 2), the same `status`/`note`/`issues` shape for Python. Absent means Python is the
  contract.
- `go.extra_entry_points` / `rust.extra_entry_points`: public entry points with no Python 5.0
  counterpart (for example a claims-only ID Token check). They are outside the contract; drift
  tests skip them.
- `todo[]`: a contract rule that is not settled yet, with the issue that will settle it.
- `notes[]`: prose that applies to the whole capability.

Each language's failures use its own idiom: Python exceptions and response objects, Go error
structs matched with `errors.Is`/`errors.As`, Rust `IdentityError` variants. An error item
`matches` when a caller can identify that failure from a typed value without reading message
text: an exception class or enum member, an error struct or variant, or a struct field compared
against an exported constant (Go `ClaimValidationError.Claim`, `ProfileError.Reason`). A Rust
`IdentityError` variant that carries only a message string does not match, and neither does a
catch-all type the same entry point also returns for response or transport failures (Go
`*discovery.ParseError`, `*userinfo.RequestError`): a caller can tell those failures apart only by
message text.

## How the manifest is consumed

The manifest is data. These consumers read it:

- **Drift tests.** Each language gets a unit test that loads every manifest file and checks its
  own column against the code: each named entry point exists, each `always` or `must` input is
  required at its entry point (a call without it does not compile, or fails with a typed
  configuration error), and each error kind maps to a typed error. An item marked `matches`
  that the code contradicts fails the test, and so does an item marked `diverges` or `missing`
  that the code now satisfies, so the manifest cannot go stale in either direction. A
  refusal counts only when it is typed (Python `ConfigurationException` or the entry point's
  typed exception, Go an exported error struct or sentinel checked with `errors.As`/`errors.Is`
  that is specific to the refusal or carries a kind field compared against an exported
  constant, Rust a dedicated variant); a refusal with a message-only or untyped error, or with a
  catch-all type shared with response or transport failures, keeps the item a known gap, so it
  can never read `matches`. A
  signature-level gap a compiled language cannot observe at run time (a missing entry point or
  parameter) is held as a static known gap with a reason; it fails as soon as the manifest says
  `matches`, and the story that closes it replaces it with a real probe. The drift tests are
  `py/src/tests/unit/test_contract_drift.py`, `go/internal/contract/drift_test.go` and
  `rust/tests/it/local/contract.rs` (`contract_drift`); they check entry points and inputs, and
  error kinds are not checked yet.
- **Contract vectors.** A new vector category in [`../vectors`](../vectors) for configuration
  errors, one case per `must` input: call the entry point with the input left out or empty and
  expect a typed configuration error with no request sent. Every language runs these against
  its public entry point; a language whose column says `diverges` or `missing` carries the case
  as an expected failure linked to the item's issue. The category is
  [`../vectors/configuration-errors.json`](../vectors/configuration-errors.json) (CFG-001..016).
- **Capability matrix.** [`../capabilities.md`](../capabilities.md) is to be generated from the
  manifest and the runners' expected-failure lists, so the per-language gap list comes from the
  same data the tests enforce.

The schema is the shape check for all three; each consumer validates a file against
[`contract.schema.json`](contract.schema.json) before reading it.
