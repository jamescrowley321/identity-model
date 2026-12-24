# Public API, language-neutral

**Status: SAMPLE, 2026-12-24.** One capability, written so the owner can judge the format
before the others are converted. Nothing reads these files yet.

Each file describes one capability of the public surface without reference to any one
language, following [`api.schema.json`](api.schema.json):

| Part | What it holds |
|---|---|
| `layer` | `protocol` or `flows` ([`../design.md`](../design.md) 4.1) |
| `types` | A JSON Schema for every value the capability takes or returns: fields, which are required, defaults |
| `operations` | Each call: its inputs, what it returns, its steps **in order**, and how each failure arrives |
| `error_kinds` | The one vocabulary of failures, each classed as configuration, security or refusal (`design.md` 4.4) |
| `bindings` | What Python, Go and Rust call each operation and type, and whether the library matches yet |

Four markers extend JSON Schema:

- `x-wire`: callers serialize this value, so the schema is also its stored format and is
  identical in every language. `AuthorizationFlowState` is one.
- `x-opaque`: a language-native object (a key, an HTTP client, a store), described in words.
- `x-guarded`: reading the field on a failed result is an error.
- `x-secret`: never printed or logged.

A required choice is expressed in the schema, not in prose. `ClientBinding` is valid with a
DPoP key only when `if_bearer` is stated, and `if_bearer` is valid only with a DPoP key
(`design.md` 4.10).

## Files

| File | Capability |
|---|---|
| [`authorization-code-flow.json`](authorization-code-flow.json) | Start and complete for the authorization code flow |

## How this relates to `spec/contract/`

[`../contract/`](../contract/README.md) records the Python 5.0 interface as Python signatures
and the status of Go and Rust against it; drift tests in all three languages read it. This
format describes the same surface with typed inputs and outputs and no Python in it. If the
format is approved, the 17 contract files are converted to it one capability at a time, the
drift tests move with them, and `spec/contract/` is removed. Until then `spec/contract/` is
the checked source and this directory is a proposal.
