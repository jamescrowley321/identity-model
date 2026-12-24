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

## Examples

[`examples/`](examples/) holds worked examples, one file each, following
[`examples.schema.json`](examples.schema.json): the calls a caller makes, with real-looking
inputs, what the server does, and what each call returns or raises. A value shown as
`"<...>"` stands for an opaque object such as a key. Every example's inputs and returned
values were validated against the types in the capability's file on 2026-12-24, and each
raised kind was checked against the step it names.

| File | Case | Outcome of the last call |
|---|---|---|
| [`01-public-client-success.json`](examples/authorization-code-flow/01-public-client-success.json) | A public client with no secret and no key signs a user in. | returned, success |
| [`02-private-key-jwt-dpop-par-success.json`](examples/authorization-code-flow/02-private-key-jwt-dpop-par-success.json) | A confidential client authenticates with private_key_jwt, pushes the request, and gets a DPoP-bound token. | returned, success |
| [`03-private-key-jwt-with-certificate-bound-tokens.json`](examples/authorization-code-flow/03-private-key-jwt-with-certificate-bound-tokens.json) | private_key_jwt for authentication with tokens bound to a client certificate: the combination identity-model#1083 asks for, which today's API cannot express. | returned, success |
| [`04-error-callback-with-wrong-state.json`](examples/authorization-code-flow/04-error-callback-with-wrong-state.json) | An attacker sends the user to the callback with error=access_denied and a state that is not the stored one. | raised, `state_mismatch` |
| [`05-error-callback-from-the-right-server.json`](examples/authorization-code-flow/05-error-callback-from-the-right-server.json) | The user declines consent. The callback carries the right state and iss, and an error. | returned, `authorization_error` |
| [`06-callback-without-iss-from-a-server-that-sends-it.json`](examples/authorization-code-flow/06-callback-without-iss-from-a-server-that-sends-it.json) | The server's metadata said it sends iss. The callback has none. | raised, `issuer_missing` |
| [`07-callback-with-iss-of-another-server.json`](examples/authorization-code-flow/07-callback-with-iss-of-another-server.json) | A mix-up attack: the callback names a different issuer. | raised, `issuer_mismatch` |
| [`08-duplicate-iss-parameter.json`](examples/authorization-code-flow/08-duplicate-iss-parameter.json) | The callback carries iss twice with different values. | raised, `duplicate_parameter` |
| [`09-callback-with-neither-code-nor-error.json`](examples/authorization-code-flow/09-callback-with-neither-code-nor-error.json) | The callback has the right state and iss and nothing else. | raised, `code_missing` |
| [`10-jarm-requested-plain-response.json`](examples/authorization-code-flow/10-jarm-requested-plain-response.json) | The flow asked for a JARM response. The callback is a plain code response. | raised, `jarm_required` |
| [`11-form-post-success.json`](examples/authorization-code-flow/11-form-post-success.json) | The server posts the response to the redirect URI as a form body. | returned, success |
| [`12-form-post-flow-given-a-url.json`](examples/authorization-code-flow/12-form-post-flow-given-a-url.json) | The flow asked for form_post. The caller hands complete a redirect URL instead. | raised, `response_mode_mismatch` |
| [`13-dpop-requested-bearer-returned-reject.json`](examples/authorization-code-flow/13-dpop-requested-bearer-returned-reject.json) | The client sent a DPoP proof and said a bearer token is not acceptable. The server answers token_type Bearer. | raised, `token_not_dpop_bound` |
| [`14-dpop-requested-bearer-returned-accept.json`](examples/authorization-code-flow/14-dpop-requested-bearer-returned-accept.json) | The same server answer, for a caller who said a bearer token is acceptable. | returned, success |
| [`15-dpop-key-without-the-bearer-choice.json`](examples/authorization-code-flow/15-dpop-key-without-the-bearer-choice.json) | A caller passes a DPoP key and does not say what to do with a bearer answer. | raised, `invalid_argument` |
| [`16-wrong-dpop-key-at-complete.json`](examples/authorization-code-flow/16-wrong-dpop-key-at-complete.json) | Complete is called with a different DPoP key than start used. | raised, `invalid_argument` |
| [`17-id-token-nonce-of-another-login.json`](examples/authorization-code-flow/17-id-token-nonce-of-another-login.json) | The token endpoint returns an ID Token whose nonce is not the stored one. | raised, `nonce_mismatch` |
| [`18-token-endpoint-refuses-the-code.json`](examples/authorization-code-flow/18-token-endpoint-refuses-the-code.json) | The code was already used. | returned, `token_request_failed` |

Not shown yet: `callback_malformed`, `state_missing`, `jarm_invalid`, `id_token_missing`,
`id_token_invalid`, `userinfo_sub_mismatch`, `profile_violation`, `metadata_unavailable`,
`pushed_request_failed`.

## How this relates to `spec/contract/`

[`../contract/`](../contract/README.md) records the Python 5.0 interface as Python signatures
and the status of Go and Rust against it; drift tests in all three languages read it. This
format describes the same surface with typed inputs and outputs and no Python in it. If the
format is approved, the 17 contract files are converted to it one capability at a time, the
drift tests move with them, and `spec/contract/` is removed. Until then `spec/contract/` is
the checked source and this directory is a proposal.
