# Public API, language-neutral

**Status: format agreed by the owner on 2026-12-24; cut to the 5.0 scope on 2026-12-27**
([`../scope-5.0.md`](../scope-5.0.md)). Nothing reads these files yet; the first story that builds a capability adds the test that does.

Each file describes one capability of the public surface without reference to any one
language, following [`api.schema.json`](api.schema.json):

| Part | What it holds |
|---|---|
| `layer` | `protocol` or `flows` ([`../design.md`](../design.md) 4.1) |
| `types` | A JSON Schema for every value the capability takes or returns: fields, which are required, defaults |
| `operations` | Each call: its inputs, what it returns, and its steps **in order**. Each step lists the failures it raises and the ones it returns (`design.md` 4.4) |

What each language calls an operation is not recorded here; each library's drift test holds
its own names against these files.

Four markers extend JSON Schema:

- `x-wire`: callers serialize this value, so the schema is also its stored format and is
  identical in every language. `AuthorizationFlowState` is one.
- `x-opaque`: a language-native object (a key, an HTTP client, a store), described in words.
- `x-guarded`: reading the field on a failed result is an error.
- `x-secret`: never printed or logged.

Every check a specification requires is on by default, and each has a named setting that turns
it off (`design.md` 4.10). The step that makes the check names the setting. A result object
lists what was skipped in `skipped_checks`; the names are the `SkippedChecks` type of
[`common.json`](common.json). A call that returns bare claims, a URL or nothing has no result to
put the list on.

## Files

One file per capability, as of 2026-12-27. `common.json` holds the types every file shares (client authentication, token binding, the opaque transport and cache objects). A file's `notes` list each place it departs from today's behaviour (`DEPARTS`), each name new in 5.0, and each question still open (`UNSURE`).

| File | Layer | Capability | Operations | Examples |
|---|---|---|---|---|
| [`common.json`](common.json) | shared | Types shared by every capability | types only | 0 |
| [`authorization-code-flow.json`](authorization-code-flow.json) | flows | Authorization code flow | `start_authorization`, `complete_authorization` | [19](examples/authorization-code-flow/) |
| [`fapi-profile.json`](fapi-profile.json) | flows | FAPI 2.0 client profile | `validate_fapi_profile_client`, `validate_fapi_profile_server` | [10](examples/fapi-profile/) |
| [`authorization-response.json`](authorization-response.json) | protocol | Parsing the authorization response | `parse_authorize_callback_response`, `parse_form_post_response`, `process_jarm_response` | [10](examples/authorization-response/) |
| [`authorization-url.json`](authorization-url.json) | protocol | Authorization request URL | `build_authorization_url`, `build_par_authorization_url`, `build_jar_authorization_url` | [14](examples/authorization-url/) |
| [`device-authorization.json`](device-authorization.json) | protocol | Device authorization grant: the device authorization request and one poll of the token endpoint | `request_device_authorization`, `poll_device_token` | [7](examples/device-authorization/) |
| [`discovery.json`](discovery.json) | protocol | Server metadata: OIDC Discovery and RFC 8414 | `get_discovery_document` | [10](examples/discovery/) |
| [`dpop-proof.json`](dpop-proof.json) | protocol | Creating DPoP proofs | `create_dpop_proof`, `compute_ath`, `build_dpop_headers`, `generate_dpop_key` | [8](examples/dpop-proof/) |
| [`dynamic-registration.json`](dynamic-registration.json) | protocol | Dynamic client registration and management | `register_client`, `read_client`, `update_client`, `delete_client` | [13](examples/dynamic-registration/) |
| [`fapi.json`](fapi.json) | protocol | FAPI 2.0 validators | `validate_fapi_discovery`, `validate_fapi_authorization_request`, `validate_fapi_client_config` | [9](examples/fapi/) |
| [`id-token-validation.json`](id-token-validation.json) | protocol | ID Token validation | `validate_id_token` | [8](examples/id-token-validation/) |
| [`introspection.json`](introspection.json) | protocol | Token introspection, plain and signed | `introspect_token` | [9](examples/introspection/) |
| [`jwks.json`](jwks.json) | protocol | JWK Set fetch and signing-key selection | `get_jwks`, `jwk_from_dict`, `select_signing_key` | [9](examples/jwks/) |
| [`logout-token-validation.json`](logout-token-validation.json) | protocol | Back-channel Logout Token validation | `validate_logout_token` | [8](examples/logout-token-validation/) |
| [`logout.json`](logout.json) | protocol | RP-initiated logout URL | `build_end_session_url` | [7](examples/logout/) |
| [`pkce.json`](pkce.json) | protocol | PKCE code verifier and code challenge | `generate_code_verifier`, `generate_code_challenge`, `generate_pkce_pair` | [5](examples/pkce/) |
| [`pushed-authorization-request.json`](pushed-authorization-request.json) | protocol | Pushed authorization requests, plain and signed | `push_authorization_request` | [9](examples/pushed-authorization-request/) |
| [`request-object.json`](request-object.json) | protocol | Signed request objects (JAR) | `create_request_object` | [7](examples/request-object/) |
| [`resource-server-binding.json`](resource-server-binding.json) | protocol | Checking a presented token's binding at a resource server | `verify_dpop_proof`, `check_introspection_binding`, `validate_certificate_binding`, `compute_certificate_thumbprint` | [11](examples/resource-server-binding/) |
| [`revocation.json`](revocation.json) | protocol | Token revocation | `revoke_token` | [7](examples/revocation/) |
| [`token-endpoint.json`](token-endpoint.json) | protocol | Token endpoint grants: authorization code, refresh token, client credentials | `request_authorization_code_token`, `refresh_token`, `request_client_credentials_token` | [16](examples/token-endpoint/) |
| [`token-exchange.json`](token-exchange.json) | protocol | Token exchange | `exchange_token` | [8](examples/token-exchange/) |
| [`token-validation.json`](token-validation.json) | protocol | JWT access token validation and claims validators | `validate_token`, `require_claims`, `require_claim_value`, `require_scopes`, `combine_claims_validators` | [12](examples/token-validation/) |
| [`userinfo.json`](userinfo.json) | protocol | UserInfo request | `get_userinfo` | [9](examples/userinfo/) |

All 24 files and 225 examples were checked on 2026-12-27 by a script that validates each file against `api.schema.json`, resolves every reference between files, validates each example's inputs and returned values against the types, and checks each raised kind against the step it names. The script is not in the repository; identity-model#1327 adds one under `tools/`.

Two files were written and taken out of 5.0 on 2026-12-27: `logout-flow.json` and `resource-request.json`. `git show 29da934d:spec/api/logout-flow.json` prints the first back, and the same with the other name the second.

## Examples

[`examples/`](examples/) holds worked examples, one file each, following
[`examples.schema.json`](examples.schema.json): the calls a caller makes, with real-looking
inputs, what the server does, and what each call returns or raises. A value shown as
`"<...>"` stands for an opaque object such as a key. Every example's inputs and returned
values were validated against the types in the capability's file on 2026-12-27, and each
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
| [`15-dpop-requested-bearer-returned-by-default.json`](examples/authorization-code-flow/15-dpop-requested-bearer-returned-by-default.json) | The same server answer as example 13, for a caller who said nothing about a bearer answer. | raised, `token_not_dpop_bound` |
| [`16-wrong-dpop-key-at-complete.json`](examples/authorization-code-flow/16-wrong-dpop-key-at-complete.json) | Complete is called with a different DPoP key than start used. | raised, `invalid_argument` |
| [`17-id-token-nonce-of-another-login.json`](examples/authorization-code-flow/17-id-token-nonce-of-another-login.json) | The token endpoint returns an ID Token whose nonce is not the stored one. | raised, `nonce_mismatch` |
| [`18-token-endpoint-refuses-the-code.json`](examples/authorization-code-flow/18-token-endpoint-refuses-the-code.json) | The code was already used. | returned, `token_request_failed` |
| [`19-state-check-turned-off.json`](examples/authorization-code-flow/19-state-check-turned-off.json) | A caller turns the state check off, and the callback comes back with another state. | returned, success |

Not shown yet: `callback_malformed`, `state_missing`, `jarm_invalid`, `id_token_missing`,
`id_token_invalid`, `userinfo_sub_mismatch`, `profile_violation`, `metadata_unavailable`,
`pushed_request_failed`.

## How this relates to `spec/contract/`

[`../contract/`](../contract/README.md) records the Python 5.0 interface as Python signatures
and the status of Go and Rust against it; drift tests in all three languages read it. This
format describes the same surface with typed inputs and outputs and no Python in it. Files
are written here in the order the work is built, starting with the flows operations, and
each story's issue points at its file. A capability's `spec/contract/` file is removed when
its file here replaces it and the drift tests read the new one.
