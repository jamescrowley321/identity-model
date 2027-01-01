# Discovery Compliance

How `py-identity-model` 4.x handles
[OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html).
Checked against the source on 1 January 2027.

## What is checked

| Area | Behavior |
|------|----------|
| Required fields | `issuer`, `response_types_supported`, `subject_types_supported` and `id_token_signing_alg_values_supported` must be present |
| Issuer format | Must be an HTTPS URL with a host and no query or fragment |
| Endpoint URLs | Must be absolute HTTPS URLs on the expected host |
| Subject types | Must be `public` or `pairwise` |
| Response types | Must be built from the values OpenID Connect defines |
| Redirects | Blocked |

Use a [Discovery Policy](api/discovery-policy.md) to allow extra hosts, or HTTP for
local development.

## Known gaps

5.0 closes both of these:

- **The issuer is not compared with the one you asked for.** The specification requires an exact match. Until then, set `allowed_issuers` on `TokenValidationConfig` to pin the issuers you trust. ([Issue](https://github.com/jamescrowley321/identity-model/issues/574))
- **A missing `authorization_endpoint` or `token_endpoint` is not reported as an error.** ([Issue](https://github.com/jamescrowley321/identity-model/issues/771))

The Config RP certification covers discovery. See [Certification](certification.md).
