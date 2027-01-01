# JWKS Compliance

How `py-identity-model` 4.x handles
[RFC 7517](https://www.rfc-editor.org/rfc/rfc7517) (JSON Web Key).
Checked against the source on 1 January 2027.

## What is checked

| Area | Behavior |
|------|----------|
| Key type | `kty` is required |
| RSA keys | `n` and `e` are required |
| EC keys | `crv`, `x` and `y` are required. The curve must be P-256, P-384, P-521 or secp256k1 |
| Symmetric keys | `k` is required |
| `use` | Must be `sig`, `enc` or an `https://` URI |
| `key_ops` | Must be values defined in RFC 7517 §4.3 |
| `use` with `key_ops` | Rejected when both are present |

## Stricter than the specification

RFC 7517 §4.3 says `use` and `key_ops` *should not* be used together. This library
rejects a key that has both.

## Known gap

A response that is not JSON is reported as an unexpected error rather than a parse
error. ([Issue](https://github.com/jamescrowley321/identity-model/issues/770))
