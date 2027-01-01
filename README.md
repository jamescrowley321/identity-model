# identity-model

**OpenID Connect and OAuth 2.0 client libraries for Python, Go and Rust, built to one shared specification.**

<a href="https://openid.net/certification/certified-openid-relying-parties-profiles/" title="OpenID Certified: py-identity-model as a Relying Party (Basic, Config, Form Post Basic)">
  <img src="docs/assets/openid-certified.png" alt="OpenID Certified" align="right" width="170">
</a>

Use it to discover an identity provider, get tokens, and validate the tokens you
receive. It works with any spec-compliant provider, such as Auth0, Descope,
Entra ID, Keycloak or Okta.

- **One design in each language.** Each library is native, idiomatic code, not a binding. The concepts and checks carry over from one to the next.
- **Based on the specs.** Every capability maps to an RFC or an OpenID Connect section.
- **Tested against shared cases.** The same [test vectors](spec/) run against every library in CI.
- **Certified.** The Python library is [OpenID Certified®](#certification).

These are **client** libraries. They do not issue tokens or show login and consent
screens, so you still need an identity provider.

**[Documentation](https://jamescrowley321.github.io/identity-model/)** ·
[Python](py/) · [Go](go/) · [Rust](rust/) ·
[Capability matrix](spec/capabilities.md)

## Install

| Language | Install | What it covers |
|----------|---------|----------------|
| [Python](py/) 3.12+ | `pip install py-identity-model` | The widest coverage, including PAR, JAR, JARM, mTLS and FAPI 2.0. Sync and async. |
| [FastAPI](py/packages/fastapi-identity-model/) | `pip install fastapi-identity-model` | Bearer-token middleware and a login router, built on the Python library. |
| [Go](go/) 1.26+ | `go get github.com/jamescrowley321/identity-model/go` | Discovery, JWKS, JWT and ID token validation, client credentials, authorization code + PKCE, UserInfo, introspection, revocation, token exchange and DPoP. |
| [Rust](rust/) 1.96+ | `cargo add rs-identity-model` | The same as Go, except that you attach DPoP proofs to requests yourself. |

Node/TypeScript is planned. The [capability matrix](spec/capabilities.md) has the
detailed status of every capability in each language.

> **Python 5.0 is in development.** Alpha releases are on PyPI, and the API may
> change between them. 4.x is the stable line, and a plain `pip install` gives you
> 4.x. To try the alpha:
>
> ```bash
> pip install "py-identity-model>=5.0.0a1"
> ```
>
> Please [open an issue](https://github.com/jamescrowley321/identity-model/issues)
> with any feedback.

## Validate a token

Each example finds the provider's signing keys through discovery, then checks the
token's signature, issuer, audience and expiry.

**Python**

```python
from py_identity_model import TokenValidationConfig, validate_token

claims = validate_token(
    jwt=token,
    token_validation_config=TokenValidationConfig(perform_disco=True, audience="my-api"),
    disco_doc_address="https://issuer.example.com/.well-known/openid-configuration",
)
```

**Go**

```go
cfg, err := discovery.FetchConfiguration(ctx, "https://issuer.example.com")
if err != nil {
	return err
}
keys, err := jwks.FetchKeySet(ctx, cfg.JWKSURI)
if err != nil {
	return err
}
claims, err := jwt.Validate(ctx, token, keys,
	jwt.WithExpectedIssuer(cfg.Issuer),
	jwt.WithExpectedAudience("my-api"),
)
```

**Rust**

```rust
let meta = DiscoveryClient::builder().build()
    .discover("https://issuer.example.com").await?;
let jwks = JwksClient::builder().build();
let options = ValidationOptions::builder()
    .issuer(&meta.issuer)
    .audience("my-api")
    .build();
let claims = validate_token_with_jwks(token, &jwks, &meta.jwks_uri, &options).await?;
```

More examples: [Python](py/examples/), [Go](go/examples/), [Rust](rust/examples/).

## Certification

`py-identity-model` is
[OpenID Certified®](https://openid.net/certification/certified-openid-relying-parties-profiles/)
by the OpenID Foundation as a Relying Party for the **Basic RP**, **Config RP** and
**Form Post Basic RP** profiles (certified 2 July 2026, `py-identity-model 3.1.0`).
The Go and Rust libraries are not certified. The
[certification docs](docs/certification.md) explain how the tests are run.
*OpenID Certified is a certification mark of the OpenID Foundation.*

## How the libraries stay consistent

- **[`spec/`](spec/)** describes each capability and holds the shared test vectors: inputs with their expected results.
- **Every library runs the vectors for the capabilities it implements.** CI fails if a case is skipped. A case a library does not meet yet is marked as an expected failure and linked to an issue. The known gaps are listed in the [capability matrix](spec/capabilities.md).
- **[`infra/`](infra/)** provides local identity providers for integration tests in all three languages.
- **[`conformance/`](conformance/)** runs the Python library against the OpenID Foundation's conformance suite.

## Repository layout

```
py/           Python library and fastapi-identity-model   (uv, PyPI)
go/           Go library                                  (go modules)
rust/         Rust library, crate rs-identity-model       (cargo, crates.io)
node/         placeholder for Node/TypeScript
spec/         shared specification and test vectors
conformance/  OpenID Foundation conformance harness
infra/        local identity providers for tests
docs/         documentation site
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and conventions. The main
commands, from the repository root:

```bash
make test-unit        # Python unit tests
make test-unit-go     # Go unit tests
make test-unit-rust   # Rust unit tests
make lint             # all linters and unit tests
```

Report security problems through [SECURITY.md](SECURITY.md), not a public issue.

## License

Apache-2.0. See [LICENSE](LICENSE).
