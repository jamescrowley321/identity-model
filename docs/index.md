# identity-model

OpenID Connect and OAuth 2.0 client libraries for Python, Go and Rust, built to
one shared specification.

Use them to discover an identity provider, get tokens, and validate the tokens you
receive. They work with any spec-compliant provider. They do not issue tokens, so
you still need an identity provider.

## Choose your language

| Language | Install | Start here |
|----------|---------|------------|
| Python 3.12+ | `pip install py-identity-model` | [Python overview](python.md) |
| Python with FastAPI | `pip install fastapi-identity-model` | [Package README](https://github.com/jamescrowley321/identity-model/tree/main/py/packages/fastapi-identity-model) |
| Go 1.26+ | `go get github.com/jamescrowley321/identity-model/go` | [Go overview](go.md) |
| Rust 1.96+ | `cargo add rs-identity-model` | [Rust overview](rust.md) |

Python has the widest coverage. The
[capability matrix](https://github.com/jamescrowley321/identity-model/blob/main/spec/capabilities.md)
has the status of every capability in each language. Node/TypeScript is planned.

!!! note "Python 5.0 is in development"

    Alpha releases are on PyPI, and the API may change between them. 4.x is the
    stable line, and this site documents 4.x. To try the alpha:

    ```bash
    pip install "py-identity-model>=5.0.0a1"
    ```

    Please [open an issue](https://github.com/jamescrowley321/identity-model/issues)
    with any feedback.

## OpenID Certified

<a href="https://openid.net/certification/certified-openid-relying-parties-profiles/">
  <img src="assets/openid-certified.png" alt="OpenID Certified" width="220">
</a>

`py-identity-model` is [OpenID Certified<sup>®</sup>](https://openid.net/certification/certified-openid-relying-parties-profiles/)
by the OpenID Foundation as a Relying Party for the **Basic RP**, **Config RP** and
**Form Post Basic RP** profiles (certified 2 July 2026, `py-identity-model 3.1.0`).
The Go and Rust libraries are not certified. See [Certification](certification.md)
for how the tests are run.

> OpenID Certified is a certification mark of the OpenID Foundation.

## Getting help

- [Troubleshooting](troubleshooting.md) and the [FAQ](faq.md) cover common Python problems.
- [Open an issue](https://github.com/jamescrowley321/identity-model/issues) for bugs and questions.
- [Contributing](contributing.md) explains how to work on the libraries.
