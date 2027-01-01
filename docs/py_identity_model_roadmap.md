# Roadmap

GitHub issues hold the current status of all work. This page explains where the
project is heading.

## Python 5.0

The next major version is in development, with alpha releases on PyPI. Its main
goals are:

- **Stricter defaults.** Checks the specifications require are on by default. For example, a discovery document's issuer must match the issuer you asked for.
- **Simpler configuration.** Settings are passed in as plain values, and the library no longer reads environment variables itself.
- **Wider certification.** The targets include FAPI 2.0 and the Dynamic and Hybrid relying party profiles.

5.0 has breaking changes. Follow the
[5.0 milestone](https://github.com/jamescrowley321/identity-model/milestone/1) for
progress.

## Go and Rust

Both libraries are growing towards the Python library's coverage. The
[capability matrix](https://github.com/jamescrowley321/identity-model/blob/main/spec/capabilities.md)
shows what each one has today.

## Later

- A Node/TypeScript library
- [Client-Initiated Backchannel Authentication (CIBA)](https://github.com/jamescrowley321/identity-model/issues/217)
- [Rich Authorization Requests](https://github.com/jamescrowley321/identity-model/issues/220) (RFC 9396), with a first part planned for 5.0
- More examples, including [Flask](https://github.com/jamescrowley321/identity-model/issues/33) and [Entra ID](https://github.com/jamescrowley321/identity-model/issues/35)

## Suggest something

[Open an issue](https://github.com/jamescrowley321/identity-model/issues) and
describe what you want to do. Link the relevant specification if there is one.
