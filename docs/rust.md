# Rust

A native, async Rust library for OpenID Connect and OAuth 2.0 clients. It needs
Rust 1.96 or later and runs on `tokio`.

```bash
cargo add rs-identity-model
```

## Validate a token

```rust
use rs_identity_model::{
    DiscoveryClient, JwksClient, ValidationOptions, validate_token_with_jwks,
};

async fn validate(token: &str) -> Result<(), Box<dyn std::error::Error>> {
    let meta = DiscoveryClient::builder()
        .build()
        .discover("https://issuer.example.com")
        .await?;
    let jwks = JwksClient::builder().build();
    let options = ValidationOptions::builder()
        .issuer(&meta.issuer)
        .audience("my-api")
        .build();

    let claims = validate_token_with_jwks(token, &jwks, &meta.jwks_uri, &options).await?;
    println!("subject: {:?}", claims.subject);
    Ok(())
}
```

Create the clients once and reuse them, so that their caches are used.

## DPoP

The crate creates and verifies DPoP proofs, but does not attach them to requests or
retry when a server asks for a nonce. Your code does that part.

## More

- [Crate reference](https://docs.rs/rs-identity-model) on docs.rs
- [README](https://github.com/jamescrowley321/identity-model/tree/main/rust) with the module list and design notes
- [Examples](https://github.com/jamescrowley321/identity-model/tree/main/rust/examples)
- [Changelog](https://github.com/jamescrowley321/identity-model/blob/main/rust/CHANGELOG.md)
