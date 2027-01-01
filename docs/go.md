# Go

A native Go library for OpenID Connect and OAuth 2.0 clients. It needs Go 1.26 or
later.

```bash
go get github.com/jamescrowley321/identity-model/go
```

## Validate a token

```go
package auth

import (
	"context"

	"github.com/jamescrowley321/identity-model/go/pkg/discovery"
	"github.com/jamescrowley321/identity-model/go/pkg/jwks"
	"github.com/jamescrowley321/identity-model/go/pkg/jwt"
)

func Validate(ctx context.Context, token string) (*jwt.Claims, error) {
	cfg, err := discovery.FetchConfiguration(ctx, "https://issuer.example.com")
	if err != nil {
		return nil, err
	}
	keys, err := jwks.FetchKeySet(ctx, cfg.JWKSURI)
	if err != nil {
		return nil, err
	}
	return jwt.Validate(ctx, token, keys,
		jwt.WithExpectedIssuer(cfg.Issuer),
		jwt.WithExpectedAudience("my-api"),
	)
}
```

To validate an ID token after a user signs in, use `pkg/idtoken` instead.

## Get a token for a service

```go
resp, err := token.ClientCredentials(ctx, cfg.TokenEndpoint, clientID, clientSecret,
	token.WithScopes("api:read"),
)
```

## More

- [Package reference](https://pkg.go.dev/github.com/jamescrowley321/identity-model/go) on pkg.go.dev
- [README](https://github.com/jamescrowley321/identity-model/tree/main/go) with the package list and design notes
- [Examples](https://github.com/jamescrowley321/identity-model/tree/main/go/examples), one per capability
- [Changelog](https://github.com/jamescrowley321/identity-model/blob/main/go/CHANGELOG.md)
