package idtoken

// nonceKind says which of the three nonce cases a [Nonce] holds. The zero
// value (0) is no case at all, which validation refuses.
type nonceKind int

const (
	nonceSent    nonceKind = 1
	nonceNotSent nonceKind = 2
	nonceRefresh nonceKind = 3
)

// Nonce is the nonce an ID Token is validated against. Every validation call
// takes one, built with exactly one of:
//
//   - [SentNonce]: the nonce sent on the authorization request. The token's
//     nonce MUST be present and equal it (OIDC Core 1.0 §3.1.3.7 step 11).
//   - [NoNonce]: no nonce was sent, so a token carrying one is rejected (§2: a
//     present nonce MUST be the value sent).
//   - [RefreshNonce]: the ID Token came from a refresh. An absent nonce is
//     accepted and a present one MUST equal the original (§12.2).
//
// An empty sent nonce, an empty refresh original and the zero Nonce are
// configuration errors ([ErrNonceRequired]) reported before any claim is read
// or any key is used. Replay detection stays with the caller.
type Nonce struct {
	kind  nonceKind
	value string
}

// SentNonce is the nonce the relying party sent on the authorization request
// (OIDC Core 1.0 §3.1.2.1). The ID Token's nonce MUST be present and equal it,
// compared in constant time (§3.1.3.7 step 11). An empty nonce was never sent:
// validation refuses it with [ErrNonceRequired].
func SentNonce(nonce string) Nonce {
	return Nonce{kind: nonceSent, value: nonce}
}

// NoNonce states that the authorization request sent no nonce. An ID Token
// carrying a nonce claim (whatever its value, null included) is then rejected,
// since OIDC Core 1.0 §2 requires a present nonce to equal the value sent.
func NoNonce() Nonce {
	return Nonce{kind: nonceNotSent}
}

// RefreshNonce is the nonce of the ID Token from the original authentication,
// for validating an ID Token returned by a refresh. OIDC Core 1.0 §12.2: such
// a token SHOULD NOT carry a nonce, but a present one MUST equal original. An
// empty original is refused with [ErrNonceRequired]; use [NoNonce] when the
// original authentication sent none.
func RefreshNonce(original string) Nonce {
	return Nonce{kind: nonceRefresh, value: original}
}

// validate refuses a Nonce that names no nonce: the zero value, or a sent or
// refresh nonce with an empty value.
func (n Nonce) validate() error {
	if n.kind == nonceNotSent {
		return nil
	}
	if (n.kind == nonceSent || n.kind == nonceRefresh) && n.value != "" {
		return nil
	}
	return ErrNonceRequired
}

// check binds the token's nonce claim to n (§2, §3.1.3.7 step 11, §12.2). A
// JSON null nonce counts as present.
func (n Nonce) check(claims map[string]any) error {
	raw, present := claims["nonce"]
	if n.kind == nonceNotSent {
		if present {
			return profileErr(ReasonNonceMismatch, "ID token carries a 'nonce' claim but no nonce was sent")
		}
		return nil
	}
	if n.kind == nonceRefresh && !present {
		return nil
	}
	if tokenNonce, ok := raw.(string); !ok || !constantTimeEqual(tokenNonce, n.value) {
		return profileErr(ReasonNonceMismatch, "ID token 'nonce' claim does not match the expected value")
	}
	return nil
}
