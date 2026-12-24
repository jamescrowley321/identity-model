// Package userinfo is a client for the OpenID Connect UserInfo endpoint
// (OpenID Connect Core 1.0 §5.3).
//
// [Fetch] GETs the userinfo_endpoint with an
// "Authorization: Bearer {accessToken}" header and decodes the response into a
// typed [UserInfoResponse]. Standard §5.1 claims are exposed as typed fields;
// any additional provider-specific claims remain reachable via
// [UserInfoResponse.Claims].
//
// Subject consistency: the UserInfo "sub" MUST exactly match the "sub" of the
// ID token the access token was issued with (§5.3.2), so [Fetch] requires that
// ID token's "sub" as its expectedSub argument. An empty expectedSub returns
// [ErrExpectedSubRequired], and an empty access token [ErrAccessTokenRequired],
// before any request. A response that fails the check
// is a [SubjectError] whose Kind is [SubjectMissing], [SubjectMismatch] or
// [SubjectUnverifiable], defending against token substitution.
//
// Errors are typed: a non-2xx response becomes a [UserInfoError] carrying the
// HTTP status and any WWW-Authenticate challenge; a failed subject check a
// [SubjectError]; transport, decode and endpoint/token configuration failures
// a [RequestError]. Each matches its package sentinel via errors.Is.
//
// A signed or encrypted UserInfo response (application/jwt, §5.3.2) cannot be
// checked here: this client has no keys to verify it, and comparing the sub of
// an unverified JWT would give false assurance. It fails with a [SubjectError]
// of kind [SubjectUnverifiable] that carries the JWT on UnverifiedJWT. To use
// it, verify a signed response with jwt.Validate against the issuer's key set
// (jwks.FetchKeySet of the discovered jwks_uri), with the client_id as the
// expected audience and the OP issuer as the expected issuer, then compare its
// "sub" with the ID token's. (An encrypted response must be decrypted first.)
// jwt.Validate applies the access-token rules, so it requires "exp" and "iat"
// (RFC 9068 §2.2), which a signed UserInfo response need not carry (OIDC Core
// §5.3.2). Such a response fails this recipe until a UserInfo-specific verifier
// lands (identity-model#1246).
//
// Example:
//
//	resp, err := userinfo.Fetch(ctx, cfg.UserInfoEndpoint, accessToken, idTokenSub)
//	var se *userinfo.SubjectError
//	switch {
//	case errors.As(err, &se) && se.Kind == userinfo.SubjectUnverifiable:
//		keySet, err := jwks.FetchKeySet(ctx, cfg.JWKSURI)
//		if err != nil {
//			return err
//		}
//		claims, err := jwt.Validate(ctx, se.UnverifiedJWT, keySet,
//			jwt.WithExpectedIssuer(cfg.Issuer), jwt.WithExpectedAudience(clientID))
//		if err != nil {
//			return err
//		}
//		if claims.Subject != idTokenSub {
//			return errors.New("userinfo sub does not match the ID token sub")
//		}
//		fmt.Println(claims.Subject)
//	case err != nil:
//		var ue *userinfo.UserInfoError
//		if errors.As(err, &ue) {
//			log.Printf("userinfo rejected (HTTP %d): %s", ue.StatusCode, ue.WWWAuthenticate)
//		}
//		return err
//	default:
//		fmt.Println(resp.Sub, resp.Email, resp.Claims())
//	}
package userinfo
