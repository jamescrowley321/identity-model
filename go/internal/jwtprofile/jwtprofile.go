// Package jwtprofile carries module-internal settings for jwt.Validate that are
// not part of the public API.
//
// jwt.Validate is the access-token entry point, so it applies the RFC 9701 §8.1
// typ rule unconditionally; no public option turns it off. Other validators in
// this module that run a different kind of JWT through jwt.Validate (the ID
// Token profile in package idtoken) append [NotAccessToken] to skip that one
// access-token rule. Code outside this module cannot import this package.
package jwtprofile

// NotAccessToken is a jwt.Option that marks the token as not an access token,
// so jwt.Validate skips the access-token typ rule (RFC 9701 §8.1) and nothing
// else. Package jwt sets it in its init; its static type is any because package
// jwt imports this package.
var NotAccessToken any
