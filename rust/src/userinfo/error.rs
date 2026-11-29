//! Typed UserInfo subject-check errors (OIDC Core 1.0 §5.3.2).

use std::fmt;

/// Why a UserInfo response's `sub` could not be accepted as the end-user the
/// caller expects (OIDC Core 1.0 §5.3.2).
///
/// The `sub` in a UserInfo response MUST be verified to exactly match the `sub`
/// in the ID Token before any of the response's claims are used; each variant
/// is a reason that check did not pass. Carried by
/// [`IdentityError::UserInfoSubject`](crate::IdentityError::UserInfoSubject).
///
/// [`Debug`] and [`Display`](fmt::Display) never print the JWT carried by
/// [`Unverifiable`](UserInfoSubjectError::Unverifiable); read it with
/// [`unverified_jwt`](UserInfoSubjectError::unverified_jwt).
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserInfoSubjectError {
    /// The response has no `sub` claim, or its `sub` is not a non-empty string.
    Missing,
    /// The response `sub` differs from the expected (ID Token) `sub`: a token
    /// substitution risk.
    Mismatch {
        /// The `sub` the caller expected (the ID Token `sub`).
        expected: String,
        /// The `sub` the UserInfo response carried.
        actual: String,
    },
    /// The response is an `application/jwt` (signed and/or encrypted) UserInfo
    /// response, whose `sub` this client cannot verify. The caller must verify
    /// the JWT itself (signature, `iss`, `aud`) and then compare its `sub` with
    /// the ID Token `sub` before using any claim.
    Unverifiable {
        /// The response body exactly as received. It is NOT verified: do not
        /// trust any claim in it until its signature has been checked.
        unverified_jwt: String,
    },
}

impl UserInfoSubjectError {
    /// Returns the unverified JWT body of an
    /// [`Unverifiable`](UserInfoSubjectError::Unverifiable) error, or `None`
    /// for any other variant.
    pub fn unverified_jwt(&self) -> Option<&str> {
        match self {
            UserInfoSubjectError::Unverifiable { unverified_jwt } => Some(unverified_jwt),
            _ => None,
        }
    }
}

/// Redacts the JWT of [`Unverifiable`](UserInfoSubjectError::Unverifiable) so
/// logging the error never leaks the response.
impl fmt::Debug for UserInfoSubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UserInfoSubjectError::Missing => f.write_str("Missing"),
            UserInfoSubjectError::Mismatch { expected, actual } => f
                .debug_struct("Mismatch")
                .field("expected", expected)
                .field("actual", actual)
                .finish(),
            UserInfoSubjectError::Unverifiable { .. } => f
                .debug_struct("Unverifiable")
                .field("unverified_jwt", &"<redacted>")
                .finish(),
        }
    }
}

/// A human-readable reason; never includes the JWT of
/// [`Unverifiable`](UserInfoSubjectError::Unverifiable).
impl fmt::Display for UserInfoSubjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UserInfoSubjectError::Missing => f.write_str("UserInfo response has no sub claim"),
            UserInfoSubjectError::Mismatch { expected, actual } => {
                write!(f, "UserInfo sub mismatch: expected {expected:?}, got {actual:?}")
            }
            UserInfoSubjectError::Unverifiable { .. } => f.write_str(
                "UserInfo sub cannot be verified: the response is a signed or encrypted JWT (application/jwt)",
            ),
        }
    }
}

impl std::error::Error for UserInfoSubjectError {}
