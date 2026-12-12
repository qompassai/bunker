//! JWT access tokens.
//!
//! Tokens are EdDSA (Ed25519) JWTs. Standard claims (sub, exp,
//! optional iss/aud) plus the namespaced custom claim
//! `https://jwt.bunker.rs/v1` carrying per-cache permissions.
//! Permission resolution is exact-match first: a pattern identical
//! to the cache name wins regardless of claim order; otherwise the
//! first matching pattern, in claim order, applies.

use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use indexmap::IndexMap;
use jwt_simple::prelude::*;
use serde::{Deserialize, Serialize};
use serde_with::{serde_as, BoolFromInt};

use crate::names::{CacheName, CacheNamePattern};

pub const CLAIM_NAMESPACE: &str = "https://jwt.bunker.rs/v1";

const MAX_TOKEN_VALIDITY_SECS: u64 = 90 * 24 * 60 * 60;
const MAX_TOKEN_LENGTH: usize = 8192;
const MAX_HEADER_LENGTH: usize = 512;

#[derive(Debug)]
pub enum Error {
    NoDiscoveryPermission,
    PermissionDenied,
    TokenError(jwt_simple::Error),
    Base64Error(base64::DecodeError),
    MissingExpiry,
    AlgorithmMismatch,
    Utf8Error(std::str::Utf8Error),
    PubkeyOnlyCannotCreateToken,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoDiscoveryPermission => write!(f, "User has no permission to this cache."),
            Self::PermissionDenied => {
                write!(f, "User does not have permission to complete this action.")
            }
            Self::TokenError(e) => write!(f, "JWT error: {e}"),
            Self::Base64Error(e) => write!(f, "Base64 decode error: {e}"),
            Self::MissingExpiry => write!(f, "Token is missing required expiry (exp) claim."),
            Self::AlgorithmMismatch => {
                write!(
                    f,
                    "JWT uses an unexpected algorithm; only EdDSA is accepted."
                )
            }
            Self::Utf8Error(e) => write!(
                f,
                "Failure decoding the base64 layer of the base64 encoded PEM: {e}"
            ),
            Self::PubkeyOnlyCannotCreateToken => {
                write!(
                    f,
                    "Pubkey-only JWT authentication cannot create signed JWTs"
                )
            }
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// The supported JWT signature types: sign+verify, or verify-only.
pub enum SignatureType {
    EdDSA(Box<Ed25519KeyPair>),
    EdDSAPubkeyOnly(Ed25519PublicKey),
}

impl Clone for SignatureType {
    fn clone(&self) -> Self {
        // jwt-simple key types are not Clone; re-import from PEM.
        match self {
            Self::EdDSA(key) => {
                Self::EdDSA(Box::new(Ed25519KeyPair::from_pem(&key.to_pem()).unwrap()))
            }
            Self::EdDSAPubkeyOnly(key) => {
                Self::EdDSAPubkeyOnly(Ed25519PublicKey::from_pem(&key.to_pem()).unwrap())
            }
        }
    }
}

/// A validated JSON Web Token.
#[derive(Debug)]
pub struct Token(JWTClaims<TokenClaims>);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenClaims {
    #[serde(rename = "https://jwt.bunker.rs/v1")]
    bunker_ns: BunkerAccess,
}

/// Permissions granted to a client: an ordered map of cache name
/// patterns to permissions.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BunkerAccess {
    pub caches: IndexMap<CacheNamePattern, CachePermission>,
}

/// Permission to a single cache, serialized compactly as ints 0/1,
/// with false fields omitted.
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CachePermission {
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "r")]
    #[serde_as(as = "BoolFromInt")]
    pub pull: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "w")]
    #[serde_as(as = "BoolFromInt")]
    pub push: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "d")]
    #[serde_as(as = "BoolFromInt")]
    pub delete: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "cc")]
    #[serde_as(as = "BoolFromInt")]
    pub create_cache: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "cr")]
    #[serde_as(as = "BoolFromInt")]
    pub configure_cache: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "cq")]
    #[serde_as(as = "BoolFromInt")]
    pub configure_cache_retention: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not", rename = "cd")]
    #[serde_as(as = "BoolFromInt")]
    pub destroy_cache: bool,
}

macro_rules! require_permission {
    ($name:ident, $member:ident) => {
        pub fn $name(&self) -> Result<()> {
            if !self.$member {
                if self.can_discover() {
                    Err(Error::PermissionDenied)
                } else {
                    Err(Error::NoDiscoveryPermission)
                }
            } else {
                Ok(())
            }
        }
    };
}

impl CachePermission {
    pub fn add_public_permissions(&mut self) {
        self.pull = true;
    }

    pub const fn can_discover(&self) -> bool {
        self.push
            || self.pull
            || self.delete
            || self.create_cache
            || self.configure_cache
            || self.destroy_cache
            || self.configure_cache_retention
    }

    pub fn require_discover(&self) -> Result<()> {
        if !self.can_discover() {
            Err(Error::NoDiscoveryPermission)
        } else {
            Ok(())
        }
    }

    require_permission!(require_pull, pull);
    require_permission!(require_push, push);
    require_permission!(require_delete, delete);
    require_permission!(require_create_cache, create_cache);
    require_permission!(require_configure_cache, configure_cache);
    require_permission!(require_configure_cache_retention, configure_cache_retention);
    require_permission!(require_destroy_cache, destroy_cache);
}

fn extract_alg_header(token: &str) -> Result<String> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(Error::AlgorithmMismatch);
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[0])
        .or_else(|_| BASE64.decode(parts[0]))
        .map_err(Error::Base64Error)?;
    let header: serde_json::Value =
        serde_json::from_slice(&decoded).map_err(|_| Error::AlgorithmMismatch)?;
    header
        .get("alg")
        .and_then(|v| v.as_str())
        .map(|s| s.to_owned())
        .ok_or(Error::AlgorithmMismatch)
}

impl Token {
    pub fn from_jwt(
        token: &str,
        signature_type: &SignatureType,
        maybe_bound_issuer: &Option<String>,
        maybe_bound_audiences: &Option<HashSet<String>>,
    ) -> Result<Self> {
        if extract_alg_header(token)? != "EdDSA" {
            return Err(Error::AlgorithmMismatch);
        }
        let opts = VerificationOptions {
            reject_before: None,
            accept_future: false,
            required_subject: None,
            required_key_id: None,
            required_public_key: None,
            required_nonce: None,
            allowed_issuers: maybe_bound_issuer.as_ref().map(|s| [s.to_owned()].into()),
            allowed_audiences: maybe_bound_audiences.clone(),
            time_tolerance: None,
            max_validity: Some(Duration::from_secs(MAX_TOKEN_VALIDITY_SECS)),
            max_token_length: Some(MAX_TOKEN_LENGTH),
            max_header_length: Some(MAX_HEADER_LENGTH),
            artificial_time: None,
        };
        let verified = match signature_type {
            SignatureType::EdDSA(key) => key
                .public_key()
                .verify_token::<TokenClaims>(token, Some(opts))
                .map_err(Error::TokenError)?,
            SignatureType::EdDSAPubkeyOnly(key) => key
                .verify_token::<TokenClaims>(token, Some(opts))
                .map_err(Error::TokenError)?,
        };
        if verified.expires_at.is_none() {
            return Err(Error::MissingExpiry);
        }
        Ok(Token(verified))
    }

    /// Creates a new token for `sub` expiring at `exp` (unix seconds).
    pub fn new(sub: String, exp_unix: u64) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self(JWTClaims {
            issued_at: None,
            expires_at: Some(UnixTimeStamp::from_secs(exp_unix)),
            invalid_before: Some(UnixTimeStamp::from_secs(now)),
            issuer: None,
            subject: Some(sub),
            audiences: None,
            jwt_id: None,
            nonce: None,
            custom: TokenClaims {
                bunker_ns: BunkerAccess::default(),
            },
        })
    }

    pub fn encode(
        &self,
        signature_type: &SignatureType,
        maybe_bound_issuer: &Option<String>,
        maybe_bound_audiences: &Option<HashSet<String>>,
    ) -> Result<String> {
        let mut token = self.0.clone();
        if let Some(issuer) = maybe_bound_issuer {
            token.issuer = Some(issuer.clone());
        }
        if let Some(audiences) = maybe_bound_audiences {
            token.audiences = Some(Audiences::AsSet(audiences.clone()));
        }
        match signature_type {
            SignatureType::EdDSA(key) => key.sign(token).map_err(Error::TokenError),
            SignatureType::EdDSAPubkeyOnly(_) => Err(Error::PubkeyOnlyCannotCreateToken),
        }
    }

    pub fn sub(&self) -> Option<&str> {
        self.0.subject.as_deref()
    }

    pub fn opaque_claims(&self) -> &impl Serialize {
        &self.0
    }

    pub fn get_or_insert_permission_mut(
        &mut self,
        pattern: CacheNamePattern,
    ) -> &mut CachePermission {
        self.0
            .custom
            .bunker_ns
            .caches
            .entry(pattern)
            .or_insert_with(CachePermission::default)
    }

    /// Returns the permission for a cache: an exact-name pattern
    /// match first (reference semantics, SCOPING 6c), otherwise the
    /// first pattern, in claim order, that matches the cache name.
    pub fn get_permission_for_cache(&self, cache: &CacheName) -> CachePermission {
        let caches = &self.0.custom.bunker_ns.caches;
        if let Some(direct_match) = caches.get(&cache.to_pattern()) {
            return direct_match.clone();
        }
        for (pattern, permission) in caches.iter() {
            if pattern.matches(cache) {
                return permission.clone();
            }
        }
        CachePermission::default()
    }
}

pub fn decode_token_ed25519_secret_base64(s: &str) -> Result<Ed25519KeyPair> {
    let decoded = BASE64.decode(s).map_err(Error::Base64Error)?;
    let secret = std::str::from_utf8(&decoded).map_err(Error::Utf8Error)?;
    Ed25519KeyPair::from_pem(secret).map_err(Error::TokenError)
}

pub fn decode_token_ed25519_pubkey_base64(s: &str) -> Result<Ed25519PublicKey> {
    let decoded = BASE64.decode(s).map_err(Error::Base64Error)?;
    let pubkey = std::str::from_utf8(&decoded).map_err(Error::Utf8Error)?;
    Ed25519PublicKey::from_pem(pubkey).map_err(Error::TokenError)
}

/// Extracts the JWT from an `Authorization` header value: either
/// `Bearer <token>` or `Basic base64(user:<token>)`, case-insensitive.
pub fn parse_authorization_header(authorization: &str) -> Option<String> {
    let (scheme, rest) = authorization.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(rest.to_string())
    } else if scheme.eq_ignore_ascii_case("basic") {
        let bytes = BASE64.decode(rest).ok()?;
        let user_pass = std::str::from_utf8(&bytes).ok()?;
        let colon = user_pass.find(':')?;
        Some(user_pass[colon + 1..].to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_with(entries: &[(&str, CachePermission)]) -> Token {
        let mut token = Token::new("test-subject".to_string(), 4_102_444_800);
        for (pattern, permission) in entries {
            let pattern = CacheNamePattern::new(*pattern).unwrap();
            *token.get_or_insert_permission_mut(pattern) = permission.clone();
        }
        token
    }

    fn lesser() -> CachePermission {
        CachePermission {
            pull: true,
            ..CachePermission::default()
        }
    }

    fn greater() -> CachePermission {
        CachePermission {
            pull: true,
            push: true,
            delete: true,
            ..CachePermission::default()
        }
    }

    /// Lane F re-gate new-check (SCOPING 6c distinguishing case): a
    /// wildcard matching the cache with lesser permissions ordered
    /// FIRST and an exact-name pattern with greater permissions
    /// SECOND must resolve to the exact pattern's permissions.
    #[test]
    fn permission_exact_match_priority_exact_beats_earlier_wildcard() {
        let token = token_with(&[("my-*", lesser()), ("my-cache", greater())]);
        let cache = CacheName::new("my-cache").unwrap();
        let resolved = token.get_permission_for_cache(&cache);
        assert_eq!(resolved, greater());
        assert!(resolved.push && resolved.delete);
    }

    /// Fall-through: with no exact-name pattern present, first-match
    /// iteration over the patterns is unchanged (the first matching
    /// wildcard wins, not a later one).
    #[test]
    fn permission_exact_match_priority_fallthrough_first_match_without_exact() {
        let token = token_with(&[("my-*", lesser()), ("*-cache", greater())]);
        let cache = CacheName::new("my-cache").unwrap();
        let resolved = token.get_permission_for_cache(&cache);
        assert_eq!(resolved, lesser());
        assert!(!resolved.push && !resolved.delete);
    }

    /// Exact-only: a token carrying only the exact-name pattern
    /// resolves to that pattern's permissions, and an unrelated
    /// cache still resolves to the default (no permissions).
    #[test]
    fn permission_exact_match_priority_exact_only() {
        let token = token_with(&[("my-cache", greater())]);
        let cache = CacheName::new("my-cache").unwrap();
        assert_eq!(token.get_permission_for_cache(&cache), greater());
        let other = CacheName::new("other-cache").unwrap();
        assert_eq!(
            token.get_permission_for_cache(&other),
            CachePermission::default()
        );
    }
}
