//! Cache names and cache name patterns.
//!
//! Names are up to 50 characters of ASCII alphanumerics, `-`, `_` and
//! `+`, starting with an alphanumeric. Patterns additionally allow
//! `*` wildcards.

use std::fmt;
use std::str::FromStr;

use serde::{de, Deserialize, Serialize};

pub const MAX_NAME_LENGTH: usize = 50;

fn validate(name: &str, allow_wildcards: bool) -> anyhow::Result<()> {
    let valid = !name.is_empty()
        && name.len() <= MAX_NAME_LENGTH
        && name.chars().enumerate().all(|(i, c)| {
            if c.is_ascii_alphanumeric() {
                true
            } else if i == 0 {
                allow_wildcards && c == '*'
            } else {
                matches!(c, '-' | '_' | '+') || (allow_wildcards && c == '*')
            }
        });
    if valid {
        Ok(())
    } else {
        anyhow::bail!("Invalid cache name: {name}")
    }
}

/// The name of a binary cache.
#[derive(Serialize, Clone, Debug, Hash, Eq, PartialEq)]
#[serde(transparent)]
pub struct CacheName(String);

impl CacheName {
    pub fn new(name: impl Into<String>) -> anyhow::Result<Self> {
        let name = name.into();
        validate(&name, false)?;
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn to_pattern(&self) -> CacheNamePattern {
        CacheNamePattern(self.0.clone())
    }
}

impl<'de> Deserialize<'de> for CacheName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        use de::Error;
        String::deserialize(deserializer)
            .and_then(|s| Self::new(s).map_err(|e| Error::custom(e.to_string())))
    }
}

impl fmt::Display for CacheName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CacheName {
    type Err = anyhow::Error;

    fn from_str(name: &str) -> anyhow::Result<Self> {
        Self::new(name.to_owned())
    }
}

/// A pattern of cache names, possibly containing `*` wildcards.
#[derive(Serialize, Clone, Debug, Hash, Eq, PartialEq)]
#[serde(transparent)]
pub struct CacheNamePattern(String);

impl CacheNamePattern {
    pub fn new(pattern: impl Into<String>) -> anyhow::Result<Self> {
        let pattern = pattern.into();
        validate(&pattern, true)?;
        Ok(Self(pattern))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn matches(&self, name: &CacheName) -> bool {
        glob_match(&self.0, name.as_str())
    }
}

impl FromStr for CacheNamePattern {
    type Err = anyhow::Error;

    fn from_str(pattern: &str) -> anyhow::Result<Self> {
        Self::new(pattern.to_owned())
    }
}

impl<'de> Deserialize<'de> for CacheNamePattern {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        use de::Error;
        String::deserialize(deserializer)
            .and_then(|s| Self::new(s).map_err(|e| Error::custom(e.to_string())))
    }
}

/// Matches a pattern whose only wildcard is `*` (any run of chars).
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut retry) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            retry = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(star) = star {
            pi = star + 1;
            retry += 1;
            ti = retry;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// A fixed-length store path hash: 32 Nix base32 characters.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize)]
pub struct StorePathHash(String);

impl StorePathHash {
    pub fn new(hash: impl Into<String>) -> anyhow::Result<Self> {
        let hash = hash.into();
        if hash.len() != 32 {
            anyhow::bail!("Invalid store path hash {hash}: Hash is of invalid length");
        }
        if !hash
            .chars()
            .all(|c| "0123456789abcdfghijklmnpqrsvwxyz".contains(c))
        {
            anyhow::bail!("Invalid store path hash {hash}: Hash is of invalid format");
        }
        Ok(Self(hash))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StorePathHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for StorePathHash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        use de::Error;
        String::deserialize(deserializer)
            .and_then(|s| Self::new(s).map_err(|e| Error::custom(e.to_string())))
    }
}

/// Validates a store path base name (`<hash>-<name>`).
pub fn validate_store_base_name(base_name: &str) -> anyhow::Result<()> {
    let (hash, rest) = base_name
        .split_once('-')
        .ok_or_else(|| anyhow::anyhow!("Invalid store path name {base_name}"))?;
    StorePathHash::new(hash.to_owned())?;
    if rest.is_empty()
        || !rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.' | '_' | '?' | '='))
    {
        anyhow::bail!("Invalid store path name {base_name}");
    }
    Ok(())
}
