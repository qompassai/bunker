//! SHA-256 hashes in the Nix encodings (typed base16 / typed base32).

use serde::{de, ser, Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A hash. Only SHA-256 exists in the Nix binary cache protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hash {
    Sha256([u8; 32]),
}

impl Hash {
    pub fn sha256_from_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Self::Sha256(hasher.finalize().into())
    }

    /// Parses a typed hash string (`sha256:<hex>` or `sha256:<base32>`).
    pub fn from_typed(s: &str) -> anyhow::Result<Self> {
        let (typ, hash) = s
            .split_once(':')
            .ok_or_else(|| anyhow::anyhow!("The string lacks a colon separator."))?;
        if typ != "sha256" {
            anyhow::bail!("Hash algorithm {typ} is not supported.");
        }
        let v = decode_hash(hash)?;
        Ok(Self::Sha256(
            v.try_into()
                .map_err(|_| anyhow::anyhow!("Invalid hash length"))?,
        ))
    }

    pub fn to_typed_base32(&self) -> String {
        format!("sha256:{}", self.to_base32())
    }

    /// The canonical database representation: `sha256:<hex>`.
    pub fn to_typed_base16(&self) -> String {
        format!("sha256:{}", hex::encode(self.data()))
    }

    pub fn to_base32(&self) -> String {
        nix_base32::to_nix_base32(self.data())
    }

    pub fn data(&self) -> &[u8; 32] {
        match self {
            Self::Sha256(d) => d,
        }
    }
}

fn decode_hash(s: &str) -> anyhow::Result<Vec<u8>> {
    let v = if s.len() == 64 {
        hex::decode(s)?
    } else if s.len() == 52 {
        nix_base32::from_nix_base32(s).ok_or_else(|| anyhow::anyhow!("Invalid base32 hash."))?
    } else {
        anyhow::bail!(
            "Invalid length for SHA-256 string: Must be either 64 (hexadecimal) or 52 (base32), got {}.",
            s.len()
        );
    };
    if v.len() != 32 {
        anyhow::bail!("Invalid hash length");
    }
    Ok(v)
}

impl<'de> Deserialize<'de> for Hash {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        use de::Error;
        String::deserialize(deserializer)
            .and_then(|s| Self::from_typed(&s).map_err(|e| Error::custom(e.to_string())))
    }
}

impl Serialize for Hash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: ser::Serializer,
    {
        serializer.serialize_str(&self.to_typed_base16())
    }
}
