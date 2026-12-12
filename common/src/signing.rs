//! Object signing: classical Ed25519 Nix keys and hybrid
//! Ed25519 + ML-DSA-65 keys, both in the canonical Nix string format
//! `{keyName}:{base64Payload}`.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_compact::{KeyPair, PublicKey, Signature};
use ml_dsa::{
    Generate as _, Keypair as _, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use serde::{de, Deserialize, Serialize};
use signature::{Signer as _, Verifier as _};

pub const HYBRID_SIG_LEN: usize = 64 + 3309;
pub const HYBRID_KEYPAIR_LEN: usize = 64 + 32;
pub const HYBRID_PUBKEY_LEN: usize = 32 + 1952;
/// SLH-DSA (FIPS 205) parameter set of record: SLH-DSA-SHA2-128f.
/// Secret key 64 B, public key 32 B, signature 17,088 B.
pub const SLHDSA_SIG_LEN: usize = 17088;
pub const SLHDSA_KEYPAIR_LEN: usize = 64;
pub const SLHDSA_PUBKEY_LEN: usize = 32;

fn validate_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty() || name.contains(':') {
        anyhow::bail!("Invalid signing key name \"{name}\".");
    }
    Ok(())
}

/// Decodes a `{name}:{base64}` string with an exact payload length.
fn decode_string<'s>(
    s: &'s str,
    expected_len: usize,
    expected_name: Option<&str>,
) -> anyhow::Result<(&'s str, Vec<u8>)> {
    let colon = s
        .find(':')
        .ok_or_else(|| anyhow::anyhow!("The string lacks a colon separator."))?;
    let name = &s[..colon];
    validate_name(name)?;
    if let Some(expected) = expected_name {
        if expected != name {
            anyhow::bail!(
                "The string has a wrong key name attached to it: Our name is \"{expected}\" and the string has \"{name}\""
            );
        }
    }
    let bytes = BASE64.decode(&s[colon + 1..])?;
    if bytes.len() != expected_len {
        anyhow::bail!(
            "Invalid base64 payload length: Expected {expected_len}, got {}",
            bytes.len()
        );
    }
    Ok((name, bytes))
}

/// An Ed25519 keypair for signing, in the Nix canonical format.
#[derive(Debug, Clone)]
pub struct NixKeypair {
    name: String,
    keypair: KeyPair,
}

impl NixKeypair {
    pub fn generate(name: &str) -> anyhow::Result<Self> {
        validate_name(name)?;
        Ok(Self {
            name: name.to_string(),
            keypair: KeyPair::generate(),
        })
    }

    pub fn from_str(keypair: &str) -> anyhow::Result<Self> {
        let (name, bytes) = decode_string(keypair, KeyPair::BYTES, None)?;
        let keypair = KeyPair::from_slice(&bytes)?;
        Ok(Self {
            name: name.to_string(),
            keypair,
        })
    }

    /// Canonical keypair string: base64 of the 64-byte keypair.
    pub fn export_keypair(&self) -> String {
        format!("{}:{}", self.name, BASE64.encode(*self.keypair))
    }

    pub fn export_public_key(&self) -> String {
        format!("{}:{}", self.name, BASE64.encode(*self.keypair.pk))
    }

    pub fn to_public_key(&self) -> NixPublicKey {
        NixPublicKey {
            name: self.name.clone(),
            public: self.keypair.pk,
        }
    }

    pub fn sign(&self, message: &[u8]) -> String {
        let bytes = self.keypair.sk.sign(message, None);
        format!("{}:{}", self.name, BASE64.encode(bytes))
    }

    pub fn verify(&self, message: &[u8], signature: &str) -> anyhow::Result<()> {
        self.to_public_key().verify(message, signature)
    }
}

impl<'de> Deserialize<'de> for NixKeypair {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        use de::Error;
        String::deserialize(deserializer)
            .and_then(|s| Self::from_str(&s).map_err(|e| Error::custom(e.to_string())))
    }
}

impl Serialize for NixKeypair {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.export_keypair())
    }
}

/// An Ed25519 public key for verification.
#[derive(Debug, Clone)]
pub struct NixPublicKey {
    name: String,
    public: PublicKey,
}

impl NixPublicKey {
    pub fn from_str(public_key: &str) -> anyhow::Result<Self> {
        let (name, bytes) = decode_string(public_key, PublicKey::BYTES, None)?;
        let public = PublicKey::from_slice(&bytes)?;
        Ok(Self {
            name: name.to_string(),
            public,
        })
    }

    pub fn export(&self) -> String {
        format!("{}:{}", self.name, BASE64.encode(*self.public))
    }

    pub fn verify(&self, message: &[u8], signature: &str) -> anyhow::Result<()> {
        let (_, bytes) = decode_string(signature, Signature::BYTES, Some(&self.name))?;
        let bytes: [u8; Signature::BYTES] = bytes.try_into().unwrap();
        let signature = Signature::from_slice(&bytes)?;
        self.public.verify(message, &signature)?;
        Ok(())
    }
}

/// A hybrid Ed25519 + ML-DSA-65 keypair.
///
/// The secret export is 96 bytes: the 64-byte Ed25519 keypair
/// followed by the 32-byte ML-DSA-65 seed. A signature is 3,373
/// bytes: the 64-byte Ed25519 signature followed by the 3,309-byte
/// ML-DSA-65 signature. Verification requires both halves.
#[derive(Debug)]
pub struct HybridKeypair {
    name: String,
    ed25519: KeyPair,
    mldsa: MlDsaSigningKey<MlDsa65>,
}

impl HybridKeypair {
    pub fn generate(name: &str) -> anyhow::Result<Self> {
        validate_name(name)?;
        Ok(Self {
            name: name.to_string(),
            ed25519: KeyPair::generate(),
            mldsa: MlDsaSigningKey::<MlDsa65>::generate(),
        })
    }

    pub fn from_str(keypair: &str) -> anyhow::Result<Self> {
        let (name, bytes) = decode_string(keypair, HYBRID_KEYPAIR_LEN, None)?;
        let ed25519 = KeyPair::from_slice(&bytes[..64])?;
        let seed: [u8; 32] = bytes[64..].try_into().unwrap();
        let mldsa = MlDsaSigningKey::<MlDsa65>::from_seed(&seed.into());
        Ok(Self {
            name: name.to_string(),
            ed25519,
            mldsa,
        })
    }

    pub fn export_keypair(&self) -> String {
        let mut bytes = Vec::with_capacity(HYBRID_KEYPAIR_LEN);
        bytes.extend_from_slice(&self.ed25519[..]);
        bytes.extend_from_slice(self.mldsa.to_seed().as_slice());
        format!("{}:{}", self.name, BASE64.encode(bytes))
    }

    pub fn export_public_key(&self) -> String {
        self.to_public_key().export()
    }

    pub fn to_public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            name: self.name.clone(),
            ed25519: self.ed25519.pk,
            mldsa: self.mldsa.verifying_key(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn sign(&self, message: &[u8]) -> String {
        let ed_sig = self.ed25519.sk.sign(message, None);
        let mldsa_sig: MlDsaSignature<MlDsa65> = self.mldsa.sign(message);
        let mut bytes = Vec::with_capacity(HYBRID_SIG_LEN);
        bytes.extend_from_slice(&ed_sig[..]);
        bytes.extend_from_slice(mldsa_sig.encode().as_slice());
        format!("{}:{}", self.name, BASE64.encode(bytes))
    }

    pub fn verify(&self, message: &[u8], signature: &str) -> anyhow::Result<()> {
        self.to_public_key().verify(message, signature)
    }
}

/// A hybrid Ed25519 + ML-DSA-65 public key (1,984 bytes of payload).
#[derive(Debug, Clone)]
pub struct HybridPublicKey {
    name: String,
    ed25519: PublicKey,
    mldsa: MlDsaVerifyingKey<MlDsa65>,
}

impl HybridPublicKey {
    pub fn from_str(public_key: &str) -> anyhow::Result<Self> {
        let (name, bytes) = decode_string(public_key, HYBRID_PUBKEY_LEN, None)?;
        let ed25519 = PublicKey::from_slice(&bytes[..32])?;
        let mldsa = MlDsaVerifyingKey::<MlDsa65>::decode(
            bytes[32..].try_into().expect("payload length checked"),
        );
        Ok(Self {
            name: name.to_string(),
            ed25519,
            mldsa,
        })
    }

    pub fn export(&self) -> String {
        let mut bytes = Vec::with_capacity(HYBRID_PUBKEY_LEN);
        bytes.extend_from_slice(&self.ed25519[..]);
        bytes.extend_from_slice(self.mldsa.encode().as_slice());
        format!("{}:{}", self.name, BASE64.encode(bytes))
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn verify(&self, message: &[u8], signature: &str) -> anyhow::Result<()> {
        let (_, bytes) = decode_string(signature, HYBRID_SIG_LEN, Some(&self.name))?;
        let ed_sig = Signature::from_slice(&bytes[..64])?;
        let encoded: [u8; 3309] = bytes[64..].try_into().unwrap();
        let mldsa_sig = MlDsaSignature::<MlDsa65>::decode(&encoded.into())
            .ok_or_else(|| anyhow::anyhow!("Hybrid signature verification failed: mldsa65"))?;
        let ed_ok = self.ed25519.verify(message, &ed_sig).is_ok();
        let mldsa_ok = self.mldsa.verify(message, &mldsa_sig).is_ok();
        match (ed_ok, mldsa_ok) {
            (true, true) => Ok(()),
            (false, _) => anyhow::bail!("Hybrid signature verification failed: ed25519"),
            (_, false) => anyhow::bail!("Hybrid signature verification failed: mldsa65"),
        }
    }
}

/// An SLH-DSA (SPHINCS+, FIPS 205) keypair, parameter set
/// SLH-DSA-SHA2-128f, in the same `name:base64` string format as
/// the other key types. The secret export is the 64-byte FIPS 205
/// secret key; a signature is 17,088 bytes.
#[derive(Debug)]
pub struct SlhDsaKeypair {
    name: String,
    signing_key: slh_dsa::SigningKey<slh_dsa::Sha2_128f>,
}

impl SlhDsaKeypair {
    pub fn generate(name: &str) -> anyhow::Result<Self> {
        validate_name(name)?;
        Ok(Self {
            name: name.to_string(),
            signing_key: slh_dsa::SigningKey::<slh_dsa::Sha2_128f>::new(&mut rand_core::OsRng),
        })
    }

    pub fn from_str(keypair: &str) -> anyhow::Result<Self> {
        let (name, bytes) = decode_string(keypair, SLHDSA_KEYPAIR_LEN, None)?;
        let signing_key = slh_dsa::SigningKey::<slh_dsa::Sha2_128f>::try_from(bytes.as_slice())
            .map_err(|_| anyhow::anyhow!("Invalid SLH-DSA secret key payload"))?;
        Ok(Self { name: name.to_string(), signing_key })
    }

    pub fn export_keypair(&self) -> String {
        format!("{}:{}", self.name, BASE64.encode(self.signing_key.to_vec()))
    }

    pub fn export_public_key(&self) -> String {
        self.to_public_key().export()
    }

    pub fn to_public_key(&self) -> SlhDsaPublicKey {
        let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_128f> = self.signing_key.as_ref();
        SlhDsaPublicKey {
            name: self.name.clone(),
            bytes: vk.to_vec().try_into().expect("SLH-DSA public key is 32 bytes"),
        }
    }

    pub fn name(&self) -> &str { &self.name }

    pub fn sign(&self, message: &[u8]) -> String {
        use slh_dsa::signature::Signer as _;
        let sig: slh_dsa::Signature<slh_dsa::Sha2_128f> =
            self.signing_key.try_sign(message).expect("SLH-DSA signing cannot fail for a bounded message");
        format!("{}:{}", self.name, BASE64.encode(sig.to_vec()))
    }

    pub fn verify(&self, message: &[u8], signature: &str) -> anyhow::Result<()> {
        self.to_public_key().verify(message, signature)
    }
}

/// An SLH-DSA public key (32 bytes of payload).
#[derive(Debug, Clone)]
pub struct SlhDsaPublicKey {
    name: String,
    bytes: [u8; SLHDSA_PUBKEY_LEN],
}

impl SlhDsaPublicKey {
    pub fn from_str(public_key: &str) -> anyhow::Result<Self> {
        let (name, bytes) = decode_string(public_key, SLHDSA_PUBKEY_LEN, None)?;
        let arr: [u8; SLHDSA_PUBKEY_LEN] = bytes.try_into().unwrap();
        // Validate by construction: the payload must parse as a key.
        slh_dsa::VerifyingKey::<slh_dsa::Sha2_128f>::try_from(&arr[..])
            .map_err(|_| anyhow::anyhow!("Invalid SLH-DSA public key payload"))?;
        Ok(Self { name: name.to_string(), bytes: arr })
    }

    pub fn export(&self) -> String {
        format!("{}:{}", self.name, BASE64.encode(self.bytes))
    }

    pub fn name(&self) -> &str { &self.name }

    pub fn verify(&self, message: &[u8], signature: &str) -> anyhow::Result<()> {
        use slh_dsa::signature::Verifier as _;
        let (_, bytes) = decode_string(signature, SLHDSA_SIG_LEN, Some(&self.name))?;
        let sig = slh_dsa::Signature::<slh_dsa::Sha2_128f>::try_from(bytes.as_slice())
            .map_err(|_| anyhow::anyhow!("Invalid SLH-DSA signature payload"))?;
        let verifying_key = slh_dsa::VerifyingKey::<slh_dsa::Sha2_128f>::try_from(&self.bytes[..])
            .map_err(|_| anyhow::anyhow!("Invalid SLH-DSA public key payload"))?;
        verifying_key.verify(message, &sig)
            .map_err(|_| anyhow::anyhow!("SLH-DSA signature verification failed"))
    }
}
