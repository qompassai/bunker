//! Object signing: classical Ed25519 Nix keys and hybrid
//! Ed25519 + ML-DSA-65 keys, both in the canonical Nix string format
//! `{keyName}:{base64Payload}`.
//!
//! Hybrid attestations follow the LAMPS composite construction in an
//! SSHSIG-shaped envelope (F-1 landing, 2026-12-09; construction of
//! record: `~/workspace/bunker-openssh-pqc-spike-20261209/SPIKE.md`).
//! Neither key half signs the payload directly. Both sign the message
//! representative
//! `M' = "CompositeAlgorithmSignatures2025" || LABEL || len(ctx) || ctx || SHA512(M)`,
//! where `M` is the SSHSIG signed data over the payload, `LABEL` is
//! [`HYBRID_COMPOSITE_LABEL`], and `ctx` is empty; the ML-DSA-65 half
//! additionally carries `LABEL` as its FIPS 204 context string. The
//! emitted signature string's payload is the SSHSIG envelope itself,
//! so any FIPS 204 + Ed25519 stack can verify an attestation from the
//! published constructions alone, with no bunker code in the loop.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_compact::{KeyPair, PublicKey, Signature};
use ml_dsa::{
    Generate as _, Keypair as _, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use serde::{de, Deserialize, Serialize};
use sha2::{Digest as _, Sha512};

/// Length of the composite signature blob inside the SSHSIG envelope:
/// the 3,309-byte ML-DSA-65 signature followed by the 64-byte Ed25519
/// signature (LAMPS order).
pub const HYBRID_SIG_LEN: usize = 3309 + 64;
pub const HYBRID_KEYPAIR_LEN: usize = 64 + 32;
pub const HYBRID_PUBKEY_LEN: usize = 32 + 1952;
/// Wire algorithm name of the hybrid composite inside the SSHSIG
/// envelope. Bunker's dialect follows OpenSSH's naming pattern
/// (`ssh-mldsa44-ed25519`); no OpenSSH release ships the 65 composite
/// yet, so this name is bunker's own until the SSHM draft line settles.
pub const HYBRID_ALG_NAME: &str = "ssh-mldsa65-ed25519";
/// LAMPS composite-signature label for ML-DSA-65 + Ed25519/SHA-512.
/// Doubles as the ML-DSA context string.
pub const HYBRID_COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Domain-separation prefix of the LAMPS message representative.
pub const HYBRID_COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// SSHSIG namespace the hybrid attestation is bound to.
pub const HYBRID_SSHSIG_NAMESPACE: &str = "bunker";
/// SSHSIG hash algorithm name (SHA-512).
pub const HYBRID_SSHSIG_HASH_ALG: &str = "sha512";
/// Total length of the SSHSIG envelope emitted as a hybrid signature
/// payload: magic (6) + version (4) + public-key field (4 + (4 + 19) +
/// (4 + 1984)) + namespace (4 + 6) + reserved (4) + hash-algorithm
/// (4 + 6) + hash (4 + 64) + signature field (4 + (4 + 19) + (4 +
/// 3373)) = 5,521 bytes. All fields are fixed-size for this
/// algorithm, so the envelope length is a constant.
pub const HYBRID_ATTESTATION_LEN: usize = 5521;
/// SLH-DSA (FIPS 205) parameter set of record: SLH-DSA-SHA2-128f.
/// Secret key 64 B, public key 32 B, signature 17,088 B.
pub const SLHDSA_SIG_LEN: usize = 17088;
pub const SLHDSA_KEYPAIR_LEN: usize = 64;
pub const SLHDSA_PUBKEY_LEN: usize = 32;

/// Appends an SSH wire string (uint32 big-endian length prefix + bytes).
fn ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

/// The SSHSIG signed data `M` for a payload hash, per PROTOCOL.sshsig:
/// `"SSHSIG" || string(namespace) || string(reserved) ||
/// string(hash_algorithm) || string(H(payload))`.
fn sshsig_signed_data(namespace: &str, reserved: &[u8], hash_alg: &str, hash: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(98);
    m.extend_from_slice(b"SSHSIG");
    ssh_string(&mut m, namespace.as_bytes());
    ssh_string(&mut m, reserved);
    ssh_string(&mut m, hash_alg.as_bytes());
    ssh_string(&mut m, hash);
    m
}

/// The LAMPS message representative `M'` both hybrid halves sign:
/// `PREFIX || LABEL || len(ctx) || ctx || SHA512(M)` with empty `ctx`.
fn composite_m_prime(signed_data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(127);
    m.extend_from_slice(HYBRID_COMPOSITE_PREFIX);
    m.extend_from_slice(HYBRID_COMPOSITE_LABEL);
    m.push(0); // len(ctx); ctx is the empty string in this construction
    m.extend_from_slice(&Sha512::digest(signed_data));
    m
}

/// Builds the SSHSIG envelope for a hybrid attestation over `message`:
/// the public-key blob carries the LAMPS-order key (ML-DSA-65 public
/// key || Ed25519 public key), the signature blob the LAMPS-order
/// composite signature (ML-DSA-65 || Ed25519).
fn hybrid_envelope(
    lamps_pubkey: &[u8],
    message: &[u8],
    lamps_sig: &[u8],
) -> Vec<u8> {
    let hash = Sha512::digest(message);
    let mut env = Vec::with_capacity(HYBRID_ATTESTATION_LEN);
    env.extend_from_slice(b"SSHSIG");
    env.extend_from_slice(&1u32.to_be_bytes()); // SSHSIG version 1
    let mut key_blob = Vec::with_capacity(2011);
    ssh_string(&mut key_blob, HYBRID_ALG_NAME.as_bytes());
    ssh_string(&mut key_blob, lamps_pubkey);
    ssh_string(&mut env, &key_blob);
    ssh_string(&mut env, HYBRID_SSHSIG_NAMESPACE.as_bytes());
    ssh_string(&mut env, b""); // reserved
    ssh_string(&mut env, HYBRID_SSHSIG_HASH_ALG.as_bytes());
    ssh_string(&mut env, &hash);
    let mut sig_blob = Vec::with_capacity(3400);
    ssh_string(&mut sig_blob, HYBRID_ALG_NAME.as_bytes());
    ssh_string(&mut sig_blob, lamps_sig);
    ssh_string(&mut env, &sig_blob);
    debug_assert_eq!(env.len(), HYBRID_ATTESTATION_LEN);
    env
}

/// A strict cursor over an SSHSIG envelope: every field must parse
/// and the buffer must be consumed exactly.
struct SshSigReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SshSigReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> anyhow::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| anyhow::anyhow!("Hybrid attestation envelope is truncated"))?;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn string(&mut self) -> anyhow::Result<&'a [u8]> {
        let len = u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize;
        self.take(len)
    }

    fn finish(self) -> anyhow::Result<()> {
        if self.pos != self.buf.len() {
            anyhow::bail!("Hybrid attestation envelope has trailing bytes");
        }
        Ok(())
    }
}

/// A parsed hybrid SSHSIG envelope. Namespace, reserved, and
/// hash-algorithm fields are validated at parse time and not kept;
/// the hash field is checked against the message by the caller.
struct HybridEnvelope<'a> {
    reserved: &'a [u8],
    hash: &'a [u8],
    lamps_sig: &'a [u8],
}

fn parse_hybrid_envelope<'a>(
    bytes: &'a [u8],
    expected_lamps_pubkey: &[u8],
) -> anyhow::Result<HybridEnvelope<'a>> {
    let mut r = SshSigReader::new(bytes);
    if r.take(6)? != b"SSHSIG" {
        anyhow::bail!("Hybrid attestation lacks the SSHSIG magic");
    }
    if u32::from_be_bytes(r.take(4)?.try_into().unwrap()) != 1 {
        anyhow::bail!("Hybrid attestation has an unsupported SSHSIG version");
    }
    let mut key_blob = SshSigReader::new(r.string()?);
    if key_blob.string()? != HYBRID_ALG_NAME.as_bytes() {
        anyhow::bail!("Hybrid attestation names a different algorithm");
    }
    if key_blob.string()? != expected_lamps_pubkey {
        anyhow::bail!("Hybrid attestation is bound to a different public key");
    }
    key_blob.finish()?;
    let namespace = r.string()?;
    if namespace != HYBRID_SSHSIG_NAMESPACE.as_bytes() {
        anyhow::bail!("Hybrid attestation has the wrong namespace");
    }
    let reserved = r.string()?;
    if !reserved.is_empty() {
        anyhow::bail!("Hybrid attestation has a non-empty reserved field");
    }
    let hash_alg = r.string()?;
    if hash_alg != HYBRID_SSHSIG_HASH_ALG.as_bytes() {
        anyhow::bail!("Hybrid attestation names a different hash algorithm");
    }
    let hash = r.string()?;
    let mut sig_blob = SshSigReader::new(r.string()?);
    if sig_blob.string()? != HYBRID_ALG_NAME.as_bytes() {
        anyhow::bail!("Hybrid attestation signature names a different algorithm");
    }
    let lamps_sig = sig_blob.string()?;
    if lamps_sig.len() != HYBRID_SIG_LEN {
        anyhow::bail!("Hybrid attestation signature has the wrong length");
    }
    sig_blob.finish()?;
    r.finish()?;
    Ok(HybridEnvelope {
        reserved,
        hash,
        lamps_sig,
    })
}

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
/// followed by the 32-byte ML-DSA-65 seed. The public-key export is
/// unchanged by the F-1 construction change: the 32-byte Ed25519
/// public key followed by the 1,952-byte ML-DSA-65 public key.
///
/// A signature is an SSHSIG envelope (see the module docs): both
/// halves sign the LAMPS message representative `M'` over the
/// payload — never the payload itself — and the ML-DSA-65 half
/// carries the composite label as its FIPS 204 context. The envelope
/// embeds the LAMPS-order key and signature blobs (ML-DSA-65 first).
/// Verification requires both halves.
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

    /// The LAMPS-order public key blob (ML-DSA-65 || Ed25519) the
    /// SSHSIG envelope carries.
    fn lamps_pubkey(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HYBRID_PUBKEY_LEN);
        bytes.extend_from_slice(self.mldsa.verifying_key().encode().as_slice());
        bytes.extend_from_slice(&self.ed25519.pk[..]);
        bytes
    }

    pub fn sign(&self, message: &[u8]) -> String {
        let hash = Sha512::digest(message);
        let signed_data = sshsig_signed_data(
            HYBRID_SSHSIG_NAMESPACE,
            b"",
            HYBRID_SSHSIG_HASH_ALG,
            &hash,
        );
        let m_prime = composite_m_prime(&signed_data);
        let ed_sig = self.ed25519.sk.sign(&m_prime, None);
        // The deterministic FIPS 204 variant: attestation bytes are a
        // pure function of key + payload, and the serving path gains
        // no RNG dependency. The context is the composite label.
        let mldsa_sig: MlDsaSignature<MlDsa65> = self
            .mldsa
            .expanded_key()
            .sign_deterministic(&m_prime, HYBRID_COMPOSITE_LABEL)
            .expect("ML-DSA-65 signing cannot fail for a 30-byte context");
        let mut lamps_sig = Vec::with_capacity(HYBRID_SIG_LEN);
        lamps_sig.extend_from_slice(mldsa_sig.encode().as_slice());
        lamps_sig.extend_from_slice(&ed_sig[..]);
        let envelope = hybrid_envelope(&self.lamps_pubkey(), message, &lamps_sig);
        format!("{}:{}", self.name, BASE64.encode(envelope))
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

    /// The LAMPS-order public key blob (ML-DSA-65 || Ed25519) the
    /// SSHSIG envelope must be bound to.
    fn lamps_pubkey(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(HYBRID_PUBKEY_LEN);
        bytes.extend_from_slice(self.mldsa.encode().as_slice());
        bytes.extend_from_slice(&self.ed25519[..]);
        bytes
    }

    pub fn verify(&self, message: &[u8], signature: &str) -> anyhow::Result<()> {
        let (_, bytes) = decode_string(signature, HYBRID_ATTESTATION_LEN, Some(&self.name))?;
        let envelope = parse_hybrid_envelope(&bytes, &self.lamps_pubkey())?;
        // The envelope is bound to this exact payload: a signature
        // transplanted onto another message fails here, before any
        // cryptographic check.
        if envelope.hash != Sha512::digest(message).as_slice() {
            anyhow::bail!("Hybrid signature verification failed: payload hash mismatch");
        }
        // Namespace and hash algorithm were checked against the
        // constants at parse time; the reserved field is empty.
        let signed_data = sshsig_signed_data(
            HYBRID_SSHSIG_NAMESPACE,
            envelope.reserved,
            HYBRID_SSHSIG_HASH_ALG,
            envelope.hash,
        );
        let m_prime = composite_m_prime(&signed_data);
        let encoded: [u8; 3309] = envelope.lamps_sig[..3309].try_into().unwrap();
        let mldsa_sig = MlDsaSignature::<MlDsa65>::decode(&encoded.into())
            .ok_or_else(|| anyhow::anyhow!("Hybrid signature verification failed: mldsa65"))?;
        let ed_sig = Signature::from_slice(&envelope.lamps_sig[3309..])?;
        let ed_ok = self.ed25519.verify(&m_prime, &ed_sig).is_ok();
        let mldsa_ok =
            self.mldsa
                .verify_with_context(&m_prime, HYBRID_COMPOSITE_LABEL, &mldsa_sig);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope_bytes(signature: &str) -> Vec<u8> {
        let payload = signature.split_once(':').unwrap().1;
        BASE64.decode(payload).unwrap()
    }

    fn resign(name: &str, bytes: &[u8]) -> String {
        format!("{name}:{}", BASE64.encode(bytes))
    }

    #[test]
    fn hybrid_round_trip_and_envelope_shape() {
        let keypair = HybridKeypair::generate("test-hybrid").unwrap();
        // Key formats are unchanged by the construction change.
        let secret = keypair.export_keypair();
        assert_eq!(
            BASE64
                .decode(secret.split_once(':').unwrap().1)
                .unwrap()
                .len(),
            HYBRID_KEYPAIR_LEN
        );
        let keypair = HybridKeypair::from_str(&secret).unwrap();
        let public = HybridPublicKey::from_str(&keypair.export_public_key()).unwrap();

        let sig = keypair.sign(b"narinfo fingerprint payload");
        let bytes = envelope_bytes(&sig);
        assert_eq!(bytes.len(), HYBRID_ATTESTATION_LEN);
        assert_eq!(&bytes[..6], b"SSHSIG");
        public
            .verify(b"narinfo fingerprint payload", &sig)
            .unwrap();
        keypair.verify(b"narinfo fingerprint payload", &sig).unwrap();
        // Deterministic ML-DSA: signing is a pure function of
        // key + payload.
        assert_eq!(sig, keypair.sign(b"narinfo fingerprint payload"));
    }

    #[test]
    fn hybrid_rejects_other_payload_and_other_key() {
        let keypair = HybridKeypair::generate("test-hybrid").unwrap();
        let public = keypair.to_public_key();
        let sig = keypair.sign(b"payload one");
        // Transplanted onto another payload: the envelope hash binds
        // it, so this fails before any cryptographic check.
        let err = public.verify(b"payload two", &sig).unwrap_err();
        assert!(err.to_string().contains("payload hash mismatch"), "{err}");
        // A different key cannot verify it (envelope key binding).
        let other = HybridKeypair::generate("test-hybrid").unwrap();
        assert!(other.to_public_key().verify(b"payload one", &sig).is_err());
    }

    #[test]
    fn hybrid_rejects_legacy_blob_and_each_broken_half() {
        let keypair = HybridKeypair::generate("test-hybrid").unwrap();
        let public = keypair.to_public_key();
        // The pre-F-1 bare 3,373-byte blob is not an attestation.
        let legacy = resign("test-hybrid", &vec![0u8; HYBRID_SIG_LEN]);
        assert!(public.verify(b"payload", &legacy).is_err());

        let sig = keypair.sign(b"payload");
        let bytes = envelope_bytes(&sig);
        // Envelope offsets are fixed by the format: the signature
        // blob's bytes start at 2148 (ML-DSA-65 half) and the
        // Ed25519 half at 2148 + 3309.
        let mut bad_mldsa = bytes.clone();
        bad_mldsa[2148 + 100] ^= 0xff;
        let err = public
            .verify(b"payload", &resign("test-hybrid", &bad_mldsa))
            .unwrap_err();
        assert!(err.to_string().contains("mldsa65"), "{err}");

        let mut bad_ed = bytes.clone();
        bad_ed[2148 + 3309 + 10] ^= 0xff;
        let err = public
            .verify(b"payload", &resign("test-hybrid", &bad_ed))
            .unwrap_err();
        assert!(err.to_string().contains("ed25519"), "{err}");

        // A corrupted namespace is a structural rejection.
        let mut bad_ns = bytes;
        bad_ns[2029] ^= 0xff;
        assert!(public
            .verify(b"payload", &resign("test-hybrid", &bad_ns))
            .is_err());
    }
}
