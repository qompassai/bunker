use super::*;

use std::path::Path;

use bunker::signing::NixPublicKey;

#[test]
fn test_basic() {
    let s = r#"
StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
URL: nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
Deriver: vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv
Sig: cache.nixos.org-1:lo9EfNIL4eGRuNh7DTbAAffWPpI2SlYC/8uP7JnhgmfRIUNGhSbFe8qEaKN0mFS02TuhPpXFPNtRkFcCp0hGAQ==
    "#;

    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");

    fn verify_narinfo(narinfo: &NarInfo) {
        assert_eq!(
            Path::new("/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10"),
            narinfo.store_path
        );
        assert_eq!(Some(Path::new("/nix/store")), narinfo.store_dir());
        assert_eq!(
            "nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz",
            narinfo.url
        );
        assert_eq!(Compression::Xz, narinfo.compression);
        assert_eq!(
            "sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9",
            narinfo.file_hash.as_ref().unwrap().to_typed_base32()
        );
        assert_eq!(Some(41104), narinfo.file_size);
        assert_eq!(
            "sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci",
            narinfo.nar_hash.to_typed_base32()
        );
        assert_eq!(206104, narinfo.nar_size);
        assert_eq!(
            vec![
                "563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56",
                "xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10",
            ],
            narinfo.references
        );
        assert_eq!(
            Some("vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv".to_string()),
            narinfo.deriver
        );
        assert_eq!(Some("cache.nixos.org-1:lo9EfNIL4eGRuNh7DTbAAffWPpI2SlYC/8uP7JnhgmfRIUNGhSbFe8qEaKN0mFS02TuhPpXFPNtRkFcCp0hGAQ==".to_string()), narinfo.signature);
    }

    verify_narinfo(&narinfo);

    let round_trip = narinfo.to_string().expect("Could not serialize narinfo");

    eprintln!("{}", round_trip);

    let reparse = NarInfo::from_str(&round_trip).expect("Could not re-parse serialized narinfo");

    verify_narinfo(&reparse);
}

#[test]
fn test_deriver() {
    let s = r#"
StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
URL: nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
Deriver: unknown-deriver
    "#;

    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");

    assert_eq!(None, narinfo.deriver);
}

#[test]
fn test_fingerprint() {
    let s = r#"
StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
URL: nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:91e129ac1959d062ad093d2b1f8b65afae0f712056fe3eac78ec530ff6a1bb9a
NarSize: 206104
References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
Deriver: vvb4wxmnjixmrkhmj2xb75z62hrr41i7-hello-2.10.drv
Sig: cache.nixos.org-1:lo9EfNIL4eGRuNh7DTbAAffWPpI2SlYC/8uP7JnhgmfRIUNGhSbFe8qEaKN0mFS02TuhPpXFPNtRkFcCp0hGAQ==
    "#;

    let correct_fingerprint = b"1;/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10;sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci;206104;/nix/store/563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56,/nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10";

    let public_key =
        NixPublicKey::from_str("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=")
            .expect("Could not import cache.nixos.org public key");

    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");

    let fingerprint = narinfo.fingerprint();

    eprintln!(
        "Expected: {}",
        String::from_utf8(correct_fingerprint.to_vec()).unwrap()
    );
    eprintln!(
        "  Actual: {}",
        String::from_utf8(fingerprint.clone()).unwrap()
    );

    assert_eq!(correct_fingerprint, fingerprint.as_slice());

    public_key
        .verify(&narinfo.fingerprint(), narinfo.signature().unwrap())
        .expect("Could not verify signature");
}

#[test]
fn store_dir_returns_none_for_empty_path() {
    // Adversarial: empty store path has no parent - must not panic
    let s = r#"
StorePath: 
URL: nar/test.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
    "#;
    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");
    assert_eq!(None, narinfo.store_dir());
}

#[test]
fn store_dir_returns_none_for_root_path() {
    // Adversarial: root path has no parent - must not panic
    let s = r#"
StorePath: /
URL: nar/test.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
    "#;
    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");
    assert_eq!(None, narinfo.store_dir());
}

#[test]
fn fingerprint_returns_empty_for_malformed_path() {
    // Validation: malformed path produces empty fingerprint, not panic
    let s = r#"
StorePath: 
URL: nar/test.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
    "#;
    let narinfo = NarInfo::from_str(s).expect("Could not parse narinfo");
    assert!(narinfo.fingerprint().is_empty());
}

// --- Dual-signing (F-1) ---

const DUAL_SIGN_MANIFEST: &str = r#"
StorePath: /nix/store/xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
URL: nar/0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9.nar.xz
Compression: xz
FileHash: sha256:0nqgf15qfiacfxrgm2wkw0gwwncjqqzzalj8rs14w9srkydkjsk9
FileSize: 41104
NarHash: sha256:16mvl7v0ylzcg2n3xzjn41qhzbmgcn5iyarx16nn5l2r36n2kqci
NarSize: 206104
References: 563528481rvhc5kxwipjmg6rqrl95mdx-glibc-2.33-56 xcp9cav49dmsjbwdjlmkjxj10gkpx553-hello-2.10
"#;

#[test]
fn dual_sign_emits_classical_primary_and_hybrid_extra() {
    // Validation: signing classically then hybrid yields a manifest
    // whose first Sig line verifies with the classical public key
    // (stock-Nix form) and whose second Sig line verifies as a hybrid
    // attestation over the same fingerprint.
    use bunker::signing::{HybridKeypair, HybridPublicKey};

    let classical = NixKeypair::generate("dual-test-1").expect("generate classical");
    let hybrid = HybridKeypair::generate("dual-test-hybrid-1").expect("generate hybrid");

    let mut narinfo = NarInfo::from_str(DUAL_SIGN_MANIFEST).expect("parse narinfo");
    narinfo.sign(&classical);
    narinfo.sign_hybrid(&hybrid);

    let serialized = narinfo.to_string().expect("serialize narinfo");
    let sig_lines: Vec<&str> = serialized
        .lines()
        .filter(|line| line.starts_with("Sig: "))
        .collect();
    assert_eq!(2, sig_lines.len(), "expected two Sig lines: {serialized}");

    let fingerprint = narinfo.fingerprint();
    NixPublicKey::from_str(&classical.export_public_key())
        .expect("classical public key")
        .verify(&fingerprint, narinfo.signature().unwrap())
        .expect("primary Sig must verify as classical Ed25519");
    assert_eq!(1, narinfo.extra_signatures.len());
    HybridPublicKey::from_str(&hybrid.export_public_key())
        .expect("hybrid public key")
        .verify(&fingerprint, &narinfo.extra_signatures[0])
        .expect("extra Sig must verify as hybrid");

    // Round-trip: parsing the serialized form recovers both signatures.
    let reparsed = NarInfo::from_str(&serialized).expect("reparse narinfo");
    assert_eq!(narinfo.signature, reparsed.signature);
    assert_eq!(narinfo.extra_signatures, reparsed.extra_signatures);
}

#[test]
fn sign_hybrid_alone_never_sets_primary_signature() {
    // Adversarial (the F-1 defect shape): hybrid signing on its own
    // must leave the primary signature unset, so no code path can
    // produce a hybrid-only narinfo by calling sign_hybrid alone.
    use bunker::signing::HybridKeypair;

    let hybrid = HybridKeypair::generate("dual-test-hybrid-2").expect("generate hybrid");
    let mut narinfo = NarInfo::from_str(DUAL_SIGN_MANIFEST).expect("parse narinfo");
    narinfo.sign_hybrid(&hybrid);

    assert!(narinfo.signature.is_none());
    assert_eq!(1, narinfo.extra_signatures.len());
}

#[test]
fn dual_sign_rejects_hybrid_signature_under_classical_key() {
    // Adversarial: the hybrid attestation must not verify as a
    // classical signature — the two Sig lines are not interchangeable.
    use bunker::signing::HybridKeypair;

    let classical = NixKeypair::generate("dual-test-2").expect("generate classical");
    let hybrid = HybridKeypair::generate("dual-test-hybrid-3").expect("generate hybrid");

    let mut narinfo = NarInfo::from_str(DUAL_SIGN_MANIFEST).expect("parse narinfo");
    narinfo.sign(&classical);
    narinfo.sign_hybrid(&hybrid);

    let fingerprint = narinfo.fingerprint();
    let classical_public = NixPublicKey::from_str(&classical.export_public_key())
        .expect("classical public key");
    assert!(
        classical_public
            .verify(&fingerprint, &narinfo.extra_signatures[0])
            .is_err(),
        "hybrid signature must not verify under the classical key"
    );

    // Adversarial: a tampered fingerprint fails the classical check.
    let mut tampered = narinfo.fingerprint();
    tampered.push(b'x');
    assert!(
        classical_public
            .verify(&tampered, narinfo.signature().unwrap())
            .is_err(),
        "classical signature must not verify over a tampered fingerprint"
    );
}
