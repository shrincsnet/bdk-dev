//! Reproduces the upstream SHRINCS test vector files byte-for-byte and checks them against the
//! SHA-256 fingerprints committed in the specification repository
//! (`SHRINCS/shrincs-bip` at `ab78e53e09736576adc53a76a0e6aa0efbc8b6b7`, `test_vectors/*.csv.fp`).
//!
//! Upstream publishes only the fingerprints of `keygen.csv` and `signatures_valid.csv`; the files
//! themselves are produced by `gen_test_vectors.py` from the inputs replicated below. Matching a
//! fingerprint therefore proves that every key and signature in the file is identical to the one
//! computed by the normative Python reference.

use bdk_shrincs::{keygen_with_limit, sign, verify, SecretKey, Structure};
use hashes::{sha256, Hash};

/// `test_vectors/keygen.csv.fp`
const KEYGEN_FINGERPRINT: &str = "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a";
/// `test_vectors/signatures_valid.csv.fp`
const SIGNATURES_VALID_FINGERPRINT: &str =
    "25e48a0ead2232b13102fb3f91c4fc75ca3400160dc05c94cb48ffbdffa548c4";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Python's `csv.writer` terminates rows with CRLF.
fn csv(rows: &[Vec<String>]) -> String {
    rows.iter().map(|r| r.join(",") + "\r\n").collect()
}

fn fingerprint(data: &str) -> String {
    hex(sha256::Hash::hash(data.as_bytes()).as_byte_array())
}

#[test]
fn keygen_csv_matches_upstream_fingerprint() {
    let inputs: [(&str, Structure); 6] = [
        ("bxmss-5", Structure::balanced(5).unwrap()),
        ("bxmss-8", Structure::balanced(8).unwrap()),
        ("uxmss-5", Structure::unbalanced(5)),
        ("uxmss-6", Structure::unbalanced(6)),
        ("uxmss-8", Structure::unbalanced(8)),
        ("uxmss-255", Structure::unbalanced(255)),
    ];
    let mut rows = vec![vec![
        "seed".into(),
        "structure".into(),
        "seckey".into(),
        "pubkey".into(),
    ]];
    for (tag, structure) in inputs {
        let mut derived = Vec::new();
        derived.extend_from_slice(sha256::Hash::hash(format!("{tag}1").as_bytes()).as_byte_array());
        derived.extend_from_slice(sha256::Hash::hash(format!("{tag}2").as_bytes()).as_byte_array());
        let seed: [u8; 48] = derived[..48].try_into().unwrap();
        let (sk, pk) = keygen_with_limit(&seed, structure, 1 << 8).unwrap();
        assert_eq!(sk.public_key(), pk);
        assert_eq!(sk.structure(), structure);
        rows.push(vec![
            hex(&seed),
            hex(&structure.to_bytes()),
            hex(&sk.to_bytes()),
            hex(pk.as_bytes()),
        ]);
    }
    assert_eq!(fingerprint(&csv(&rows)), KEYGEN_FINGERPRINT);
}

#[test]
fn signatures_valid_csv_matches_upstream_fingerprint() {
    const UXMSS_6: &str = "9808b8a20a3985fe718939c9346d8965d46620508f040f53774de8070795a061759a6b5e090187b5ec68cd47e03b7339b001fdf281e15e0cdf8f43c54ebc8a96000608aaad9493ab2c607c3c3addfa746b6b";
    const BXMSS_5: &str = "659f1db58b8e2d879fc3915ba778c93b62262cbc144bf4707d0705780ba2e2e8fd88bc133af444b91aa77bcd01bd27dda8750154f486a3e00a563d51d96729ad0105d5dab9e1d2e67006791e40f0a8e5f1a9";
    // (seckey, state_ctr), all with message "hello", an empty context and no extra randomness.
    let inputs: [(&str, Option<u64>); 4] = [
        (UXMSS_6, Some(0)),
        (UXMSS_6, Some(2)),
        (BXMSS_5, Some(22)),
        (UXMSS_6, None),
    ];

    let mut rows = vec![[
        "seckey",
        "pubkey",
        "message",
        "ctx",
        "opt_rand",
        "state_ctr",
        "signature",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect::<Vec<_>>()];
    for (seckey, state_ctr) in inputs {
        let sk = SecretKey::from_bytes(unhex(seckey).try_into().unwrap()).unwrap();
        let pk = sk.public_key();
        let signature = sign(b"hello", b"", &sk, state_ctr, None).unwrap();
        assert!(verify(b"hello", &signature, b"", &pk));
        assert_eq!(signature.len(), sk.structure().signature_size(state_ctr));
        rows.push(vec![
            seckey.to_string(),
            hex(pk.as_bytes()),
            hex(b"hello"),
            String::new(),
            String::new(),
            state_ctr.map(|c| c.to_string()).unwrap_or_default(),
            hex(&signature),
        ]);
    }
    assert_eq!(fingerprint(&csv(&rows)), SIGNATURES_VALID_FINGERPRINT);
}
