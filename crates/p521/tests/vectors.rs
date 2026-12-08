//! The test vectors of the node (`src/test/data/p521_schnorr_vectors.json` of
//! <https://github.com/shrincsnet/bitcoin-dev>, branch `26-12-08-p2mr-shrincs-p521`), which its
//! independent Python implementation generated.

use bdk_p521::{verify, PublicKey, SecretKey, SIGNATURE_SIZE};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn node_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("vectors.json")).expect("valid JSON");
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), 64);
    let mut valid = 0;
    for vector in vectors {
        let pubkey = hex(vector["pubkey"].as_str().unwrap());
        let msg = hex(vector["msg"].as_str().unwrap());
        let sig = hex(vector["sig"].as_str().unwrap());
        let expected = vector["valid"].as_bool().unwrap();
        assert_eq!(
            verify(&pubkey, &sig, &msg),
            expected,
            "{}",
            vector["comment"]
        );
        valid += expected as usize;
    }
    assert!(valid > 0 && valid < vectors.len());
}

#[test]
fn sign_matches_the_reference_signer() {
    // The first vector is the signature of the reference signer for the secret key 1, with
    // auxiliary randomness of 32 zero bytes.
    let vectors: serde_json::Value = serde_json::from_str(include_str!("vectors.json")).unwrap();
    let vector = &vectors[0];
    assert_eq!(vector["comment"], "secret key 1, 32-byte message");
    let mut seckey = [0u8; 66];
    seckey[65] = 1;
    let seckey = SecretKey::from_slice(&seckey).unwrap();
    assert_eq!(
        seckey.public_key().to_string(),
        vector["pubkey"].as_str().unwrap()
    );
    let sig = seckey.sign(&hex(vector["msg"].as_str().unwrap()), &[0; 32]);
    assert_eq!(sig.to_vec(), hex(vector["sig"].as_str().unwrap()));
}

#[test]
fn sign_and_verify() {
    for i in 0..20u8 {
        let seckey = SecretKey::from_seed(&[i; 32]);
        let pubkey = seckey.public_key();
        assert_eq!(PublicKey::from_slice(pubkey.as_bytes()).unwrap(), pubkey);
        assert_eq!(
            SecretKey::from_slice(&seckey.to_bytes())
                .unwrap()
                .public_key(),
            pubkey
        );
        for len in [0usize, 1, 32, 164, 1000] {
            let msg = vec![i ^ 0x5a; len];
            let sig = seckey.sign(&msg, &[i; 32]);
            assert_eq!(sig.len(), SIGNATURE_SIZE);
            assert!(pubkey.verify(&msg, &sig));
            // Another message, key or signature does not verify.
            let mut other = msg.clone();
            other.push(0);
            assert!(!pubkey.verify(&other, &sig));
            assert!(!SecretKey::from_seed(&[i + 100; 32])
                .public_key()
                .verify(&msg, &sig));
            for pos in [0, 65, 66, 131] {
                let mut bad = sig;
                bad[pos] ^= 1;
                assert!(!pubkey.verify(&msg, &bad));
            }
            assert!(!pubkey.verify(&msg, &sig[..131]));
        }
        // Auxiliary randomness changes the signature, not its validity.
        assert_ne!(seckey.sign(b"m", &[0; 32]), seckey.sign(b"m", &[1; 32]));
    }
}

#[test]
fn invalid_keys() {
    assert!(SecretKey::from_slice(&[0; 66]).is_err());
    assert!(SecretKey::from_slice(&[0xff; 66]).is_err());
    assert!(SecretKey::from_slice(&[1; 65]).is_err());
    assert!(PublicKey::from_slice(&[0xff; 66]).is_err());
    assert!(PublicKey::from_slice(&[1; 65]).is_err());
    // About half of all X coordinates are on the curve.
    let on_curve = (0..200u8)
        .filter(|i| {
            let mut x = [0u8; 66];
            x[65] = *i;
            x[10] = i.wrapping_mul(7);
            PublicKey::from_slice(&x).is_ok()
        })
        .count();
    assert!((60..140).contains(&on_curve), "{on_curve}");
}
