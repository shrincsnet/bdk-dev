//! Vectors made by the Python implementation in the node's functional tests
//! (`test_framework/waystone.py`), and properties of keys and signatures.

use bdk_wayscript::{
    key_spend_witness, key_spend_witness_weight, script_pubkey, secp521r1, shrincs, signature_size,
    verify_key_spend, Error, Leaf, PublicKey, ScriptTree, SighashCache, Signer,
};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hex::FromHex;
use bitcoin::secp256k1::{Keypair, Secp256k1};
use bitcoin::{ScriptBuf, Transaction, TxOut};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/vectors.json")).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    Vec::from_hex(v.as_str().unwrap()).unwrap()
}

#[test]
fn secp521r1_vectors() {
    let vectors = vectors();
    let list = vectors["secp521r1"].as_array().unwrap();
    assert_eq!(list.len(), 6);
    for v in list {
        let key = secp521r1::SecretKey::from_slice(&hex(&v["secret"])).unwrap();
        assert_eq!(key.to_bytes()[..], hex(&v["secret"]));
        let pubkey = key.public_key().to_bytes();
        assert_eq!(pubkey[..], hex(&v["pubkey"]));
        let message = hex(&v["message"]);
        let aux: [u8; 32] = hex(&v["aux"]).try_into().unwrap();
        let sig = key.sign(&message, &aux).unwrap();
        assert_eq!(sig[..], hex(&v["signature"]));
        for pos in 0..sig.len() {
            let mut bad = sig;
            bad[pos] ^= 1 << (pos % 8);
            assert!(!secp521r1::verify(&pubkey, &bad, &message));
        }
        for bit in 0..8 {
            let (mut bad_sig, mut bad_key) = (sig, pubkey);
            bad_sig[0] ^= 1 << bit;
            bad_key[0] ^= 1 << bit;
            assert!(!secp521r1::verify(&pubkey, &bad_sig, &message));
            assert!(!secp521r1::verify(&bad_key, &sig, &message));
        }
        assert!(!secp521r1::verify(&pubkey, &sig[..130], &message));
    }
    assert!(secp521r1::SecretKey::from_slice(&[0; 66]).is_err());
    assert!(secp521r1::SecretKey::from_slice(&[0xff; 66]).is_err());
    assert!(secp521r1::PublicKey::from_slice(&[0; 66]).is_err());
}

#[test]
fn spend_vectors() {
    let vectors = vectors();
    let list = vectors["spends"].as_array().unwrap();
    assert_eq!(list.len(), 7 * 6 + 4);
    for v in list {
        let tx: Transaction = deserialize_hex(v["tx"].as_str().unwrap()).unwrap();
        let spent: Vec<TxOut> = v["spent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| deserialize_hex(o.as_str().unwrap()).unwrap())
            .collect();
        let index = v["index"].as_u64().unwrap() as usize;
        let hash_type = v["hash_type"].as_u64().unwrap() as u8;
        let leaf = |i: usize| ScriptTree::Leaf(ScriptBuf::from_bytes(hex(&v["scripts"][i])));
        let tree = ScriptTree::Branch(
            Box::new(ScriptTree::Branch(Box::new(leaf(0)), Box::new(leaf(1)))),
            Box::new(leaf(2)),
        );
        let (root, leaves) = tree.build();
        assert_eq!(root[..], hex(&v["root"]));
        assert_eq!(script_pubkey(&root), spent[index].script_pubkey);
        assert!(leaves.iter().all(|l| l.root() == root));

        let key = PublicKey::from_slice(&hex(&v["pubkey"])).unwrap();
        assert_eq!(key.key_type() as u64, v["key_type"].as_u64().unwrap());
        assert_eq!(key.checksig_script(), leaves[0].script);
        let cache = SighashCache::new(&tx, &spent).unwrap();
        let message = cache.message(index, hash_type, &leaves[0], &key).unwrap();
        assert_eq!(message[..], hex(&v["message"]));
        let sig = hex(&v["signature"]);
        assert!(key.verify(&message, &sig[..sig.len() - 1]));
        assert!(!key.verify(&message, &sig));
        assert_eq!(key_spend_witness(&sig, &leaves[0]), tx.input[index].witness);
        assert_eq!(verify_key_spend(&cache, index), Ok(key.clone()));

        // Every part of the signature matters: a byte of each component.
        for pos in [
            0,
            40,
            63,
            64,
            70,
            194,
            195,
            260,
            500,
            sig.len() - 2,
            sig.len() - 1,
        ] {
            if pos >= sig.len() {
                continue;
            }
            let mut tx = tx.clone();
            let mut bad = sig.clone();
            bad[pos] ^= 1;
            tx.input[index].witness = key_spend_witness(&bad, &leaves[0]);
            let cache = SighashCache::new(&tx, &spent).unwrap();
            assert!(verify_key_spend(&cache, index).is_err(), "byte {pos}");
        }
    }
}

fn signer(key_type: u8) -> Signer {
    let seed = [key_type; 48];
    let mut p521 = [7; 66];
    p521[0] = 0;
    Signer {
        secp256k1: (key_type & 1 != 0)
            .then(|| Keypair::from_seckey_slice(&Secp256k1::new(), &seed[..32]).unwrap()),
        secp521r1: (key_type & 2 != 0).then(|| secp521r1::SecretKey::from_slice(&p521).unwrap()),
        shrincs: (key_type & 0x40 != 0).then(|| {
            shrincs::keygen(&seed, shrincs::Structure::unbalanced(4))
                .unwrap()
                .0
        }),
    }
}

#[test]
fn sign_and_verify() {
    for key_type in [0x01, 0x02, 0x03, 0x40, 0x41, 0x42, 0x43] {
        let signer = signer(key_type);
        let key = signer.public_key().unwrap();
        assert_eq!(key.key_type(), key_type);
        assert_eq!(PublicKey::from_slice(key.as_bytes()), Ok(key.clone()));
        let message = [key_type ^ 0x55; 32];
        for counter in [None, Some(0), Some(4), Some(5)] {
            let sig = signer.sign(&message, 0x01, counter, &[9; 32]).unwrap();
            let shrincs = shrincs::Structure::unbalanced(4).signature_size(counter);
            assert_eq!(sig.len(), signature_size(key_type, shrincs));
            assert!(key.verify(&message, &sig[..sig.len() - 1]));
            assert!(!key.verify(&[0; 32], &sig[..sig.len() - 1]));
            let leaf = Leaf {
                version: 0xc2,
                script: key.checksig_script(),
                path: vec![[1; 32]],
            };
            assert_eq!(
                key_spend_witness_weight(sig.len(), &leaf).to_wu() as usize,
                key_spend_witness(&sig, &leaf).size()
            );
            if key_type & 0x40 == 0 {
                break;
            }
        }
    }
    assert_eq!(Signer::default().public_key(), Err(Error::MissingKey));
}

#[test]
fn key_parsing() {
    let key = signer(0x43).public_key().unwrap();
    let bytes = key.as_bytes();
    assert_eq!(bytes.len(), 147);
    assert!(PublicKey::from_slice(&bytes[..146]).is_err());
    assert!(PublicKey::from_slice(&[bytes, &[0]].concat()).is_err());
    assert!(PublicKey::from_slice(&[]).is_err());
    for key_type in [0x00, 0x04, 0x05, 0x80, 0xc3] {
        let bad = [&[key_type], &bytes[1..]].concat();
        assert_eq!(
            PublicKey::from_slice(&bad),
            Err(Error::UnknownKeyType(key_type))
        );
    }
}

/// The vectors of BIP-Schnorr-secp521r1, as in the node's unit tests.
#[test]
fn bip_secp521r1_vectors() {
    let vectors: Value = serde_json::from_str(include_str!("data/bip_secp521r1.json")).unwrap();
    let signatures = vectors[0].as_array().unwrap();
    assert_eq!(signatures.len(), 91);
    assert_eq!(signatures.iter().filter(|v| v["valid"] == true).count(), 67);
    for v in signatures {
        let valid = secp521r1::verify(&hex(&v["pubkey"]), &hex(&v["sig"]), &hex(&v["msg"]));
        assert_eq!(valid, v["valid"].as_bool().unwrap(), "{}", v["comment"]);
    }
    let points = vectors[1].as_array().unwrap();
    assert_eq!(points.len(), 13);
    for v in points {
        let parsed = secp521r1::PublicKey::from_slice(&hex(&v["point"]));
        assert_eq!(
            parsed.is_ok(),
            v["valid"].as_bool().unwrap(),
            "{}",
            v["comment"]
        );
    }
}
