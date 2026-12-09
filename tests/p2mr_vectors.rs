//! The P2MR secp256k1 hybrid key types against the test vectors of the reference node.
//!
//! `tests/data/p2mr_hybrid_secp256k1_vectors.json` is a byte-for-byte copy of
//! `src/test/data/p2mr_hybrid_secp256k1_vectors.json` of the prototype node,
//! <https://github.com/shrincsnet/bitcoin-dev> branch `26-12-08-p2mr-shrincs-p521`, written
//! by its `contrib/p2mr/gen_hybrid_secp256k1_vectors.py` and checked by its `p2mr_tests` unit test
//! (SHA-256 of the file `f69b0c18d29d092cb0a710fcbc001994cf7366bd855c065f751f96eb47e122c3`). Do
//! not edit it: copy it again when the node's file changes.
//!
//! For every vector this checks that this crate:
//!
//! * parses the keys and the leaf, and finds the same leaf hash and commitment;
//! * computes the same signature message, with the same `key_version`;
//! * accepts the spend, or rejects it with the error matching the node's;
//! * makes the same signature parts from the same secret keys and messages (zero auxiliary
//!   randomness, SHRINCS stateful signing at the vector's counter), and, for the valid vectors, the
//!   same whole signature through [`p2mr::sign_p521`] and [`p2mr::sign_pqc`].

use bdk_wallet::bitcoin::consensus::encode::deserialize;
use bdk_wallet::bitcoin::hashes::{Hash as _, sha384};
use bdk_wallet::bitcoin::hex::FromHex;
use bdk_wallet::bitcoin::psbt::Psbt;
use bdk_wallet::bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bdk_wallet::bitcoin::sighash::Prevouts;
use bdk_wallet::bitcoin::{Script, TapSighashType, Transaction, TxOut};
use bdk_wallet::p2mr::{self, MrKey, MrLeaf, MrLeafVersion, P521Pk, ShrincsPk, VerifyError, p521};
use bdk_wallet::shrincs::{self, MemoryStateStore, ShrincsSigner, StateStore, Structure};
use serde_json::Value;

const VECTORS: &str = include_str!("data/p2mr_hybrid_secp256k1_vectors.json");

fn hex(value: &Value) -> Vec<u8> {
    Vec::from_hex(value.as_str().expect("a hex string")).expect("valid hex")
}

fn hex_array<const N: usize>(value: &Value) -> [u8; N] {
    hex(value).try_into().expect("the right size")
}

struct Keys {
    secp256k1: Keypair,
    p521: p521::SecretKey,
    shrincs: shrincs::SecretKey,
    pqc: MrKey,
    ecc: MrKey,
}

fn keys(json: &Value) -> Keys {
    let keys = &json["keys"];
    let secp256k1 =
        Keypair::from_seckey_slice(&Secp256k1::new(), &hex(&keys["secp256k1_seckey"])).unwrap();
    assert_eq!(
        secp256k1.x_only_public_key().0.serialize().to_vec(),
        hex(&keys["secp256k1_pubkey"])
    );
    let p521 = p521::SecretKey::from_slice(&hex(&keys["p521_seckey"])).unwrap();
    assert_eq!(
        p521.public_key().to_bytes().to_vec(),
        hex(&keys["p521_pubkey"])
    );

    // The SHRINCS key, generated from its seed as the node's test framework does.
    let seed = sha384::Hash::hash(&hex(&keys["shrincs_seed_preimage"])).to_byte_array();
    let structure = Structure::from_bytes(hex_array(&keys["shrincs_structure"])).unwrap();
    let (shrincs, shrincs_pk) = shrincs::scheme::keygen(&seed, structure).unwrap();
    assert_eq!(shrincs.to_bytes().to_vec(), hex(&keys["shrincs_seckey"]));
    assert_eq!(shrincs_pk.to_bytes().to_vec(), hex(&keys["shrincs_pubkey"]));

    let pqc = MrKey::from_bytes(&hex(&keys["pqc_pubkey_0x07"]), MrLeafVersion::Pqc).unwrap();
    assert_eq!(
        pqc,
        MrKey::HybridSecp256k1(
            ShrincsPk::from_bytes(shrincs_pk.to_bytes()),
            P521Pk::from_bytes(p521.public_key().to_bytes()),
            secp256k1.x_only_public_key().0,
        )
    );
    let ecc = MrKey::from_bytes(&hex(&keys["ecc_pubkey_98"]), MrLeafVersion::Ecc).unwrap();
    assert_eq!(
        ecc,
        MrKey::P521Secp256k1(
            P521Pk::from_bytes(p521.public_key().to_bytes()),
            secp256k1.x_only_public_key().0,
        )
    );
    Keys {
        secp256k1,
        p521,
        shrincs,
        pqc,
        ecc,
    }
}

/// The error of [`p2mr::verify_p2mr_input`] for a script error of the node.
fn expected_error(error: &Value, index: usize) -> Option<VerifyError> {
    match error.as_str()? {
        "Invalid secp256k1 Schnorr signature of a P2MR hybrid key" => {
            Some(VerifyError::InvalidSecp256k1Signature(index))
        }
        "Invalid P-521 Schnorr signature" => Some(VerifyError::InvalidP521Signature(index)),
        "Invalid SHRINCS signature" => Some(VerifyError::InvalidShrincsSignature(index)),
        other => panic!("a script error this test does not know: {other}"),
    }
}

/// A SHRINCS signer of `secret_key` whose next stateful signature uses `counter`.
fn signer_at(secret_key: &shrincs::SecretKey, counter: u64) -> ShrincsSigner {
    let mut store = MemoryStateStore::new();
    let pk = secret_key.public_key();
    store.register(&pk).unwrap();
    for _ in 0..counter {
        store.reserve(&pk, secret_key.structure()).unwrap();
    }
    ShrincsSigner::new(secret_key.clone(), store)
}

#[test]
fn hybrid_secp256k1_vectors_of_the_node() {
    let json: Value = serde_json::from_str(VECTORS).unwrap();
    let keys = keys(&json);
    let secp = Secp256k1::new();
    let vectors = json["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 8);
    let (mut valid, mut invalid, mut reproduced) = (0, 0, 0);

    for vector in vectors {
        let comment = vector["comment"].as_str().unwrap();
        let version =
            MrLeafVersion::from_consensus(vector["leaf_version"].as_u64().unwrap() as u8).unwrap();
        let pqc = version == MrLeafVersion::Pqc;
        let key = if pqc { keys.pqc } else { keys.ecc };
        assert_eq!(key.to_bytes(), hex(&vector["pubkey"]), "{comment}");

        // The leaf and its commitment.
        let script_bytes = hex(&vector["leaf_script"]);
        let script = Script::from_bytes(&script_bytes);
        let leaf = MrLeaf::parse_script(script, version).expect(comment);
        assert_eq!(leaf.keys(), [key], "{comment}");
        assert_eq!(leaf.encode().as_bytes(), script_bytes, "{comment}");
        let leaf_hash = leaf.leaf_hash();
        assert_eq!(
            leaf_hash.to_byte_array().to_vec(),
            hex(&vector["leaf_hash"]),
            "{comment}"
        );
        let script_pubkey =
            bdk_wallet::bitcoin::ScriptBuf::from_bytes(hex(&vector["script_pubkey"]));
        assert!(p2mr::is_p2mr(&script_pubkey));
        assert_eq!(
            script_pubkey.as_bytes()[2..],
            hex(&vector["merkle_root"])[..]
        );
        let control_block = hex(&vector["control_block"]);
        assert_eq!(
            p2mr::verify_p2mr_commitment(&script_pubkey, script, &control_block),
            Some((version, leaf_hash)),
            "{comment}"
        );

        // The signature message.
        let unsigned: Transaction = deserialize(&hex(&vector["unsigned_tx"])).unwrap();
        let prevouts: Vec<TxOut> = vector["prevouts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|txout| deserialize(&hex(txout)).unwrap())
            .collect();
        assert_eq!(prevouts[0].script_pubkey, script_pubkey);
        let input_index = vector["input_index"].as_u64().unwrap() as usize;
        let hash_type = vector["hash_type"].as_u64().unwrap() as u8;
        let sighash_type = TapSighashType::from_consensus_u8(hash_type).unwrap();
        assert_eq!(
            u64::from(key.key_version()),
            vector["key_version"].as_u64().unwrap(),
            "{comment}"
        );
        let sighash = p2mr::p2mr_sighash(
            &unsigned,
            input_index,
            &Prevouts::All(&prevouts),
            leaf_hash,
            &key,
            sighash_type,
        )
        .unwrap()
        .to_byte_array();
        assert_eq!(sighash.to_vec(), hex(&vector["sighash"]), "{comment}");

        // The spend.
        let tx: Transaction = deserialize(&hex(&vector["tx"])).unwrap();
        let witness: Vec<Vec<u8>> = vector["witness"]
            .as_array()
            .unwrap()
            .iter()
            .map(hex)
            .collect();
        assert_eq!(tx.input[input_index].witness.to_vec(), witness, "{comment}");
        assert_eq!(witness[0], hex(&vector["signature"]), "{comment}");
        let result = p2mr::verify_p2mr_input(&tx, input_index, &prevouts);
        match expected_error(&vector["error"], 0) {
            None => {
                let spend = result.unwrap_or_else(|e| panic!("{comment}: {e:?}"));
                assert_eq!(spend.signed, [true]);
                assert_eq!(spend.shrincs_signatures.len(), usize::from(pqc));
                valid += 1;
            }
            Some(expected) => {
                assert_eq!(result, Err(expected), "{comment}");
                invalid += 1;
            }
        }

        // Each part of the signature, from the same secret key and message.
        let secp_msg = hex(&vector["secp256k1_msg"]);
        let secp_sig = secp.sign_schnorr_with_aux_rand(
            &Message::from_digest(secp_msg.clone().try_into().unwrap()),
            &keys.secp256k1,
            &[0; 32],
        );
        assert_eq!(
            secp_sig.as_ref().to_vec(),
            hex(&vector["secp256k1_sig"]),
            "{comment}"
        );
        let p521_sig = keys.p521.sign(&hex(&vector["p521_msg"]), &[0; 32]);
        assert_eq!(p521_sig.to_vec(), hex(&vector["p521_sig"]), "{comment}");
        if pqc {
            let counter = vector["shrincs_state_ctr"].as_u64().unwrap();
            let shrincs_sig = shrincs::scheme::sign(
                &hex(&vector["shrincs_msg"]),
                shrincs::TAPSCRIPT_CONTEXT,
                &keys.shrincs,
                Some(counter),
                None,
            )
            .unwrap();
            assert_eq!(shrincs_sig, hex(&vector["shrincs_sig"]), "{comment}");
        }
        // The parts make up the signature.
        let mut parts = [hex(&vector["secp256k1_sig"]), hex(&vector["p521_sig"])].concat();
        if pqc {
            parts.extend(hex(&vector["shrincs_sig"]));
        }
        if sighash_type != TapSighashType::Default {
            parts.push(hash_type);
        }
        assert_eq!(parts, hex(&vector["signature"]), "{comment}");

        // The whole signature, through the PSBT signers of this crate.
        if vector["error"].is_null() {
            let mut psbt = Psbt::from_unsigned_tx(unsigned.clone()).unwrap();
            psbt.inputs[input_index].witness_utxo = Some(prevouts[input_index].clone());
            psbt.inputs[input_index].proprietary.insert(
                p2mr::psbt_leaf_script_key(&control_block),
                script_bytes.clone(),
            );
            if sighash_type != TapSighashType::Default {
                psbt.inputs[input_index].sighash_type = Some(sighash_type.into());
            }
            let signed = if pqc {
                let counter = vector["shrincs_state_ctr"].as_u64().unwrap();
                let mut signer = signer_at(&keys.shrincs, counter);
                p2mr::sign_pqc(
                    &mut psbt,
                    &mut signer,
                    Some(&keys.p521),
                    Some(&keys.secp256k1),
                )
                .unwrap()
            } else {
                p2mr::sign_p521(&mut psbt, &keys.p521, Some(&keys.secp256k1), &[0; 32]).unwrap()
            };
            assert_eq!(signed.len(), 1, "{comment}");
            assert_eq!(signed[0].key, key);
            assert_eq!(
                psbt.inputs[input_index].proprietary[&key.psbt_sig_key(&leaf_hash)],
                hex(&vector["signature"]),
                "{comment}"
            );
            reproduced += 1;
        }
    }
    assert_eq!((valid, invalid, reproduced), (4, 4, 4));
}
