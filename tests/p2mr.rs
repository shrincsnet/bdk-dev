//! End-to-end tests of Pay-to-Merkle-Root outputs: descriptor, address, transaction building,
//! signing with each kind of key (including the hybrid keys with a secp256k1 part), finalization,
//! and verification against the rules of the node.

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::secp256k1::{Keypair, Message, Secp256k1, XOnlyPublicKey, schnorr};
use bdk_wallet::bitcoin::sighash::Prevouts;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Psbt, ScriptBuf, TapSighashType, Witness};
use bdk_wallet::p2mr::{self, MrKey, MrLeafVersion, P521Pk, ShrincsPk, VerifyError, p521};
use bdk_wallet::shrincs::{
    self, MemoryStateStore, ShrincsSigner, SignatureKind, StateStore, Structure,
};
use bdk_wallet::test_utils::*;
use bdk_wallet::{KeychainKind, Wallet};

/// The first signature of a key on the stateful path.
const FIRST: SignatureKind = SignatureKind::Stateful {
    leaf_height: 254,
    leaf_index: 1,
};

fn seed(tag: u8) -> [u8; 48] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ tag)
}

fn recipient() -> ScriptBuf {
    ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap()
}

fn shrincs_signer(tag: u8) -> ShrincsSigner {
    ShrincsSigner::generate(
        &seed(tag),
        Structure::unbalanced(8),
        MemoryStateStore::new(),
    )
    .unwrap()
}

fn build(wallet: &mut Wallet, fee_rate: FeeRate, configure: impl FnOnce(&mut TxBuilder)) -> Psbt {
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(recipient(), Amount::from_sat(20_000))
        .fee_rate(fee_rate);
    configure(&mut builder);
    builder.finish().unwrap()
}

type TxBuilder<'a> =
    bdk_wallet::TxBuilder<'a, bdk_wallet::coin_selection::DefaultCoinSelectionAlgorithm>;

/// The fee rate actually paid by a finalized PSBT.
fn paid_fee_rate(psbt: &Psbt) -> FeeRate {
    let fee = psbt.fee().unwrap();
    let tx = psbt.clone().extract_tx_unchecked_fee_rate();
    fee / tx.weight()
}

fn assert_fee_rate(psbt: &Psbt, target: FeeRate) {
    let paid = paid_fee_rate(psbt).to_sat_per_kwu();
    let target = target.to_sat_per_kwu();
    assert!(
        paid >= target && paid <= target * 105 / 100,
        "paid {paid} sat/kwu for a target of {target}"
    );
}

#[test]
fn descriptor_address_and_persistence() {
    let shrincs_pk = shrincs_signer(1).public_key();
    let p521_pk = p521::SecretKey::from_seed(b"descriptor").public_key();
    let descriptor = p2mr::pqc_and_ecc_descriptor(&shrincs_pk, &p521_pk);
    assert_eq!(
        descriptor,
        format!("mr({{pk_mr(shrincs({shrincs_pk})),pk_mr(p521({p521_pk}))}})")
    );
    let (wallet, _) = get_funded_wallet_single(&descriptor);
    let public = wallet.public_descriptor(KeychainKind::External).to_string();
    assert!(public.starts_with(&descriptor), "{public}");

    // The descriptor has no wildcard: every index is the same witness version 2 output.
    let a0 = wallet.peek_address(KeychainKind::External, 0);
    let a1 = wallet.peek_address(KeychainKind::External, 1);
    assert_eq!(a0.address, a1.address);
    assert!(p2mr::is_p2mr(&a0.script_pubkey()));
    assert!(
        a0.address.to_string().starts_with("bcrt1z"),
        "{}",
        a0.address
    );
    assert!(wallet.is_mine(a0.script_pubkey()));
    assert!(wallet.balance().total() > Amount::ZERO);

    // Other keys give another address: the keys are committed to.
    let other = p2mr::pqc_and_ecc_descriptor(&shrincs_signer(2).public_key(), &p521_pk);
    assert_ne!(
        get_funded_wallet_single(&other)
            .0
            .peek_address(KeychainKind::External, 0)
            .address,
        a0.address
    );
    // ... and so is the kind of key.
    let hybrid = p2mr::hybrid_and_ecc_descriptor(&shrincs_pk, &p521_pk);
    assert_ne!(
        get_funded_wallet_single(&hybrid)
            .0
            .peek_address(KeychainKind::External, 0)
            .address,
        a0.address
    );

    // A tree of a single leaf is spendable by anyone, and refused.
    assert!(
        Wallet::create_single(format!("mr(pk_mr(shrincs({shrincs_pk})))"))
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .is_err()
    );

    // The descriptor survives a persistence round trip.
    let changeset = {
        let mut wallet = wallet;
        wallet.reveal_next_address(KeychainKind::External);
        let json = serde_json::to_string(wallet.staged().unwrap()).unwrap();
        serde_json::from_str::<bdk_wallet::ChangeSet>(&json).unwrap()
    };
    let loaded = Wallet::load()
        .check_network(Network::Regtest)
        .load_wallet_no_persist(changeset)
        .unwrap()
        .expect("wallet was persisted");
    assert_eq!(
        loaded.public_descriptor(KeychainKind::External).to_string(),
        public
    );
    assert_eq!(
        loaded.peek_address(KeychainKind::External, 0).address,
        a0.address
    );
}

#[test]
fn spend_through_the_ecc_leaf() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let mut signer = shrincs_signer(3);
    let p521_key = p521::SecretKey::from_seed(b"ecc leaf");
    let descriptor = p2mr::pqc_and_ecc_descriptor(&signer.public_key(), &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);

    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.p2mr_ecc_spend();
    });
    // The input describes both leaves, in proprietary fields.
    assert_eq!(psbt.inputs[0].proprietary.len(), 2);
    assert!(psbt.inputs[0].witness_utxo.is_some());
    assert!(psbt.inputs[0].tap_scripts.is_empty());

    // Not finalizable without a signature.
    assert!(!wallet.finalize_psbt(&mut psbt.clone()).unwrap());

    let signed = p2mr::sign_p521(&mut psbt, &p521_key, None, &[7; 32]).unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].size, 132);
    assert!(matches!(signed[0].key, MrKey::P521(..)));
    // Another key signs nothing.
    let other = p521::SecretKey::from_seed(b"another key");
    assert!(
        p2mr::sign_p521(&mut psbt.clone(), &other, None, &[0; 32])
            .unwrap()
            .is_empty()
    );

    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    // The proprietary fields are gone, and the witness is signature, script, control block.
    assert!(psbt.inputs[0].proprietary.is_empty());
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    assert_eq!(witness.len(), 3);
    assert_eq!(witness.nth(0).unwrap().len(), 132);
    assert_eq!(witness.nth(2).unwrap().len(), 33);
    assert_eq!(witness.nth(2).unwrap()[0], 0xc5);

    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Ecc);
    assert_eq!(spend.signed, [true]);
    assert!(spend.shrincs_signatures.is_empty());
    assert_fee_rate(&psbt, fee_rate);

    // The SHRINCS key did not sign, and kept its state.
    assert_eq!(
        signer.store().unwrap().state(&signer.public_key()).unwrap(),
        Some(shrincs::KeyState::Next(0))
    );
    // With both signatures, the smaller witness wins.
    let mut psbt = build(&mut wallet, fee_rate, |_| {});
    p2mr::sign_pqc(&mut psbt, &mut signer, None, None).unwrap();
    p2mr::sign_p521(&mut psbt, &p521_key, None, &[0; 32]).unwrap();
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Ecc);
}

#[test]
fn spend_through_the_ecc_leaf_with_a_sighash_type() {
    let p521_key = p521::SecretKey::from_seed(b"sighash");
    let descriptor =
        p2mr::pqc_and_ecc_descriptor(&shrincs_signer(4).public_key(), &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let mut psbt = build(
        &mut wallet,
        FeeRate::from_sat_per_vb(2).unwrap(),
        |builder| {
            builder.p2mr_ecc_spend();
        },
    );
    psbt.inputs[0].sighash_type = Some(TapSighashType::SinglePlusAnyoneCanPay.into());
    let signed = p2mr::sign_p521(&mut psbt, &p521_key, None, &[0; 32]).unwrap();
    assert_eq!(signed[0].size, 133);
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    assert_eq!(witness.nth(0).unwrap()[132], 0x83);
}

#[test]
fn spend_through_the_shrincs_leaf() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let mut signer = shrincs_signer(5);
    let pk = signer.public_key();
    let p521_key = p521::SecretKey::from_seed(b"unused");
    let descriptor = p2mr::pqc_and_ecc_descriptor(&pk, &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);

    let size = signer.max_next_signature_size(1).unwrap();
    assert_eq!(size, shrincs::STATEFUL_SIGNATURE_SIZE_MIN + 1);
    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.shrincs_signature_size(size);
    });
    let signed = p2mr::sign_pqc(&mut psbt, &mut signer, None, None).unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].size, size);
    assert_eq!(signed[0].shrincs, Some(FIRST));
    assert!(matches!(signed[0].key, MrKey::Shrincs(..)));

    // Signing again does not consume state: the signature is still valid.
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, None, None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(shrincs::KeyState::Next(1))
    );

    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    assert_eq!(witness.len(), 3);
    // The sighash type byte is mandatory, and SIGHASH_ALL by default.
    assert_eq!(*witness.nth(0).unwrap().last().unwrap(), 0x01);
    assert_eq!(witness.nth(2).unwrap()[0], 0xc3);
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Pqc);
    assert_eq!(spend.shrincs_signatures, [(pk, FIRST)]);
    assert_fee_rate(&psbt, fee_rate);

    // A stateless signer works too, with the default (largest) fee estimate.
    let (secret_key, _) = shrincs::scheme::keygen(&seed(5), Structure::unbalanced(8)).unwrap();
    let mut stateless = ShrincsSigner::stateless(secret_key);
    let mut psbt = build(&mut wallet, fee_rate, |_| {});
    let signed = p2mr::sign_pqc(&mut psbt, &mut stateless, None, None).unwrap();
    assert_eq!(signed[0].size, shrincs::STATELESS_SIGNATURE_SIZE + 1);
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.shrincs_signatures, [(pk, SignatureKind::Stateless)]);
    assert!(paid_fee_rate(&psbt) >= fee_rate);
}

#[test]
fn spend_through_the_hybrid_leaf() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let mut signer = shrincs_signer(6);
    let pk = signer.public_key();
    let p521_key = p521::SecretKey::from_seed(b"hybrid");
    let descriptor = p2mr::hybrid_and_ecc_descriptor(&pk, &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);

    let size = signer.max_next_signature_size(1).unwrap();
    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.shrincs_signature_size(size);
    });
    // Without the P-521 key, or with another one, there is no hybrid signature.
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, None, None)
            .unwrap()
            .is_empty()
    );
    let other = p521::SecretKey::from_seed(b"another key");
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, Some(&other), None)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(shrincs::KeyState::Next(0))
    );

    let signed = p2mr::sign_pqc(&mut psbt, &mut signer, Some(&p521_key), None).unwrap();
    assert_eq!(signed.len(), 1);
    assert!(matches!(signed[0].key, MrKey::Hybrid(..)));
    // The P-521 signature, the SHRINCS signature and the sighash type.
    assert_eq!(signed[0].size, 132 + size);
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, Some(&p521_key), None)
            .unwrap()
            .is_empty()
    );

    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Pqc);
    assert_eq!(spend.shrincs_signatures, [(pk, FIRST)]);
    assert_fee_rate(&psbt, fee_rate);
}

#[test]
fn invalid_spends_are_rejected() {
    let mut signer = shrincs_signer(7);
    let p521_key = p521::SecretKey::from_seed(b"invalid");
    let descriptor = p2mr::hybrid_and_ecc_descriptor(&signer.public_key(), &p521_key.public_key());
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();

    let finalized = |wallet: &mut Wallet, signer: &mut ShrincsSigner, ecc: bool| {
        let mut psbt = build(wallet, fee_rate, |_| {});
        if ecc {
            p2mr::sign_p521(&mut psbt, &p521_key, None, &[0; 32]).unwrap();
        } else {
            p2mr::sign_pqc(&mut psbt, signer, Some(&p521_key), None).unwrap();
        }
        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        psbt
    };
    let with_witness = |psbt: &Psbt, edit: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let mut psbt = psbt.clone();
        let mut items = psbt.inputs[0].final_script_witness.take().unwrap().to_vec();
        edit(&mut items);
        psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&items));
        p2mr::verify_finalized_psbt_input(&psbt, 0)
    };

    for ecc in [true, false] {
        let psbt = finalized(&mut wallet, &mut signer, ecc);
        // A changed signature, in either half of a hybrid one: each part has its own error.
        for pos in [10, 140] {
            let result = with_witness(&psbt, &|items| {
                if pos < items[0].len() {
                    items[0][pos] ^= 1
                } else {
                    items[0][0] ^= 1
                }
            });
            let expected = if ecc || pos < 132 {
                VerifyError::InvalidP521Signature(0)
            } else {
                VerifyError::InvalidShrincsSignature(0)
            };
            assert_eq!(result, Err(expected));
        }
        // A changed sighash type.
        let result = with_witness(&psbt, &|items| {
            if ecc {
                items[0].push(0x01)
            } else {
                *items[0].last_mut().unwrap() = 0x02
            }
        });
        assert_eq!(result, Err(VerifyError::InvalidP521Signature(0)));
        // An invalid sighash type, or an explicit SIGHASH_DEFAULT.
        for ty in [0x00, 0x04] {
            let result = with_witness(&psbt, &|items| {
                if ecc {
                    items[0].push(ty)
                } else {
                    *items[0].last_mut().unwrap() = ty
                }
            });
            assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
        }
        // No signature.
        let result = with_witness(&psbt, &|items| items[0].clear());
        assert_eq!(
            result,
            Err(VerifyError::WrongSignatureCount {
                expected: 1,
                found: 0
            })
        );
        // A changed script, control block or leaf version.
        let result = with_witness(&psbt, &|items| items[1][5] ^= 1);
        assert_eq!(result, Err(VerifyError::InvalidCommitment));
        let result = with_witness(&psbt, &|items| items[2][5] ^= 1);
        assert_eq!(result, Err(VerifyError::InvalidCommitment));
        let result = with_witness(&psbt, &|items| items[2][0] ^= 0x06);
        assert_eq!(result, Err(VerifyError::InvalidCommitment));
        // The control block of a tree of a single leaf.
        let result = with_witness(&psbt, &|items| items[2].truncate(1));
        assert_eq!(result, Err(VerifyError::InvalidCommitment));
    }

    // A PQC signature without its sighash type byte. As in the node, the last byte of the
    // SHRINCS signature is taken for the sighash type: if it is not a valid one the encoding is
    // wrong, and otherwise the P-521 signature is of another message.
    let psbt = finalized(&mut wallet, &mut signer, false);
    let result = with_witness(&psbt, &|items| {
        items[0].pop();
    });
    assert!(
        matches!(
            result,
            Err(VerifyError::InvalidSignature(0) | VerifyError::InvalidP521Signature(0))
        ),
        "{result:?}"
    );

    // A transaction changed after signing.
    let mut changed = psbt.clone();
    changed.unsigned_tx.output[0].value += Amount::from_sat(1);
    assert_eq!(
        p2mr::verify_finalized_psbt_input(&changed, 0),
        Err(VerifyError::InvalidP521Signature(0))
    );
}

fn secp256k1_key(tag: u8) -> Keypair {
    let secret: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ tag ^ 0x80);
    Keypair::from_seckey_slice(&Secp256k1::new(), &secret).unwrap()
}

fn xonly(keypair: &Keypair) -> XOnlyPublicKey {
    keypair.x_only_public_key().0
}

/// The parts of a hybrid signature with a secp256k1 part, as it is in the witness: the BIP 340
/// signature, the P-521 signature, the SHRINCS signature (empty in the ECC leaf version) and the
/// sighash type, if any.
fn split_secp256k1_hybrid(signature: &[u8], pqc: bool) -> (&[u8], &[u8], &[u8], Option<u8>) {
    let (secp, rest) = signature.split_at(64);
    let (p521_signature, rest) = rest.split_at(132);
    match (pqc, rest.split_last()) {
        (true, Some((ty, shrincs))) => (secp, p521_signature, shrincs, Some(*ty)),
        (false, Some((ty, []))) => (secp, p521_signature, &[], Some(*ty)),
        (false, None) => (secp, p521_signature, &[], None),
        _ => panic!("not a hybrid signature with a secp256k1 part"),
    }
}

/// The signature message of the spend of input 0 of a finalized PSBT through its witness leaf,
/// with an explicit `key_version`.
fn witness_sighash(psbt: &Psbt, key_version: u8, sighash_type: TapSighashType) -> [u8; 32] {
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    let leaf = p2mr::MrLeaf::parse_script(
        bdk_wallet::bitcoin::Script::from_bytes(witness.nth(1).unwrap()),
        MrLeafVersion::from_consensus(witness.nth(2).unwrap()[0] & 0xfe).unwrap(),
    )
    .unwrap();
    let prevouts = [psbt.inputs[0].witness_utxo.clone().unwrap()];
    shrincs::mux_sighash(
        &psbt.unsigned_tx,
        0,
        &Prevouts::All(&prevouts),
        leaf.leaf_hash(),
        key_version,
        sighash_type,
    )
    .unwrap()
    .to_byte_array()
}

#[test]
fn secp256k1_descriptors() {
    let shrincs_pk = shrincs_signer(20).public_key();
    let p521_pk = p521::SecretKey::from_seed(b"secp256k1 descriptors").public_key();
    let secp_pk = xonly(&secp256k1_key(20));
    let ecc = p2mr::pqc_and_ecc_secp256k1_descriptor(&shrincs_pk, &p521_pk, &secp_pk);
    assert_eq!(
        ecc,
        format!("mr({{pk_mr(shrincs({shrincs_pk})),pk_mr(p521({p521_pk},{secp_pk}))}})")
    );
    let hybrid = p2mr::hybrid_secp256k1_and_ecc_descriptor(&shrincs_pk, &p521_pk, &secp_pk);
    assert_eq!(
        hybrid,
        format!(
            "mr({{pk_mr(hybrid({shrincs_pk},{p521_pk},{secp_pk})),pk_mr(p521({p521_pk},{secp_pk}))}})"
        )
    );

    let mut addresses = Vec::new();
    for descriptor in [
        ecc,
        hybrid,
        p2mr::pqc_and_ecc_descriptor(&shrincs_pk, &p521_pk),
        p2mr::hybrid_and_ecc_descriptor(&shrincs_pk, &p521_pk),
    ] {
        let (wallet, _) = get_funded_wallet_single(&descriptor);
        let public = wallet.public_descriptor(KeychainKind::External).to_string();
        assert!(public.starts_with(&descriptor), "{public}");
        let address = wallet.peek_address(KeychainKind::External, 0);
        assert!(p2mr::is_p2mr(&address.script_pubkey()));
        assert!(wallet.is_mine(address.script_pubkey()));
        addresses.push(address.address);
    }
    // The secp256k1 key is committed to.
    addresses.sort_by_key(|a| a.to_string());
    addresses.dedup();
    assert_eq!(addresses.len(), 4);

    // The keys, as pushed in script, and the key versions of their signature messages.
    let pqc = MrKey::HybridSecp256k1(
        ShrincsPk::from_bytes(shrincs_pk.to_bytes()),
        P521Pk::from_bytes(p521_pk.to_bytes()),
        secp_pk,
    );
    assert_eq!(pqc.to_bytes().len(), 147);
    assert_eq!(pqc.to_bytes()[0], p2mr::P2MR_KEY_TYPE_HYBRID_SECP256K1);
    assert_eq!(pqc.key_version(), 0x07);
    let ecc = MrKey::P521Secp256k1(P521Pk::from_bytes(p521_pk.to_bytes()), secp_pk);
    assert_eq!(ecc.to_bytes().len(), p2mr::P521_SECP256K1_PUBLIC_KEY_SIZE);
    assert_eq!(ecc.key_version(), p2mr::P2MR_ECC_KEY_VERSION_P521_SECP256K1);
    assert_eq!(
        MrKey::P521(P521Pk::from_bytes(p521_pk.to_bytes())).key_version(),
        p2mr::P2MR_ECC_KEY_VERSION_P521
    );
}

#[test]
fn spend_through_the_ecc_secp256k1_leaf() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let signer = shrincs_signer(21);
    let p521_key = p521::SecretKey::from_seed(b"ecc secp256k1 leaf");
    let secp_key = secp256k1_key(21);
    let descriptor = p2mr::pqc_and_ecc_secp256k1_descriptor(
        &signer.public_key(),
        &p521_key.public_key(),
        &xonly(&secp_key),
    );
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);

    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.p2mr_ecc_spend();
    });
    // The hybrid key is only signed for with both of its secret keys.
    assert!(
        p2mr::sign_p521(&mut psbt, &p521_key, None, &[0; 32])
            .unwrap()
            .is_empty()
    );
    assert!(
        p2mr::sign_p521(&mut psbt, &p521_key, Some(&secp256k1_key(99)), &[0; 32])
            .unwrap()
            .is_empty()
    );
    let other = p521::SecretKey::from_seed(b"another key");
    assert!(
        p2mr::sign_p521(&mut psbt, &other, Some(&secp_key), &[0; 32])
            .unwrap()
            .is_empty()
    );
    assert!(!wallet.finalize_psbt(&mut psbt.clone()).unwrap());

    let signed = p2mr::sign_p521(&mut psbt, &p521_key, Some(&secp_key), &[7; 32]).unwrap();
    assert_eq!(signed.len(), 1);
    assert!(matches!(signed[0].key, MrKey::P521Secp256k1(..)));
    assert_eq!(signed[0].size, 64 + 132);
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    assert_eq!(witness.len(), 3);
    assert_eq!(witness.nth(0).unwrap().len(), 196);
    // `OP_PUSHDATA1 <98-byte key> OP_CHECKSIG`, of the ECC leaf version.
    assert_eq!(witness.nth(1).unwrap().len(), 2 + 98 + 1);
    assert_eq!(witness.nth(2).unwrap()[0], 0xc5);
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Ecc);
    assert!(spend.shrincs_signatures.is_empty());
    // The fee estimate is that of the 98-byte key and its 196-byte signature.
    assert_fee_rate(&psbt, fee_rate);

    // The chained rule: BIP 340 over the message with key_version 0x06, then P-521 over the
    // message and the BIP 340 signature.
    let message = witness_sighash(&psbt, 0x06, TapSighashType::Default);
    let (secp_sig, p521_sig, _, ty) = split_secp256k1_hybrid(witness.nth(0).unwrap(), false);
    assert_eq!(ty, None);
    Secp256k1::verification_only()
        .verify_schnorr(
            &schnorr::Signature::from_slice(secp_sig).unwrap(),
            &Message::from_digest(message),
            &xonly(&secp_key),
        )
        .unwrap();
    assert!(
        p521_key
            .public_key()
            .verify(&[&message[..], secp_sig].concat(), p521_sig)
    );
    assert!(!p521_key.public_key().verify(&message, p521_sig));

    // With a sighash type, the signature is 197 bytes.
    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.p2mr_ecc_spend();
    });
    psbt.inputs[0].sighash_type = Some(TapSighashType::SinglePlusAnyoneCanPay.into());
    let signed = p2mr::sign_p521(&mut psbt, &p521_key, Some(&secp_key), &[0; 32]).unwrap();
    assert_eq!(signed[0].size, 197);
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    assert_eq!(witness.nth(0).unwrap()[196], 0x83);
}

#[test]
fn spend_through_the_hybrid_secp256k1_leaf() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let mut signer = shrincs_signer(22);
    let pk = signer.public_key();
    let p521_key = p521::SecretKey::from_seed(b"hybrid secp256k1 leaf");
    let secp_key = secp256k1_key(22);
    let descriptor =
        p2mr::hybrid_secp256k1_and_ecc_descriptor(&pk, &p521_key.public_key(), &xonly(&secp_key));
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);

    let size = signer.max_next_signature_size(1).unwrap();
    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.shrincs_signature_size(size);
    });
    // Without every secret key, or with a wrong one, there is no signature and no state is used.
    let other_p521 = p521::SecretKey::from_seed(b"another key");
    for (p521_key, secp_key) in [
        (None, None),
        (Some(&p521_key), None),
        (None, Some(&secp_key)),
        (Some(&other_p521), Some(&secp_key)),
        (Some(&p521_key), Some(&secp256k1_key(99))),
    ] {
        assert!(
            p2mr::sign_pqc(&mut psbt, &mut signer, p521_key, secp_key)
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(shrincs::KeyState::Next(0))
    );
    // `sign_p521` only signs for the key of the ECC leaf, never for the one of the PQC leaf.
    let signed = p2mr::sign_p521(&mut psbt.clone(), &p521_key, Some(&secp_key), &[0; 32]).unwrap();
    assert_eq!(signed.len(), 1);
    assert!(matches!(signed[0].key, MrKey::P521Secp256k1(..)));

    let signed = p2mr::sign_pqc(&mut psbt, &mut signer, Some(&p521_key), Some(&secp_key)).unwrap();
    assert_eq!(signed.len(), 1);
    assert!(matches!(signed[0].key, MrKey::HybridSecp256k1(..)));
    assert_eq!(signed[0].shrincs, Some(FIRST));
    // The secp256k1, P-521 and SHRINCS signatures, and the sighash type.
    assert_eq!(signed[0].size, 64 + 132 + size);
    // Signing again keeps the valid signature, and the state.
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, Some(&p521_key), Some(&secp_key))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(shrincs::KeyState::Next(1))
    );

    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    // `<147-byte key> OP_CHECKSIG`, of the PQC leaf version.
    assert_eq!(witness.nth(1).unwrap().len(), 2 + 147 + 1);
    assert_eq!(witness.nth(2).unwrap()[0], 0xc3);
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Pqc);
    assert_eq!(spend.shrincs_signatures, [(pk, FIRST)]);
    assert_fee_rate(&psbt, fee_rate);

    // The chained rule, with key_version 0x07.
    let message = witness_sighash(&psbt, 0x07, TapSighashType::All);
    let (secp_sig, p521_sig, shrincs_sig, ty) =
        split_secp256k1_hybrid(witness.nth(0).unwrap(), true);
    assert_eq!(ty, Some(0x01));
    Secp256k1::verification_only()
        .verify_schnorr(
            &schnorr::Signature::from_slice(secp_sig).unwrap(),
            &Message::from_digest(message),
            &xonly(&secp_key),
        )
        .unwrap();
    let p521_message = [&message[..], secp_sig].concat();
    assert!(p521_key.public_key().verify(&p521_message, p521_sig));
    let shrincs_message = [&p521_message[..], p521_sig].concat();
    assert!(shrincs::scheme::verify(
        &shrincs_message,
        shrincs_sig,
        shrincs::TAPSCRIPT_CONTEXT,
        &pk
    ));
    // The SHRINCS signature does not verify without the secp256k1 signature.
    assert!(!shrincs::scheme::verify(
        &[&message[..], p521_sig].concat(),
        shrincs_sig,
        shrincs::TAPSCRIPT_CONTEXT,
        &pk
    ));

    // The ECC leaf of the same wallet takes the P-521 and secp256k1 keys alone.
    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.p2mr_ecc_spend();
    });
    let signed = p2mr::sign_p521(&mut psbt, &p521_key, Some(&secp_key), &[1; 32]).unwrap();
    assert_eq!(signed.len(), 1);
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Ecc);
    assert_fee_rate(&psbt, fee_rate);
}

#[test]
fn invalid_secp256k1_hybrid_spends_are_rejected() {
    let mut signer = shrincs_signer(23);
    let pk = signer.public_key();
    let p521_key = p521::SecretKey::from_seed(b"invalid secp256k1");
    let secp_key = secp256k1_key(23);
    let descriptor =
        p2mr::hybrid_secp256k1_and_ecc_descriptor(&pk, &p521_key.public_key(), &xonly(&secp_key));
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
    let (shrincs_secret, _) = shrincs::scheme::keygen(&seed(23), Structure::unbalanced(8)).unwrap();

    let with_witness = |psbt: &Psbt, edit: &dyn Fn(&mut Vec<Vec<u8>>)| {
        let mut psbt = psbt.clone();
        let mut items = psbt.inputs[0].final_script_witness.take().unwrap().to_vec();
        edit(&mut items);
        psbt.inputs[0].final_script_witness = Some(Witness::from_slice(&items));
        p2mr::verify_finalized_psbt_input(&psbt, 0)
    };
    // A signature made by the chained rule with the given parts' messages.
    let sign_parts = |message: &[u8; 32], p521_message: Option<&[u8]>, pqc: bool| {
        let secp_sig =
            Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(*message), &secp_key);
        let mut signature = secp_sig.as_ref().to_vec();
        let chained = [&message[..], &signature].concat();
        signature.extend_from_slice(&p521_key.sign(p521_message.unwrap_or(&chained), &[0; 32]));
        if pqc {
            let shrincs_message = [&message[..], &signature].concat();
            signature.extend_from_slice(
                &shrincs::scheme::sign(
                    &shrincs_message,
                    shrincs::TAPSCRIPT_CONTEXT,
                    &shrincs_secret,
                    None,
                    None,
                )
                .unwrap(),
            );
            signature.push(0x01);
        }
        signature
    };

    for pqc in [false, true] {
        let mut psbt = build(&mut wallet, fee_rate, |_| {});
        if pqc {
            p2mr::sign_pqc(&mut psbt, &mut signer, Some(&p521_key), Some(&secp_key)).unwrap();
        } else {
            p2mr::sign_p521(&mut psbt, &p521_key, Some(&secp_key), &[0; 32]).unwrap();
        }
        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        assert_eq!(spend.leaf.leaf_version() == MrLeafVersion::Pqc, pqc);

        // A changed byte in each part fails with the error of that part.
        let mut positions = vec![
            (5, VerifyError::InvalidSecp256k1Signature(0)),
            (63, VerifyError::InvalidSecp256k1Signature(0)),
            (64, VerifyError::InvalidP521Signature(0)),
            (195, VerifyError::InvalidP521Signature(0)),
        ];
        if pqc {
            positions.push((196 + 100, VerifyError::InvalidShrincsSignature(0)));
        }
        for (pos, expected) in positions {
            let result = with_witness(&psbt, &|items| items[0][pos] ^= 1);
            assert_eq!(result, Err(expected), "byte {pos}");
        }
        // Each part, in place of the others: the sizes are checked first.
        let result = with_witness(&psbt, &|items| {
            items[0].drain(..64);
        });
        assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
        let result = with_witness(&psbt, &|items| {
            items[0].drain(64..196);
        });
        assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
        // The P-521 and secp256k1 parts swapped round is not a signature of the right size
        // either way, so swap the secp256k1 part for a valid BIP 340 signature by another key.
        let result = with_witness(&psbt, &|items| {
            let message = witness_sighash(
                &psbt,
                if pqc { 0x07 } else { 0x06 },
                if pqc {
                    TapSighashType::All
                } else {
                    TapSighashType::Default
                },
            );
            let other = Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(message), &secp256k1_key(98));
            items[0][..64].copy_from_slice(other.as_ref());
        });
        assert_eq!(result, Err(VerifyError::InvalidSecp256k1Signature(0)));
        if !pqc {
            // An explicit SIGHASH_DEFAULT, or a sighash type byte too many.
            let result = with_witness(&psbt, &|items| items[0].push(0x00));
            assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
            let result = with_witness(&psbt, &|items| items[0].extend([0x01, 0x01]));
            assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
            // A 132 or 133-byte signature, that of a 66-byte key, is the wrong size.
            let result = with_witness(&psbt, &|items| items[0].truncate(133));
            assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
        }

        // Signatures made by hand, with each part's message right but for one thing.
        let (key_version, wrong_key_version, ty) = if pqc {
            (0x07, [0x01, 0x03, 0x06], TapSighashType::All)
        } else {
            (0x06, [0x00, 0x03, 0x07], TapSighashType::Default)
        };
        let message = witness_sighash(&psbt, key_version, ty);
        // All right: valid, which shows the hand-made signatures follow the rules.
        let good = sign_parts(&message, None, pqc);
        assert!(with_witness(&psbt, &|items| items[0] = good.clone()).is_ok());
        // A signature message with another key_version: the first part fails.
        for wrong in wrong_key_version {
            let signature = sign_parts(&witness_sighash(&psbt, wrong, ty), None, pqc);
            let result = with_witness(&psbt, &|items| items[0] = signature.clone());
            assert_eq!(
                result,
                Err(VerifyError::InvalidSecp256k1Signature(0)),
                "key_version {wrong}"
            );
        }
        // P-521 signing the bare signature message, without the secp256k1 signature.
        let signature = sign_parts(&message, Some(&message), pqc);
        let result = with_witness(&psbt, &|items| items[0] = signature.clone());
        assert_eq!(result, Err(VerifyError::InvalidP521Signature(0)));
    }
}

#[test]
fn checksigadd_multisig_with_secp256k1_hybrid_keys() {
    let fee_rate = FeeRate::from_sat_per_vb(3).unwrap();
    let mut signers = [shrincs_signer(30), shrincs_signer(31), shrincs_signer(32)];
    let p521_keys = [b"multi 0", b"multi 1", b"multi 2"].map(|s| p521::SecretKey::from_seed(s));
    let secp_keys = [secp256k1_key(30), secp256k1_key(31), secp256k1_key(32)];
    let s = signers.each_ref().map(|s| s.public_key());
    let p = p521_keys.each_ref().map(|k| k.public_key());
    let x = secp_keys.each_ref().map(xonly);
    // Every kind of key of each leaf version, in a 2-of-3.
    let descriptor = format!(
        "mr({{multi_mr(2,hybrid({},{},{}),hybrid({},{}),shrincs({})),multi_mr(2,p521({},{}),p521({}),p521({},{}))}})",
        s[0], p[0], x[0], s[1], p[1], s[2], p[0], x[0], p[1], p[2], x[2]
    );
    let (mut wallet, _) = get_funded_wallet_single(&descriptor);

    // The PQC leaf, signed by the first and the third key.
    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.shrincs_signature_size(signers[0].max_next_signature_size(1).unwrap());
    });
    let signed = p2mr::sign_pqc(
        &mut psbt,
        &mut signers[0],
        Some(&p521_keys[0]),
        Some(&secp_keys[0]),
    )
    .unwrap();
    assert_eq!(signed.len(), 1);
    assert!(matches!(signed[0].key, MrKey::HybridSecp256k1(..)));
    assert!(!wallet.finalize_psbt(&mut psbt.clone()).unwrap());
    let signed = p2mr::sign_pqc(&mut psbt, &mut signers[2], None, None).unwrap();
    assert!(matches!(signed[0].key, MrKey::Shrincs(..)));
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    // Three signature elements, the last key's first: `<sig 2> <> <sig 0> <script> <control>`.
    assert_eq!(witness.len(), 5);
    assert!(witness.nth(1).unwrap().is_empty());
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Pqc);
    assert_eq!(spend.signed, [true, false, true]);
    assert_eq!(spend.shrincs_signatures.len(), 2);
    assert!(paid_fee_rate(&psbt) >= fee_rate);
    // A changed secp256k1 part of the first key's signature.
    let mut bad = psbt.clone();
    let mut items = witness.to_vec();
    items[2][0] ^= 1;
    bad.inputs[0].final_script_witness = Some(Witness::from_slice(&items));
    assert_eq!(
        p2mr::verify_finalized_psbt_input(&bad, 0),
        Err(VerifyError::InvalidSecp256k1Signature(0))
    );
    // Three signatures where the threshold is two.
    let mut psbt3 = build(&mut wallet, fee_rate, |_| {});
    for (i, signer) in signers.iter_mut().enumerate() {
        p2mr::sign_pqc(&mut psbt3, signer, Some(&p521_keys[i]), Some(&secp_keys[i])).unwrap();
    }
    let signatures = psbt3.inputs[0]
        .proprietary
        .iter()
        .filter(|(key, _)| key.subtype == p2mr::PSBT_P2MR_SIG_SUBTYPE)
        .count();
    assert_eq!(signatures, 3);

    // The ECC leaf, signed by the second (P-521 alone) and the third (with secp256k1) key. The
    // first key's P-521 key signs nothing without its secp256k1 key.
    let mut psbt = build(&mut wallet, fee_rate, |builder| {
        builder.p2mr_ecc_spend();
    });
    assert!(
        p2mr::sign_p521(&mut psbt, &p521_keys[0], None, &[0; 32])
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        p2mr::sign_p521(&mut psbt, &p521_keys[1], Some(&secp_keys[1]), &[0; 32])
            .unwrap()
            .len(),
        1
    );
    assert!(!wallet.finalize_psbt(&mut psbt.clone()).unwrap());
    let signed = p2mr::sign_p521(&mut psbt, &p521_keys[2], Some(&secp_keys[2]), &[0; 32]).unwrap();
    assert!(matches!(signed[0].key, MrKey::P521Secp256k1(..)));
    assert_eq!(signed[0].size, 196);
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(spend.leaf.leaf_version(), MrLeafVersion::Ecc);
    assert_eq!(spend.signed, [false, true, true]);
    assert!(paid_fee_rate(&psbt) >= fee_rate);
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    assert_eq!(witness.nth(0).unwrap().len(), 196);
    assert_eq!(witness.nth(1).unwrap().len(), 132);
    assert!(witness.nth(2).unwrap().is_empty());

    let prevouts = vec![psbt.inputs[0].witness_utxo.clone().unwrap()];
    let mut tx = psbt.extract_tx_unchecked_fee_rate();
    tx.input[0].script_sig = bdk_wallet::bitcoin::ScriptBuf::from_bytes(vec![0x51]);
    assert_eq!(
        p2mr::verify_p2mr_input(&tx, 0, &prevouts),
        Err(p2mr::VerifyError::NotP2mr)
    );
}
