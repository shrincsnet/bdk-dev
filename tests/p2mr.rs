//! End-to-end tests of Pay-to-Merkle-Root outputs: descriptor, address, transaction building,
//! signing with each kind of key, finalization, and verification against the rules of the node.

use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Psbt, ScriptBuf, TapSighashType, Witness};
use bdk_wallet::p2mr::{self, MrKey, MrLeafVersion, VerifyError, p521};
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

    let signed = p2mr::sign_p521(&mut psbt, &p521_key, &[7; 32]).unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].size, 132);
    assert!(matches!(signed[0].key, MrKey::P521(..)));
    // Another key signs nothing.
    let other = p521::SecretKey::from_seed(b"another key");
    assert!(
        p2mr::sign_p521(&mut psbt.clone(), &other, &[0; 32])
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
    p2mr::sign_pqc(&mut psbt, &mut signer, None).unwrap();
    p2mr::sign_p521(&mut psbt, &p521_key, &[0; 32]).unwrap();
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
    let signed = p2mr::sign_p521(&mut psbt, &p521_key, &[0; 32]).unwrap();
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
    let signed = p2mr::sign_pqc(&mut psbt, &mut signer, None).unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].size, size);
    assert_eq!(signed[0].shrincs, Some(FIRST));
    assert!(matches!(signed[0].key, MrKey::Shrincs(..)));

    // Signing again does not consume state: the signature is still valid.
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, None)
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
    let signed = p2mr::sign_pqc(&mut psbt, &mut stateless, None).unwrap();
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
        p2mr::sign_pqc(&mut psbt, &mut signer, None)
            .unwrap()
            .is_empty()
    );
    let other = p521::SecretKey::from_seed(b"another key");
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, Some(&other))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(shrincs::KeyState::Next(0))
    );

    let signed = p2mr::sign_pqc(&mut psbt, &mut signer, Some(&p521_key)).unwrap();
    assert_eq!(signed.len(), 1);
    assert!(matches!(signed[0].key, MrKey::Hybrid(..)));
    // The P-521 signature, the SHRINCS signature and the sighash type.
    assert_eq!(signed[0].size, 132 + size);
    assert!(
        p2mr::sign_pqc(&mut psbt, &mut signer, Some(&p521_key))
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
            p2mr::sign_p521(&mut psbt, &p521_key, &[0; 32]).unwrap();
        } else {
            p2mr::sign_pqc(&mut psbt, signer, Some(&p521_key)).unwrap();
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
        // A changed signature, in either half of a hybrid one.
        for pos in [10, 140] {
            let result = with_witness(&psbt, &|items| {
                if pos < items[0].len() {
                    items[0][pos] ^= 1
                } else {
                    items[0][0] ^= 1
                }
            });
            assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
        }
        // A changed sighash type.
        let result = with_witness(&psbt, &|items| {
            if ecc {
                items[0].push(0x01)
            } else {
                *items[0].last_mut().unwrap() = 0x02
            }
        });
        assert_eq!(result, Err(VerifyError::InvalidSignature(0)));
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

    // A PQC signature without its sighash type byte.
    let psbt = finalized(&mut wallet, &mut signer, false);
    let result = with_witness(&psbt, &|items| {
        items[0].pop();
    });
    assert_eq!(result, Err(VerifyError::InvalidSignature(0)));

    // A transaction changed after signing.
    let mut changed = psbt.clone();
    changed.unsigned_tx.output[0].value += Amount::from_sat(1);
    assert_eq!(
        p2mr::verify_finalized_psbt_input(&changed, 0),
        Err(VerifyError::InvalidSignature(0))
    );
}
