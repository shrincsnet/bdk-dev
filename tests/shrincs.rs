//! End-to-end tests of SHRINCS spending paths: descriptor, addresses, transaction building,
//! signing with state, finalization, and verification against the draft rules.

use std::str::FromStr;

use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::taproot::ControlBlock;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, Psbt, ScriptBuf, TapSighashType};
use bdk_wallet::shrincs::{
    self, KeyState, MemoryStateStore, PublicKey, ShrincsSigner, SignatureKind, StateStore,
    Structure, VerifyError,
};
use bdk_wallet::test_utils::*;
use bdk_wallet::{KeychainKind, Wallet};

const TPRV: &str = "tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L";

fn master() -> Xpriv {
    Xpriv::from_str(TPRV).unwrap()
}

fn seed(tag: u8) -> [u8; 48] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ tag)
}

fn recipient() -> ScriptBuf {
    ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap()
}

/// A wallet whose outputs can be spent by key path, or with the SHRINCS key alone.
fn fallback_wallet(pk: &PublicKey) -> Wallet {
    let external = shrincs::fallback_descriptor(format!("{TPRV}/86'/1'/0'/0/*"), pk);
    let internal = shrincs::fallback_descriptor(format!("{TPRV}/86'/1'/0'/1/*"), pk);
    get_funded_wallet(&external, &internal).0
}

/// A wallet whose outputs need a BIP 340 signature and a SHRINCS signature.
fn hybrid_wallet(pk: &PublicKey) -> Wallet {
    let external = shrincs::hybrid_descriptor(format!("{TPRV}/86'/1'/0'/0/*"), pk);
    let internal = shrincs::hybrid_descriptor(format!("{TPRV}/86'/1'/0'/1/*"), pk);
    get_funded_wallet(&external, &internal).0
}

fn build(wallet: &mut Wallet, shrincs_sig_size: Option<usize>, fee_rate: FeeRate) -> Psbt {
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(recipient(), Amount::from_sat(20_000))
        .fee_rate(fee_rate);
    if let Some(size) = shrincs_sig_size {
        builder.shrincs_signature_size(size);
    }
    builder.finish().unwrap()
}

/// The fee rate actually paid by a finalized PSBT.
fn paid_fee_rate(psbt: &Psbt) -> FeeRate {
    let fee = psbt.fee().unwrap();
    let tx = psbt.clone().extract_tx_unchecked_fee_rate();
    fee / tx.weight()
}

#[test]
fn descriptor_addresses_and_persistence() {
    let (_, pk) = shrincs::scheme::keygen(&seed(1), Structure::unbalanced(8)).unwrap();
    let wallet = fallback_wallet(&pk);

    // The public descriptor carries the SHRINCS key, and the wallet reports it.
    let descriptor = wallet.public_descriptor(KeychainKind::External).to_string();
    assert!(
        descriptor.contains(&format!("pk_mux(shrincs({pk}))")),
        "{descriptor}"
    );
    let keys = wallet.shrincs_keys(KeychainKind::External);
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].0, pk);
    assert!(keys[0].1.is_single());

    // Addresses are ordinary P2TR addresses, distinct per index although the SHRINCS key is fixed.
    let a0 = wallet.peek_address(KeychainKind::External, 0);
    let a1 = wallet.peek_address(KeychainKind::External, 1);
    assert!(a0.script_pubkey().is_p2tr());
    assert_ne!(a0.address, a1.address);
    assert!(wallet.is_mine(a1.script_pubkey()));

    // A different SHRINCS key gives different addresses: the key is committed to.
    let (_, other) = shrincs::scheme::keygen(&seed(2), Structure::unbalanced(8)).unwrap();
    assert_ne!(
        fallback_wallet(&other)
            .peek_address(KeychainKind::External, 0)
            .address,
        a0.address
    );

    // The descriptor survives a persistence round trip.
    let changeset = {
        let mut wallet = wallet;
        wallet.reveal_next_address(KeychainKind::External);
        // The funding update was applied, so everything is staged.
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
        descriptor
    );
    assert_eq!(
        loaded.peek_address(KeychainKind::External, 0).address,
        a0.address
    );
    assert_eq!(loaded.shrincs_keys(KeychainKind::External)[0].0, pk);
}

#[test]
fn spend_with_shrincs_alone_stateful() {
    let secp = Secp256k1::new();
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let mut signer =
        ShrincsSigner::generate(&seed(3), Structure::unbalanced(8), MemoryStateStore::new())
            .unwrap();
    let pk = signer.public_key();
    let mut wallet = fallback_wallet(&pk);

    // The signer knows how large its next signature is; the wallet budgets for exactly that.
    let size = signer.max_next_signature_size(1).unwrap();
    assert_eq!(size, shrincs::STATEFUL_SIGNATURE_SIZE_MIN + 1);
    let mut psbt = build(&mut wallet, Some(size), fee_rate);

    // The PSBT input describes the 0xc2 leaf.
    let (script, version) = psbt.inputs[0].tap_scripts.values().next().unwrap().clone();
    assert_eq!(version.to_consensus(), shrincs::TAPROOT_LEAF_MUX);
    assert_eq!(script.len(), 51);

    // Not signed yet.
    assert!(!wallet.finalize_psbt(&mut psbt).unwrap());

    let signed = signer.sign_psbt(&mut psbt, &secp).unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].input_index, 0);
    assert_eq!(signed[0].size, shrincs::STATEFUL_SIGNATURE_SIZE_MIN);
    assert_eq!(
        signed[0].kind,
        SignatureKind::Stateful {
            leaf_height: 254,
            leaf_index: 1
        }
    );
    // The counter was consumed.
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(KeyState::Next(1))
    );

    // Signing again does not sign the same message twice, nor consume state.
    assert!(signer.sign_psbt(&mut psbt, &secp).unwrap().is_empty());
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(KeyState::Next(1))
    );

    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    // The consumed signature does not linger in the PSBT.
    assert!(psbt.inputs[0].proprietary.is_empty());

    // Witness: <signature> <script> <control block>.
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    assert_eq!(witness.len(), 3);
    assert_eq!(witness.nth(0).unwrap().len(), 548);
    assert_eq!(witness.nth(1).unwrap(), script.as_bytes());
    let control = ControlBlock::decode(witness.nth(2).unwrap()).unwrap();
    assert_eq!(control.leaf_version.to_consensus(), 0xc2);

    // Valid under the draft rules.
    let spend = shrincs::verify_finalized_psbt_input(&secp, &psbt, 0).unwrap();
    assert_eq!(spend.signed, vec![true]);
    assert_eq!(spend.shrincs_signatures, vec![(pk, signed[0].kind)]);

    // The fee estimate was exact: the transaction pays the requested rate, within rounding.
    let paid = paid_fee_rate(&psbt);
    assert!(paid >= fee_rate, "{paid} < {fee_rate}");
    assert!(
        paid.to_sat_per_kwu() <= fee_rate.to_sat_per_kwu() + 15,
        "{paid} too far above"
    );

    // Changing the transaction after signing invalidates the signature.
    let mut tx = psbt.clone().extract_tx_unchecked_fee_rate();
    let prevouts = vec![psbt.inputs[0].witness_utxo.clone().unwrap()];
    shrincs::verify_mux_input(&secp, &tx, 0, &prevouts).unwrap();
    tx.output[0].value -= Amount::from_sat(1);
    assert_eq!(
        shrincs::verify_mux_input(&secp, &tx, 0, &prevouts),
        Err(VerifyError::InvalidSignature(0))
    );
}

#[test]
fn spend_statelessly_when_state_is_unknown() {
    let secp = Secp256k1::new();
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
    // A key restored from its seed: no state, so no stateful signatures.
    let (sk, pk) = shrincs::scheme::keygen(&seed(4), Structure::unbalanced(8)).unwrap();
    let mut wallet = fallback_wallet(&pk);

    for mut signer in [
        ShrincsSigner::stateless(sk.clone()),
        // A store which has never seen the key behaves the same.
        ShrincsSigner::new(sk.clone(), MemoryStateStore::new()),
    ] {
        assert_eq!(
            signer.max_next_signature_size(3).unwrap(),
            shrincs::MAX_SIGNATURE_SIZE + 1
        );
        // Without a size hint the wallet assumes the worst case, which is this case.
        let mut psbt = build(&mut wallet, None, fee_rate);
        let signed = signer.sign_psbt(&mut psbt, &secp).unwrap();
        assert_eq!(signed[0].kind, SignatureKind::Stateless);
        assert_eq!(signed[0].size, shrincs::STATELESS_SIGNATURE_SIZE);
        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        shrincs::verify_finalized_psbt_input(&secp, &psbt, 0).unwrap();
        let paid = paid_fee_rate(&psbt);
        assert!(paid >= fee_rate, "{paid} < {fee_rate}");
    }
}

#[test]
fn key_path_spend_is_unaffected() {
    let (_, pk) = shrincs::scheme::keygen(&seed(5), Structure::unbalanced(4)).unwrap();
    let mut wallet = fallback_wallet(&pk);
    let mut psbt = build(&mut wallet, None, FeeRate::from_sat_per_vb(2).unwrap());

    // An ordinary BIP 32 signer signs the key path, and nothing for the 0xc2 leaf.
    psbt.sign(&master(), wallet.secp_ctx()).unwrap();
    assert!(psbt.inputs[0].tap_key_sig.is_some());
    assert!(psbt.inputs[0].tap_script_sigs.is_empty());
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    // The cheap key path is used.
    assert_eq!(
        psbt.inputs[0].final_script_witness.as_ref().unwrap().len(),
        1
    );
    // ... which is not a 0xc2 spend.
    assert_eq!(
        shrincs::verify_finalized_psbt_input(wallet.secp_ctx(), &psbt, 0),
        Err(VerifyError::NotMuxSpend)
    );
}

#[test]
fn hybrid_spend_needs_both_signatures() {
    let secp = Secp256k1::new();
    let fee_rate = FeeRate::from_sat_per_vb(3).unwrap();
    let structure = Structure::balanced(4).unwrap();
    let mut signer = ShrincsSigner::generate(&seed(6), structure, MemoryStateStore::new()).unwrap();
    let pk = signer.public_key();
    let mut wallet = hybrid_wallet(&pk);
    let size = signer.max_next_signature_size(1).unwrap();
    assert_eq!(size, structure.signature_size(Some(0)) + 1);

    let unsigned = build(&mut wallet, Some(size), fee_rate);

    // The standard signer has nothing to sign: no key path, and it does not know leaf 0xc2.
    let mut psbt = unsigned.clone();
    psbt.sign(&master(), &secp).unwrap();
    assert_eq!(psbt, unsigned);

    // Only the BIP 340 signature: not enough.
    let mut schnorr_only = unsigned.clone();
    let signed = shrincs::sign_mux_schnorr(&mut schnorr_only, &master(), &secp).unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(schnorr_only.inputs[0].tap_script_sigs.len(), 1);
    assert!(!wallet.finalize_psbt(&mut schnorr_only).unwrap());

    // Only the SHRINCS signature: not enough either.
    let mut shrincs_only = unsigned.clone();
    signer.sign_psbt(&mut shrincs_only, &secp).unwrap();
    assert!(!wallet.finalize_psbt(&mut shrincs_only).unwrap());

    // Both, added in either order (the two signers are combined as a PSBT combiner would).
    let mut psbt = schnorr_only.clone();
    psbt.combine(shrincs_only).unwrap();
    // The SHRINCS signature for this message already exists: no new counter is consumed.
    assert!(signer.sign_psbt(&mut psbt, &secp).unwrap().is_empty());
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(KeyState::Next(1))
    );
    // Signing with BIP 340 again is a no-op as well.
    assert!(
        shrincs::sign_mux_schnorr(&mut psbt, &master(), &secp)
            .unwrap()
            .is_empty()
    );

    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    // <shrincs sig> <schnorr sig> <script> <control block>: the first key's signature is on top.
    assert_eq!(witness.len(), 4);
    assert_eq!(witness.nth(0).unwrap().len(), size - 1);
    assert_eq!(witness.nth(1).unwrap().len(), 64);

    let spend = shrincs::verify_finalized_psbt_input(&secp, &psbt, 0).unwrap();
    assert_eq!(spend.signed, vec![true, true]);
    assert_eq!(spend.leaf.k(), 2);
    let paid = paid_fee_rate(&psbt);
    assert!(paid >= fee_rate, "{paid} < {fee_rate}");
    assert!(
        paid.to_sat_per_kwu() <= fee_rate.to_sat_per_kwu() + 15,
        "{paid} too far above"
    );

    // A corrupted BIP 340 signature fails the script.
    let mut tx = psbt.clone().extract_tx_unchecked_fee_rate();
    let prevouts = vec![psbt.inputs[0].witness_utxo.clone().unwrap()];
    let mut items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|i| i.to_vec()).collect();
    items[1][10] ^= 1;
    tx.input[0].witness = bdk_wallet::bitcoin::Witness::from_slice(&items);
    assert_eq!(
        shrincs::verify_mux_input(&secp, &tx, 0, &prevouts),
        Err(VerifyError::InvalidSignature(0))
    );
    // Dropping a signature fails the threshold.
    items[1].clear();
    tx.input[0].witness = bdk_wallet::bitcoin::Witness::from_slice(&items);
    assert_eq!(
        shrincs::verify_mux_input(&secp, &tx, 0, &prevouts),
        Err(VerifyError::WrongSignatureCount {
            expected: 2,
            found: 1
        })
    );
}

#[test]
fn many_inputs_use_distinct_one_time_keys_until_exhaustion() {
    let secp = Secp256k1::new();
    // Depth 2: three stateful signatures, then the stateless fallback.
    let structure = Structure::unbalanced(2);
    let mut signer = ShrincsSigner::generate(&seed(7), structure, MemoryStateStore::new()).unwrap();
    let pk = signer.public_key();
    let mut wallet = fallback_wallet(&pk);
    for _ in 0..3 {
        receive_output_in_latest_block(&mut wallet, Amount::from_sat(30_000));
    }
    assert_eq!(wallet.list_unspent().count(), 4);

    let sizes = signer.next_signature_sizes(4).unwrap();
    assert_eq!(sizes, vec![548, 564, 564, 5777]);
    assert_eq!(signer.max_next_signature_size(4).unwrap(), 5778);

    let fee_rate = FeeRate::from_sat_per_vb(1).unwrap();
    let mut builder = wallet.build_tx();
    builder
        .drain_wallet()
        .drain_to(recipient())
        .fee_rate(fee_rate)
        .shrincs_signature_size(signer.max_next_signature_size(4).unwrap());
    let mut psbt = builder.finish().unwrap();
    assert_eq!(psbt.inputs.len(), 4);

    let signed = signer.sign_psbt(&mut psbt, &secp).unwrap();
    assert_eq!(signed.iter().map(|s| s.size).collect::<Vec<_>>(), sizes);
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(KeyState::Exhausted)
    );
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());

    let mut one_time_keys = std::collections::BTreeSet::new();
    let mut stateless = 0;
    for i in 0..4 {
        let spend = shrincs::verify_finalized_psbt_input(&secp, &psbt, i).unwrap();
        match spend.shrincs_signatures[0].1 {
            SignatureKind::Stateful {
                leaf_height,
                leaf_index,
            } => {
                assert!(
                    one_time_keys.insert((leaf_height, leaf_index)),
                    "one-time key reused"
                );
            }
            SignatureKind::Stateless => stateless += 1,
        }
    }
    assert_eq!((one_time_keys.len(), stateless), (3, 1));
    assert!(paid_fee_rate(&psbt) >= fee_rate);

    // Signatures are bound to their input: swapping two witnesses invalidates both.
    let mut tx = psbt.clone().extract_tx_unchecked_fee_rate();
    let prevouts: Vec<_> = psbt
        .inputs
        .iter()
        .map(|i| i.witness_utxo.clone().unwrap())
        .collect();
    let (w0, w1) = (tx.input[0].witness.clone(), tx.input[1].witness.clone());
    tx.input[0].witness = w1;
    tx.input[1].witness = w0;
    assert!(shrincs::verify_mux_input(&secp, &tx, 0, &prevouts).is_err());
}

#[test]
fn fee_bump_signs_the_new_transaction_with_a_new_one_time_key() {
    let secp = Secp256k1::new();
    let mut signer =
        ShrincsSigner::generate(&seed(8), Structure::unbalanced(8), MemoryStateStore::new())
            .unwrap();
    let pk = signer.public_key();
    let mut wallet = fallback_wallet(&pk);

    let mut psbt = build(&mut wallet, Some(549), FeeRate::from_sat_per_vb(2).unwrap());
    let first = signer.sign_psbt(&mut psbt, &secp).unwrap();
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let tx = psbt.extract_tx().unwrap();
    let txid = tx.compute_txid();
    insert_tx(&mut wallet, tx);

    let mut builder = wallet.build_fee_bump(txid).unwrap();
    builder
        .fee_rate(FeeRate::from_sat_per_vb(10).unwrap())
        .shrincs_signature_size(signer.max_next_signature_size(1).unwrap());
    let mut bumped = builder.finish().unwrap();
    let second = signer.sign_psbt(&mut bumped, &secp).unwrap();
    // A different message must never be signed with the same one-time key.
    assert_ne!(first[0].kind, second[0].kind);
    assert_eq!(
        second[0].kind,
        SignatureKind::Stateful {
            leaf_height: 253,
            leaf_index: 1
        }
    );
    assert_eq!(second[0].size, 564);
    assert!(wallet.finalize_psbt(&mut bumped).unwrap());
    shrincs::verify_finalized_psbt_input(&secp, &bumped, 0).unwrap();
    assert!(paid_fee_rate(&bumped) >= FeeRate::from_sat_per_vb(10).unwrap());
}

#[test]
fn explicit_sighash_type_is_appended_and_committed() {
    let secp = Secp256k1::new();
    let mut signer =
        ShrincsSigner::generate(&seed(9), Structure::unbalanced(8), MemoryStateStore::new())
            .unwrap();
    let mut wallet = fallback_wallet(&signer.public_key());
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(recipient(), Amount::from_sat(20_000))
        .sighash(TapSighashType::AllPlusAnyoneCanPay.into())
        .shrincs_signature_size(549);
    let mut psbt = builder.finish().unwrap();

    let signed = signer.sign_psbt(&mut psbt, &secp).unwrap();
    assert_eq!(signed[0].size, 549);
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    let element = witness.nth(0).unwrap().to_vec();
    assert_eq!(
        *element.last().unwrap(),
        TapSighashType::AllPlusAnyoneCanPay as u8
    );
    assert_eq!(
        shrincs::split_sighash_type(&element).unwrap().1,
        TapSighashType::AllPlusAnyoneCanPay
    );
    shrincs::verify_finalized_psbt_input(&secp, &psbt, 0).unwrap();

    // The sighash type byte is part of what is signed: changing or dropping it is invalid, and an
    // explicit zero byte is malformed.
    let mut tx = psbt.clone().extract_tx_unchecked_fee_rate();
    let prevouts = vec![psbt.inputs[0].witness_utxo.clone().unwrap()];
    let rest: Vec<Vec<u8>> = witness.iter().skip(1).map(|i| i.to_vec()).collect();
    for replacement in [Some(TapSighashType::All as u8), Some(0u8), None] {
        let mut element = element.clone();
        element.pop();
        element.extend(replacement);
        let mut items = vec![element];
        items.extend(rest.clone());
        tx.input[0].witness = bdk_wallet::bitcoin::Witness::from_slice(&items);
        assert_eq!(
            shrincs::verify_mux_input(&secp, &tx, 0, &prevouts),
            Err(VerifyError::InvalidSignature(0)),
            "{replacement:?}"
        );
    }
}

#[test]
fn signer_ignores_leaves_it_cannot_use() {
    let secp = Secp256k1::new();
    let mut signer =
        ShrincsSigner::generate(&seed(10), Structure::unbalanced(8), MemoryStateStore::new())
            .unwrap();
    let pk = signer.public_key();
    let (_, other_pk) = shrincs::scheme::keygen(&seed(11), Structure::unbalanced(8)).unwrap();

    // A wallet for another SHRINCS key: nothing to sign, no state consumed.
    let mut wallet = fallback_wallet(&other_pk);
    let mut psbt = build(&mut wallet, None, FeeRate::from_sat_per_vb(1).unwrap());
    assert!(signer.sign_psbt(&mut psbt, &secp).unwrap().is_empty());

    // A leaf with our key which the spent output does not commit to must not cost us a one-time
    // key: here the PSBT of a wallet for our key is pointed at an output of the other wallet.
    let mut ours = fallback_wallet(&pk);
    let mut forged = build(&mut ours, None, FeeRate::from_sat_per_vb(1).unwrap());
    forged.inputs[0].witness_utxo = psbt.inputs[0].witness_utxo.clone();
    forged.inputs[0].non_witness_utxo = None;
    assert!(signer.sign_psbt(&mut forged, &secp).unwrap().is_empty());
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(KeyState::Next(0))
    );

    // A missing previous output is an error, again without consuming state.
    let mut incomplete = build(&mut ours, None, FeeRate::from_sat_per_vb(1).unwrap());
    incomplete.inputs[0].witness_utxo = None;
    incomplete.inputs[0].non_witness_utxo = None;
    assert!(signer.sign_psbt(&mut incomplete, &secp).is_err());
    assert_eq!(
        signer.store().unwrap().state(&pk).unwrap(),
        Some(KeyState::Next(0))
    );
}

#[test]
fn seed_derivation_is_deterministic_and_path_dependent() {
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
    let a = shrincs::seed_from_xprv(&secp, &master(), &path).unwrap();
    assert_eq!(a, shrincs::seed_from_xprv(&secp, &master(), &path).unwrap());
    let other = DerivationPath::from_str("m/360'/1'/1'").unwrap();
    assert_ne!(
        a,
        shrincs::seed_from_xprv(&secp, &master(), &other).unwrap()
    );

    // A key regenerated from the wallet seed is the same key, without its state.
    let (sk, pk) = shrincs::scheme::keygen(&a, Structure::unbalanced(4)).unwrap();
    let (_, again) = shrincs::scheme::keygen(&a, Structure::unbalanced(4)).unwrap();
    assert_eq!(pk, again);
    let signer = ShrincsSigner::stateless(sk);
    assert_eq!(signer.next_signature_sizes(2).unwrap(), vec![5777, 5777]);
}

#[test]
fn verify_mux_rejects_non_empty_script_sig_and_two_item_annex_prefix() {
    let secp = Secp256k1::new();
    let mut signer =
        ShrincsSigner::generate(&seed(12), Structure::unbalanced(4), MemoryStateStore::new())
            .unwrap();
    let mut wallet = fallback_wallet(&signer.public_key());
    let mut psbt = build(&mut wallet, None, FeeRate::from_sat_per_vb(1).unwrap());
    signer.sign_psbt(&mut psbt, &secp).unwrap();
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());

    let prevouts = vec![psbt.inputs[0].witness_utxo.clone().unwrap()];
    let mut tx = psbt.extract_tx_unchecked_fee_rate();
    assert!(shrincs::verify_mux_input(&secp, &tx, 0, &prevouts).is_ok());

    tx.input[0].script_sig = bdk_wallet::bitcoin::ScriptBuf::from_bytes(vec![0x51]);
    assert_eq!(
        shrincs::verify_mux_input(&secp, &tx, 0, &prevouts),
        Err(VerifyError::NotMuxSpend)
    );

    tx.input[0].script_sig = bdk_wallet::bitcoin::ScriptBuf::new();
    tx.input[0].witness = bdk_wallet::bitcoin::Witness::from_slice(&[vec![0x01], vec![0x50, 0x01]]);
    assert_eq!(
        shrincs::verify_mux_input(&secp, &tx, 0, &prevouts),
        Err(VerifyError::NotMuxSpend)
    );
}
