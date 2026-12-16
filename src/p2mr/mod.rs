//! Pay-to-Merkle-Root outputs with SHRINCS, P-521 and hybrid keys.
//!
//! This module lets a [`Wallet`](crate::Wallet) receive to and spend from Pay-to-Merkle-Root
//! (P2MR, [BIP 360]) outputs as the prototype node of <https://github.com/shrincsnet/bitcoin-dev>
//! (branch `26-12-08-p2mr-shrincs-p521`) defines them in its `doc/p2mr-pqc.md`, after the
//! design of "Design for a Bitcoin cryptography upgrade" (Delving Bitcoin, December 2026):
//!
//! * the output is a witness program of version 2, the Merkle root of a script tree. There is no
//!   internal key and no key path. secp256k1 only appears as a part of a hybrid key, never on its
//!   own;
//! * a leaf of the **PQC leaf version `0xc2`** takes [SHRINCS] keys (key type `0x01`), hybrid keys
//!   which need a SHRINCS signature and a P-521 signature (`0x03`), or hybrid keys which need a
//!   secp256k1, a P-521 and a SHRINCS signature (`0x07`);
//! * a leaf of the **ECC leaf version `0xc4`** takes 66-byte P-521 keys, signed for with BIP 340
//!   style Schnorr signatures ([`bdk_p521`]), or 98-byte hybrid keys of a P-521 key and an x-only
//!   secp256k1 key, which need a BIP 340 signature and a P-521 signature. A consensus "Tripwire"
//!   disables this leaf version, both kinds of key, once someone proves that P-521 is broken.
//!
//! # Experimental: do not use with real funds
//!
//! Only test networks which run that node enforce these rules. Everywhere else a witness program
//! of version 2 is spendable by anyone. The design is a sketch, the node fills its gaps with
//! choices of its own, and all of it can change.
//!
//! # Descriptors
//!
//! The descriptor is `mr(TREE)`, where `TREE` is a leaf or `{TREE,TREE}`, and a leaf is
//! `pk_mr(KEY)` or `multi_mr(k,KEY,...)` with keys `shrincs(HEX)`, `hybrid(SHRINCS_HEX,P521_HEX)`,
//! `hybrid(SHRINCS_HEX,P521_HEX,SECP256K1_HEX)`, `p521(HEX)` or `p521(P521_HEX,SECP256K1_HEX)`,
//! where `SECP256K1_HEX` is an x-only key of 64 hex characters. See
//! [`miniscript::descriptor::mr`]. Things to know:
//!
//! * **A tree of a single leaf is spendable by anyone**, so a descriptor has two leaves or more.
//! * None of these keys can be derived from an extended public key, not even the secp256k1 part. An
//!   `mr()` descriptor has no wildcard and describes **one address**: use it with
//!   [`Wallet::create_single`](crate::Wallet::create_single). Change goes back to that address.
//!
//! [`pqc_and_ecc_descriptor`], [`hybrid_and_ecc_descriptor`], [`shrincs_descriptor`] and, with a
//! secp256k1 key, [`pqc_and_ecc_secp256k1_descriptor`] and
//! [`hybrid_secp256k1_and_ecc_descriptor`] build the common ones.
//!
//! # Signing
//!
//! The wallet holds no keys. To spend:
//!
//! 1. build a PSBT with [`Wallet::build_tx`](crate::Wallet::build_tx). Tell the builder which leaf
//!    will be signed for, so that it estimates the fee for the right witness:
//!    [`TxBuilder::p2mr_ecc_spend`](crate::TxBuilder::p2mr_ecc_spend) for the ECC leaf version, or
//!    [`TxBuilder::shrincs_signature_size`](crate::TxBuilder::shrincs_signature_size) for the PQC
//!    leaf version. Without either it assumes the largest possible witness;
//! 2. sign with [`sign_p521`] for the keys of ECC leaves, or with [`sign_pqc`] for the SHRINCS and
//!    hybrid keys of PQC leaves. A hybrid key is only signed for when all of its secret keys are
//!    given;
//! 3. finalize with [`Wallet::finalize_psbt`](crate::Wallet::finalize_psbt), which uses the
//!    smallest witness the signatures allow.
//!
//! [`verify_finalized_psbt_input`] checks the result against the rules of the node.
//!
//! A signature of the PQC leaf version always ends in a sighash type byte, so an input without a
//! sighash type in the PSBT is signed with `SIGHASH_ALL`. In the ECC leaf version it is signed
//! with `SIGHASH_DEFAULT`, as in taproot.
//!
//! ## Hybrid signatures
//!
//! The signature of a hybrid key is the concatenation of the signature of each scheme, weakest
//! first, then the sighash type byte if there is one: `secp256k1 (64) || P-521 (132) ||
//! SHRINCS || sighash type`, leaving out the schemes the key does not have. Each part signs the
//! signature message followed by every signature before it:
//!
//! * the secp256k1 part is a BIP 340 signature of the 32-byte signature message;
//! * the P-521 part signs `message || secp256k1 signature` (just `message` without secp256k1);
//! * the SHRINCS part signs `message || secp256k1 signature || P-521 signature`.
//!
//! So nobody can replace the signature of a weaker scheme without the keys of the stronger ones,
//! even once the weaker scheme is broken. The `key_version` of the signature message is the key
//! type byte in the PQC leaf version (`0x01`, `0x03` or `0x07`), zero for a P-521 key and `0x06`
//! for a P-521 and secp256k1 key in the ECC leaf version ([`MrKey::key_version`]).
//!
//! # PSBT fields
//!
//! BIP 371 has no field for a control block without an internal key, so the leaves and the
//! signatures travel in proprietary input fields: see [`PSBT_P2MR_PREFIX`]. A hybrid signature is
//! stored whole, as it goes in the witness.
//!
//! [BIP 360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
//! [SHRINCS]: https://github.com/SHRINCS/shrincs-bip

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use bdk_p521 as p521;
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{self, Keypair, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::Prevouts;
use bitcoin::taproot::{TAPROOT_ANNEX_PREFIX, TapLeafHash};
use bitcoin::{Psbt, Script, TapSighashType, Transaction, TxOut};
pub use miniscript::descriptor::mr::{
    MR_MAX_KEYS, P2MR_ECC_KEY_VERSION_P521, P2MR_ECC_KEY_VERSION_P521_SECP256K1,
    P2MR_KEY_TYPE_HYBRID, P2MR_KEY_TYPE_HYBRID_SECP256K1, P2MR_KEY_TYPE_SHRINCS, P2MR_LEAF_ECC,
    P2MR_LEAF_PQC, P2MR_PQC_MAX_STACK_ELEMENT_SIZE, P521_PUBLIC_KEY_SIZE,
    P521_SECP256K1_PUBLIC_KEY_SIZE, P521_SIGNATURE_SIZE, PSBT_P2MR_LEAF_SCRIPT_SUBTYPE,
    PSBT_P2MR_PREFIX, PSBT_P2MR_SIG_SUBTYPE, SECP256K1_PUBLIC_KEY_SIZE, SECP256K1_SIGNATURE_SIZE,
    is_p2mr, psbt_leaf_script_key, verify_p2mr_commitment,
};
pub use miniscript::descriptor::{Mr, MrKey, MrLeaf, MrLeafVersion, MrTree, P521Pk, ShrincsPk};

use crate::shrincs::sighash::{psbt_prevouts, psbt_sighash_type};
use crate::shrincs::{
    PublicKey as ShrincsPublicKey, ShrincsSigner, SighashError, SignError, SignatureKind,
    StateStore, TAPSCRIPT_CONTEXT, mux_sighash,
};

/// The signature operations budget cost of one signature check, as in BIP 342.
pub const SIGOPS_COST: i64 = 50;

/// The maximum stack element size in the ECC leaf version, as in BIP 342.
pub const P2MR_ECC_MAX_STACK_ELEMENT_SIZE: usize = 520;

/// A descriptor for outputs which can be spent with the SHRINCS key, or with the P-521 key:
/// `mr({pk_mr(shrincs(SHRINCS)),pk_mr(p521(P521))})`.
///
/// This is the output the design has in mind: the P-521 leaf keeps spends small while P-521
/// holds, and the SHRINCS leaf remains when the ECC leaf version is disabled.
pub fn pqc_and_ecc_descriptor(shrincs: &ShrincsPublicKey, p521: &p521::PublicKey) -> String {
    format!("mr({{pk_mr(shrincs({shrincs})),pk_mr(p521({p521}))}})")
}

/// A descriptor for outputs which can be spent with both keys together, or with the P-521 key:
/// `mr({pk_mr(hybrid(SHRINCS,P521)),pk_mr(p521(P521))})`.
///
/// Once the ECC leaf version is disabled, a spend needs a signature of each scheme, so it is as
/// secure as the stronger of the two.
pub fn hybrid_and_ecc_descriptor(shrincs: &ShrincsPublicKey, p521: &p521::PublicKey) -> String {
    format!("mr({{pk_mr(hybrid({shrincs},{p521})),pk_mr(p521({p521}))}})")
}

/// A descriptor for outputs which can only be spent with the SHRINCS key:
/// `mr({pk_mr(shrincs(SHRINCS)),pk_mr(shrincs(SHRINCS))})`.
///
/// The leaf is there twice because a tree of a single leaf is spendable by anyone.
pub fn shrincs_descriptor(shrincs: &ShrincsPublicKey) -> String {
    format!("mr({{pk_mr(shrincs({shrincs})),pk_mr(shrincs({shrincs}))}})")
}

/// A descriptor for outputs which can be spent with the SHRINCS key, or with the P-521 and
/// secp256k1 keys together: `mr({pk_mr(shrincs(SHRINCS)),pk_mr(p521(P521,SECP256K1))})`.
///
/// As [`pqc_and_ecc_descriptor`], with an ECC leaf which also needs a secp256k1 signature, so that
/// it is as secure as the stronger of P-521 and secp256k1 until the Tripwire disables it.
pub fn pqc_and_ecc_secp256k1_descriptor(
    shrincs: &ShrincsPublicKey,
    p521: &p521::PublicKey,
    secp256k1: &XOnlyPublicKey,
) -> String {
    format!("mr({{pk_mr(shrincs({shrincs})),pk_mr(p521({p521},{secp256k1}))}})")
}

/// A descriptor for outputs which can be spent with the three keys together, or with the P-521
/// and secp256k1 keys together:
/// `mr({pk_mr(hybrid(SHRINCS,P521,SECP256K1)),pk_mr(p521(P521,SECP256K1))})`.
///
/// Every spend needs a signature of each of the ECC schemes. Once the ECC leaf version is disabled
/// it needs a SHRINCS signature as well, so it is as secure as the strongest of the three.
pub fn hybrid_secp256k1_and_ecc_descriptor(
    shrincs: &ShrincsPublicKey,
    p521: &p521::PublicKey,
    secp256k1: &XOnlyPublicKey,
) -> String {
    format!("mr({{pk_mr(hybrid({shrincs},{p521},{secp256k1})),pk_mr(p521({p521},{secp256k1}))}})")
}

/// The signature message of a P2MR spend: that of BIP 342 for the leaf `leaf_hash`, with
/// `key_version` set by the key ([`MrKey::key_version`]).
pub fn p2mr_sighash<T: core::borrow::Borrow<TxOut>>(
    tx: &Transaction,
    input_index: usize,
    prevouts: &Prevouts<T>,
    leaf_hash: TapLeafHash,
    key: &MrKey,
    sighash_type: TapSighashType,
) -> Result<bitcoin::TapSighash, SighashError> {
    mux_sighash(
        tx,
        input_index,
        prevouts,
        leaf_hash,
        key.key_version(),
        sighash_type,
    )
}

/// A P2MR leaf of a PSBT input which the spent output commits to.
struct InputLeaf {
    leaf: MrLeaf,
    leaf_hash: TapLeafHash,
}

// The leaves of a PSBT input which follow a known template and are committed to by the output
// the input spends. Anything else is ignored, so that a signer is never led to sign, and to
// spend state, for a leaf which cannot be used.
fn input_leaves(psbt: &Psbt, input_index: usize, prevout: &TxOut) -> Vec<InputLeaf> {
    let Some(input) = psbt.inputs.get(input_index) else {
        return Vec::new();
    };
    input
        .proprietary
        .iter()
        .filter(|(key, _)| {
            key.prefix == PSBT_P2MR_PREFIX && key.subtype == PSBT_P2MR_LEAF_SCRIPT_SUBTYPE
        })
        .filter_map(|(key, script)| {
            let script = Script::from_bytes(script);
            let (version, leaf_hash) =
                verify_p2mr_commitment(&prevout.script_pubkey, script, &key.key)?;
            Some(InputLeaf {
                leaf: MrLeaf::parse_script(script, version)?,
                leaf_hash,
            })
        })
        .collect()
}

fn has_leaves(psbt: &Psbt, input_index: usize) -> bool {
    psbt.inputs[input_index]
        .proprietary
        .keys()
        .any(|key| key.prefix == PSBT_P2MR_PREFIX && key.subtype == PSBT_P2MR_LEAF_SCRIPT_SUBTYPE)
}

fn is_finalized(psbt: &Psbt, input_index: usize) -> bool {
    let input = &psbt.inputs[input_index];
    input.final_script_witness.is_some() || input.final_script_sig.is_some()
}

/// A signature added to a PSBT by [`sign_p521`] or [`sign_pqc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2mrSigned {
    /// The index of the signed input.
    pub input_index: usize,
    /// The hash of the leaf the signature is for.
    pub leaf_hash: TapLeafHash,
    /// The key which signed. For a hybrid key, the signature has a part for each scheme of the
    /// key.
    pub key: MrKey,
    /// The signing path of the SHRINCS signature, if the key has a SHRINCS key.
    pub shrincs: Option<SignatureKind>,
    /// The size of the signature as it will appear in the witness, with all its parts and its
    /// sighash type byte, if any.
    pub size: usize,
}

/// Whether the given keys can sign for `key`: every part `key` has is given, and is the same.
fn key_is_ours(
    key: &MrKey,
    shrincs: Option<&ShrincsPk>,
    p521: Option<&P521Pk>,
    secp256k1: Option<&XOnlyPublicKey>,
) -> bool {
    fn part_matches<T: PartialEq>(part: Option<&T>, ours: Option<&T>) -> bool {
        part.is_none_or(|part| Some(part) == ours)
    }
    part_matches(key.shrincs(), shrincs)
        && part_matches(key.p521(), p521)
        && part_matches(key.secp256k1(), secp256k1)
}

/// The ECC parts of the signature of `key` for the signature message `message`:
/// `secp256k1 signature || P-521 signature`, leaving out the schemes `key` does not have, by the
/// chained rule (see the [module documentation](self#hybrid-signatures)).
///
/// The caller checked that the secret keys for every ECC part of `key` are given.
fn sign_ecc_parts(
    key: &MrKey,
    message: &[u8; 32],
    p521: Option<&p521::SecretKey>,
    secp256k1: Option<(&Secp256k1<secp256k1::SignOnly>, &Keypair)>,
    aux: &[u8; 32],
) -> Vec<u8> {
    let mut parts = Vec::with_capacity(SECP256K1_SIGNATURE_SIZE + P521_SIGNATURE_SIZE);
    if key.secp256k1().is_some() {
        let (secp, keypair) = secp256k1.expect("checked by the caller");
        let signature = secp.sign_schnorr_with_aux_rand(
            &secp256k1::Message::from_digest(*message),
            keypair,
            aux,
        );
        parts.extend_from_slice(signature.as_ref());
    }
    if key.p521().is_some() {
        let p521 = p521.expect("checked by the caller");
        let mut signed = message.to_vec();
        signed.extend_from_slice(&parts);
        parts.extend_from_slice(&p521.sign(&signed, aux));
    }
    parts
}

/// Signs, with a P-521 key, and a secp256k1 key if `secp256k1` is given, every P2MR input of
/// `psbt` which has a leaf of the ECC leaf version with those keys:
///
/// * a 66-byte `p521(P521_KEY)` key is signed for if `secret_key` is the secret key of `P521_KEY`;
/// * a 98-byte `p521(P521_KEY,SECP256K1_KEY)` key is also signed for if `secp256k1` is the key pair
///   of `SECP256K1_KEY`. The signature is the BIP 340 signature of the signature message, then the
///   P-521 signature of the message and that BIP 340 signature together (see the [module
///   documentation](self#hybrid-signatures)).
///
/// `aux` is the auxiliary randomness of each signature, P-521 and secp256k1 alike: see
/// [`p521::SecretKey::sign`] and BIP 340. Returns the signatures added, which
/// [`Wallet::finalize_psbt`](crate::Wallet::finalize_psbt) picks up.
///
/// This does not sign for keys of the PQC leaf version, which need the SHRINCS key too: see
/// [`sign_pqc`].
pub fn sign_p521(
    psbt: &mut Psbt,
    secret_key: &p521::SecretKey,
    secp256k1: Option<&Keypair>,
    aux: &[u8; 32],
) -> Result<Vec<P2mrSigned>, SighashError> {
    let p521_pk = P521Pk::from_bytes(secret_key.public_key().to_bytes());
    let secp256k1_pk = secp256k1.map(|keypair| keypair.x_only_public_key().0);
    let secp = secp256k1.map(|_| Secp256k1::signing_only());
    let secp256k1 = secp.as_ref().zip(secp256k1);
    let mut signed = Vec::new();
    for input_index in 0..psbt.inputs.len().min(psbt.unsigned_tx.input.len()) {
        if is_finalized(psbt, input_index) || !has_leaves(psbt, input_index) {
            continue;
        }
        let prevouts = psbt_prevouts(psbt)?;
        let sighash_type = psbt_sighash_type(psbt, input_index)?;
        for InputLeaf { leaf, leaf_hash } in input_leaves(psbt, input_index, &prevouts[input_index])
        {
            for (position, key) in leaf.keys().iter().enumerate() {
                if key.leaf_version() != MrLeafVersion::Ecc
                    || !key_is_ours(key, None, Some(&p521_pk), secp256k1_pk.as_ref())
                    || leaf.keys()[..position].contains(key)
                {
                    continue;
                }
                let message = p2mr_sighash(
                    &psbt.unsigned_tx,
                    input_index,
                    &Prevouts::All(&prevouts),
                    leaf_hash,
                    key,
                    sighash_type,
                )?
                .to_byte_array();
                let mut signature = sign_ecc_parts(key, &message, Some(secret_key), secp256k1, aux);
                if sighash_type != TapSighashType::Default {
                    signature.push(sighash_type as u8);
                }
                signed.push(P2mrSigned {
                    input_index,
                    leaf_hash,
                    key: *key,
                    shrincs: None,
                    size: signature.len(),
                });
                psbt.inputs[input_index]
                    .proprietary
                    .insert(key.psbt_sig_key(&leaf_hash), signature);
            }
        }
    }
    Ok(signed)
}

/// The sighash type of a signature of the PQC leaf version for an input whose PSBT sighash type
/// is `sighash_type`: the byte is mandatory and not zero, so the default is `SIGHASH_ALL`.
fn pqc_sighash_type(sighash_type: TapSighashType) -> TapSighashType {
    match sighash_type {
        TapSighashType::Default => TapSighashType::All,
        ty => ty,
    }
}

/// Signs, with a SHRINCS key, every P2MR input of `psbt` which has a leaf of the PQC leaf
/// version with that key.
///
/// * For a `shrincs(KEY)` key the signature is the SHRINCS signature of the signature message.
/// * For a `hybrid(KEY,P521_KEY)` key it is the P-521 signature of the signature message, then the
///   SHRINCS signature of the message and that P-521 signature together. Such keys are only signed
///   for if `p521` is the secret key of `P521_KEY`.
/// * For a `hybrid(KEY,P521_KEY,SECP256K1_KEY)` key it is the BIP 340 signature of the signature
///   message, then the P-521 signature of the message and the BIP 340 signature, then the SHRINCS
///   signature of the message and both signatures (see the [module
///   documentation](self#hybrid-signatures)). Such keys are only signed for if `p521` is the secret
///   key of `P521_KEY` and `secp256k1` the key pair of `SECP256K1_KEY`.
///
/// The P-521 and secp256k1 signatures are deterministic (their auxiliary randomness is zero), so
/// that signing the same transaction again gives the same message to the SHRINCS key.
///
/// Returns the signatures added, which
/// [`Wallet::finalize_psbt`](crate::Wallet::finalize_psbt) picks up. If an error occurs, the
/// signatures added so far remain in the PSBT.
///
/// As [`ShrincsSigner::sign_psbt`], this consumes one unit of the signer's state per signature,
/// and skips a key which already has a valid signature for the transaction as it is.
pub fn sign_pqc<S: StateStore>(
    psbt: &mut Psbt,
    signer: &mut ShrincsSigner<S>,
    p521: Option<&p521::SecretKey>,
    secp256k1: Option<&Keypair>,
) -> Result<Vec<P2mrSigned>, SignError<S::Error>> {
    let shrincs_pk = ShrincsPk::from_bytes(signer.public_key().to_bytes());
    let p521_pk = p521.map(|key| P521Pk::from_bytes(key.public_key().to_bytes()));
    let secp256k1_pk = secp256k1.map(|keypair| keypair.x_only_public_key().0);
    let secp = secp256k1.map(|_| Secp256k1::signing_only());
    let secp256k1 = secp.as_ref().zip(secp256k1);
    let verify_secp = Secp256k1::verification_only();
    let mut signed = Vec::new();
    for input_index in 0..psbt.inputs.len().min(psbt.unsigned_tx.input.len()) {
        if is_finalized(psbt, input_index) || !has_leaves(psbt, input_index) {
            continue;
        }
        let prevouts = psbt_prevouts(psbt)?;
        let sighash_type = pqc_sighash_type(psbt_sighash_type(psbt, input_index)?);
        for InputLeaf { leaf, leaf_hash } in input_leaves(psbt, input_index, &prevouts[input_index])
        {
            for key in leaf.keys() {
                if key.leaf_version() != MrLeafVersion::Pqc
                    || !key_is_ours(
                        key,
                        Some(&shrincs_pk),
                        p521_pk.as_ref(),
                        secp256k1_pk.as_ref(),
                    )
                {
                    continue;
                }
                let message = p2mr_sighash(
                    &psbt.unsigned_tx,
                    input_index,
                    &Prevouts::All(&prevouts),
                    leaf_hash,
                    key,
                    sighash_type,
                )?
                .to_byte_array();
                let psbt_key = key.psbt_sig_key(&leaf_hash);

                // Never sign the same message twice: keep a signature which is already valid.
                if let Some(existing) = psbt.inputs[input_index].proprietary.get(&psbt_key) {
                    let valid = check_signature(&verify_secp, key, existing, |ty| {
                        (ty == sighash_type).then_some(message)
                    });
                    if valid.is_ok() {
                        continue;
                    }
                }

                let mut signature = sign_ecc_parts(key, &message, p521, secp256k1, &[0; 32]);
                let mut shrincs_message = message.to_vec();
                shrincs_message.extend_from_slice(&signature);
                let shrincs_signature = signer.sign_message(&shrincs_message)?;
                let kind = bdk_shrincs::signature_kind(&shrincs_signature);
                signature.extend_from_slice(&shrincs_signature);
                signature.push(sighash_type as u8);
                signed.push(P2mrSigned {
                    input_index,
                    leaf_hash,
                    key: *key,
                    shrincs: kind,
                    size: signature.len(),
                });
                psbt.inputs[input_index]
                    .proprietary
                    .insert(psbt_key, signature);
            }
        }
    }
    Ok(signed)
}

/// Why a signature check failed: see [`check_signature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureFailure {
    /// The size, or the sighash type, of the signature.
    Encoding,
    Secp256k1,
    P521,
    Shrincs,
}

/// Whether a SHRINCS signature can have this size: that of a stateless signature, or one in the
/// range of stateful signatures.
fn is_shrincs_signature_size(size: usize) -> bool {
    size == bdk_shrincs::STATELESS_SIGNATURE_SIZE
        || (bdk_shrincs::STATEFUL_SIGNATURE_SIZE_MIN..=bdk_shrincs::STATEFUL_SIGNATURE_SIZE_MAX)
            .contains(&size)
}

/// Checks the non-empty witness signature `element` of `key`, as the node does, in the same
/// order: its size and sighash type, then the signature message (`sighash` returns `None` if it
/// cannot be computed for that sighash type), then the secp256k1 part, the P-521 part and the
/// SHRINCS part. Returns the signing path of the SHRINCS part, if there is one.
fn check_signature(
    secp: &Secp256k1<secp256k1::VerifyOnly>,
    key: &MrKey,
    element: &[u8],
    sighash: impl FnOnce(TapSighashType) -> Option<[u8; 32]>,
) -> Result<Option<SignatureKind>, SignatureFailure> {
    use SignatureFailure::*;

    let ecc_size = key.secp256k1().map_or(0, |_| SECP256K1_SIGNATURE_SIZE)
        + key.p521().map_or(0, |_| P521_SIGNATURE_SIZE);
    let (signature, sighash_type) = match key.leaf_version() {
        // As in BIP 342, the sighash type is there if the signature is one byte longer, and is
        // not zero then.
        MrLeafVersion::Ecc => match element.len() {
            n if n == ecc_size => (element, TapSighashType::Default),
            n if n == ecc_size + 1 => {
                let (ty, signature) = element.split_last().expect("not empty");
                if *ty == TapSighashType::Default as u8 {
                    return Err(Encoding);
                }
                let ty = TapSighashType::from_consensus_u8(*ty).map_err(|_| Encoding)?;
                (signature, ty)
            }
            _ => return Err(Encoding),
        },
        // The sighash type is mandatory, and not zero: the signatures vary in size.
        MrLeafVersion::Pqc => {
            let (ty, signature) = element.split_last().ok_or(Encoding)?;
            if *ty == TapSighashType::Default as u8 {
                return Err(Encoding);
            }
            if signature.len() < ecc_size || !is_shrincs_signature_size(signature.len() - ecc_size)
            {
                return Err(Encoding);
            }
            let ty = TapSighashType::from_consensus_u8(*ty).map_err(|_| Encoding)?;
            (signature, ty)
        }
    };
    let message = sighash(sighash_type).ok_or(Encoding)?;

    // The parts, weakest first. Each signs the message and the parts before it.
    let (secp256k1_signature, rest) =
        signature.split_at(key.secp256k1().map_or(0, |_| SECP256K1_SIGNATURE_SIZE));
    let (p521_signature, shrincs_signature) =
        rest.split_at(key.p521().map_or(0, |_| P521_SIGNATURE_SIZE));
    if let Some(pk) = key.secp256k1() {
        let signature = secp256k1::schnorr::Signature::from_slice(secp256k1_signature)
            .map_err(|_| Secp256k1)?;
        secp.verify_schnorr(&signature, &secp256k1::Message::from_digest(message), pk)
            .map_err(|_| Secp256k1)?;
    }
    let mut signed = message.to_vec();
    if let Some(pk) = key.p521() {
        signed.extend_from_slice(secp256k1_signature);
        if !bdk_p521::verify(pk.as_bytes(), p521_signature, &signed) {
            return Err(P521);
        }
    }
    match key.shrincs() {
        Some(pk) => {
            signed.extend_from_slice(p521_signature);
            let pk = ShrincsPublicKey::from_bytes(pk.to_bytes());
            bdk_shrincs::verify(&signed, shrincs_signature, TAPSCRIPT_CONTEXT, &pk)
                .then(|| bdk_shrincs::signature_kind(shrincs_signature))
                .flatten()
                .map(Some)
                .ok_or(Shrincs)
        }
        None => Ok(None),
    }
}

/// The error returned by [`verify_p2mr_input`] and [`verify_finalized_psbt_input`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The signature message could not be computed.
    Sighash(SighashError),
    /// The spent output is not a P2MR output.
    NotP2mr,
    /// The input is not finalized.
    NotFinalized,
    /// The witness has fewer than two elements.
    WitnessTooShort,
    /// The witness has an annex, which this crate does not evaluate.
    AnnexUnsupported,
    /// The control block is malformed, is that of a tree of a single leaf, has an unknown leaf
    /// version, or does not prove that the script is a leaf of the output.
    InvalidCommitment,
    /// The script is not one of the leaf templates of [`MrLeaf`].
    UnsupportedScript,
    /// The witness does not have one element per key of the leaf.
    WrongStackSize {
        /// The number of keys of the leaf.
        expected: usize,
        /// The number of elements before the script.
        found: usize,
    },
    /// A witness element is larger than its leaf version allows.
    StackElementTooLarge(usize),
    /// The signature for the key at this position of the leaf has the wrong size or an invalid
    /// sighash type, or its signature message cannot be computed (`SIGHASH_SINGLE` without a
    /// corresponding output).
    InvalidSignature(usize),
    /// The secp256k1 part of the signature for the hybrid key at this position of the leaf is not
    /// a valid BIP 340 signature of the signature message.
    InvalidSecp256k1Signature(usize),
    /// The P-521 part of the signature for the key at this position of the leaf is not valid.
    InvalidP521Signature(usize),
    /// The SHRINCS part of the signature for the key at this position of the leaf is not valid.
    InvalidShrincsSignature(usize),
    /// The number of signatures is not the threshold of the leaf.
    WrongSignatureCount {
        /// The threshold of the leaf.
        expected: usize,
        /// The number of signatures.
        found: usize,
    },
    /// The signature checks exceed the budget which the witness size allows.
    SigopsBudgetExceeded,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash(e) => write!(f, "{e}"),
            Self::NotP2mr => f.write_str("the spent output is not a P2MR output"),
            Self::NotFinalized => f.write_str("the input is not finalized"),
            Self::WitnessTooShort => f.write_str("the witness has fewer than two elements"),
            Self::AnnexUnsupported => f.write_str("witnesses with an annex are not supported"),
            Self::InvalidCommitment => {
                f.write_str("the control block does not prove a leaf of the output")
            }
            Self::UnsupportedScript => f.write_str("the script is not a pk_mr or multi_mr leaf"),
            Self::WrongStackSize { expected, found } => {
                write!(
                    f,
                    "expected {expected} witness elements for the keys, found {found}"
                )
            }
            Self::StackElementTooLarge(size) => {
                write!(f, "a witness element of {size} bytes is too large")
            }
            Self::InvalidSignature(i) => write!(
                f,
                "the signature for key {i} has an invalid size or sighash type"
            ),
            Self::InvalidSecp256k1Signature(i) => {
                write!(f, "the secp256k1 signature for key {i} is not valid")
            }
            Self::InvalidP521Signature(i) => {
                write!(f, "the P-521 signature for key {i} is not valid")
            }
            Self::InvalidShrincsSignature(i) => {
                write!(f, "the SHRINCS signature for key {i} is not valid")
            }
            Self::WrongSignatureCount { expected, found } => {
                write!(f, "expected {expected} signatures, found {found}")
            }
            Self::SigopsBudgetExceeded => f.write_str("signature operations budget exceeded"),
        }
    }
}

impl core::error::Error for VerifyError {}

impl From<SighashError> for VerifyError {
    fn from(e: SighashError) -> Self {
        Self::Sighash(e)
    }
}

/// A valid P2MR spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrSpend {
    /// The leaf which was spent.
    pub leaf: MrLeaf,
    /// The hash of the leaf.
    pub leaf_hash: TapLeafHash,
    /// For each key of the leaf, in script order, whether it signed.
    pub signed: Vec<bool>,
    /// The SHRINCS keys which signed, with the signing path and one-time key each used.
    ///
    /// A stateful signature reveals the position of its one-time key. Seeing the same position
    /// twice for one key in different transactions means its state was reused.
    pub shrincs_signatures: Vec<(ShrincsPublicKey, SignatureKind)>,
}

/// Verifies input `input_index` of `tx` as a P2MR spend, following `doc/p2mr-pqc.md` of the
/// node.
///
/// `prevouts` are the outputs spent by all inputs of `tx`, in order.
///
/// Only the leaf templates of [`MrLeaf`] are evaluated: any other script gives
/// [`VerifyError::UnsupportedScript`]. A signature is checked as the node does, in the same
/// order: its size and sighash type ([`VerifyError::InvalidSignature`]), then each part of a
/// hybrid signature, weakest first ([`VerifyError::InvalidSecp256k1Signature`],
/// [`VerifyError::InvalidP521Signature`], [`VerifyError::InvalidShrincsSignature`]).
///
/// The Tripwire is a property of the chain, so a spend of the ECC leaf version which this
/// function accepts is invalid in a block after it tripped.
pub fn verify_p2mr_input(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
) -> Result<P2mrSpend, VerifyError> {
    let txin = tx
        .input
        .get(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?;
    let prevout = prevouts
        .get(input_index)
        .ok_or(SighashError::MissingPrevout(input_index))?;
    if !is_p2mr(&prevout.script_pubkey) || !txin.script_sig.is_empty() {
        return Err(VerifyError::NotP2mr);
    }

    let items: Vec<&[u8]> = txin.witness.iter().collect();
    if items.len() < 2 {
        return Err(VerifyError::WitnessTooShort);
    }
    if items.len() >= 3 && items[items.len() - 1].first() == Some(&TAPROOT_ANNEX_PREFIX) {
        return Err(VerifyError::AnnexUnsupported);
    }
    let script = Script::from_bytes(items[items.len() - 2]);
    let (version, leaf_hash) =
        verify_p2mr_commitment(&prevout.script_pubkey, script, items[items.len() - 1])
            .ok_or(VerifyError::InvalidCommitment)?;
    let leaf = MrLeaf::parse_script(script, version).ok_or(VerifyError::UnsupportedScript)?;

    let stack = &items[..items.len() - 2];
    if stack.len() != leaf.keys().len() {
        return Err(VerifyError::WrongStackSize {
            expected: leaf.keys().len(),
            found: stack.len(),
        });
    }
    let max_element_size = match version {
        MrLeafVersion::Pqc => P2MR_PQC_MAX_STACK_ELEMENT_SIZE,
        MrLeafVersion::Ecc => P2MR_ECC_MAX_STACK_ELEMENT_SIZE,
    };
    if let Some(item) = stack.iter().find(|item| item.len() > max_element_size) {
        return Err(VerifyError::StackElementTooLarge(item.len()));
    }

    let mut sigops_budget = 50 + bitcoin::consensus::encode::serialize(&txin.witness).len() as i64;
    let all_prevouts = Prevouts::All(prevouts);
    let secp = Secp256k1::verification_only();
    let mut signed = Vec::with_capacity(leaf.keys().len());
    let mut shrincs_signatures = Vec::new();

    for (i, key) in leaf.keys().iter().enumerate() {
        let element = stack[stack.len() - 1 - i];
        if element.is_empty() {
            signed.push(false);
            continue;
        }
        sigops_budget -= SIGOPS_COST;
        if sigops_budget < 0 {
            return Err(VerifyError::SigopsBudgetExceeded);
        }
        let sighash = |sighash_type| {
            p2mr_sighash(tx, input_index, &all_prevouts, leaf_hash, key, sighash_type)
                .ok()
                .map(|sighash| sighash.to_byte_array())
        };
        match check_signature(&secp, key, element, sighash) {
            Ok(Some(kind)) => {
                let pk = key
                    .shrincs()
                    .expect("a SHRINCS signature has a SHRINCS key");
                shrincs_signatures.push((ShrincsPublicKey::from_bytes(pk.to_bytes()), kind));
            }
            Ok(None) => {}
            Err(SignatureFailure::Encoding) => return Err(VerifyError::InvalidSignature(i)),
            Err(SignatureFailure::Secp256k1) => {
                return Err(VerifyError::InvalidSecp256k1Signature(i));
            }
            Err(SignatureFailure::P521) => return Err(VerifyError::InvalidP521Signature(i)),
            Err(SignatureFailure::Shrincs) => {
                return Err(VerifyError::InvalidShrincsSignature(i));
            }
        }
        signed.push(true);
    }

    let found = signed.iter().filter(|s| **s).count();
    if found != leaf.k() {
        return Err(VerifyError::WrongSignatureCount {
            expected: leaf.k(),
            found,
        });
    }
    Ok(P2mrSpend {
        leaf,
        leaf_hash,
        signed,
        shrincs_signatures,
    })
}

/// Verifies a finalized input of `psbt` as a P2MR spend. See [`verify_p2mr_input`].
pub fn verify_finalized_psbt_input(
    psbt: &Psbt,
    input_index: usize,
) -> Result<P2mrSpend, VerifyError> {
    let prevouts = psbt_prevouts(psbt)?;
    let witness = psbt
        .inputs
        .get(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?
        .final_script_witness
        .clone()
        .ok_or(VerifyError::NotFinalized)?;
    let mut tx = psbt.unsigned_tx.clone();
    tx.input
        .get_mut(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?
        .witness = witness;
    verify_p2mr_input(&tx, input_index, &prevouts)
}
