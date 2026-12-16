//! Verification of spends through tapscript leaves of version `0xc2`.
//!
//! No deployed consensus rule evaluates leaves of version `0xc2`, and rust-miniscript's
//! interpreter does not either. This module checks a finalized input the way the draft BIPs
//! describe, for the two leaf templates this crate produces, so that a wallet can tell whether
//! the transaction it built would be valid under those rules.

use alloc::vec::Vec;
use core::fmt;

use bdk_shrincs::{PublicKey, SignatureKind};
use bitcoin::secp256k1::{Message, Secp256k1, Verification};
use bitcoin::sighash::Prevouts;
use bitcoin::taproot::{ControlBlock, TAPROOT_ANNEX_PREFIX, TapLeafHash};
use bitcoin::{Psbt, Script, Transaction, TxOut, XOnlyPublicKey, taproot};
use miniscript::descriptor::mux::{
    MUX_FLAG_BIP340, MUX_FLAG_SHRINCS, MUX_MAX_STACK_ELEMENT_SIZE, TAPROOT_LEAF_MUX,
};
use miniscript::descriptor::{MuxKey, MuxLeaf};

use super::sighash::{SighashError, mux_sighash, psbt_prevouts};
use super::signer::p2tr_output_key;
use super::{SIGOPS_COST, TAPSCRIPT_CONTEXT, split_sighash_type};

/// Why a spend through a leaf of version `0xc2` is invalid, or cannot be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The input index is out of range, or a previous output is missing.
    Sighash(SighashError),
    /// The spent output is not a taproot output.
    NotTaproot,
    /// The witness is not a script path spend through a leaf of version `0xc2`.
    NotMuxSpend,
    /// The witness has an annex, which this verifier does not support.
    AnnexUnsupported,
    /// The control block does not commit the leaf script to the spent output.
    InvalidCommitment,
    /// The leaf script is not one of the templates this crate knows how to evaluate.
    UnsupportedScript,
    /// The witness does not have exactly one stack element per key.
    WrongStackSize {
        /// The number of elements the script consumes.
        expected: usize,
        /// The number of elements in the witness.
        found: usize,
    },
    /// A witness stack element is larger than the 6000 bytes allowed in a leaf of version `0xc2`.
    StackElementTooLarge(usize),
    /// The signature for the key at this position in the script is invalid.
    InvalidSignature(usize),
    /// The number of valid signatures does not equal the threshold.
    WrongSignatureCount {
        /// The threshold of the leaf.
        expected: usize,
        /// The number of non-empty, valid signatures.
        found: usize,
    },
    /// The signature operations exceed the budget the witness size allows.
    SigopsBudgetExceeded,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash(e) => write!(f, "{e}"),
            Self::NotTaproot => f.write_str("the spent output is not a taproot output"),
            Self::NotMuxSpend => f.write_str("not a spend through a leaf of version 0xc2"),
            Self::AnnexUnsupported => f.write_str("witnesses with an annex are not supported"),
            Self::InvalidCommitment => {
                f.write_str("the control block does not commit to the spent output")
            }
            Self::UnsupportedScript => f.write_str("unsupported leaf script"),
            Self::WrongStackSize { expected, found } => {
                write!(
                    f,
                    "expected {expected} witness stack elements, found {found}"
                )
            }
            Self::StackElementTooLarge(size) => {
                write!(f, "witness stack element of {size} bytes exceeds the limit")
            }
            Self::InvalidSignature(i) => write!(f, "invalid signature for key {i}"),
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

/// A valid spend through a leaf of version `0xc2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MuxSpend {
    /// The leaf which was spent.
    pub leaf: MuxLeaf<XOnlyPublicKey>,
    /// The hash of the leaf.
    pub leaf_hash: TapLeafHash,
    /// For each key of the leaf, in script order, whether it signed.
    pub signed: Vec<bool>,
    /// The SHRINCS keys which signed, with the signing path and one-time key each used.
    ///
    /// A stateful signature reveals the position of its one-time key. Seeing the same position
    /// twice for one key in different transactions means its state was reused.
    pub shrincs_signatures: Vec<(PublicKey, SignatureKind)>,
}

/// Verifies input `input_index` of `tx` as a spend through a taproot leaf of version `0xc2`,
/// following the draft "Tapscript Leaf Version 0xC2" and SHRINCS BIPs.
///
/// `prevouts` are the outputs spent by all inputs of `tx`, in order.
///
/// Only the leaf templates of [`MuxLeaf`] are evaluated; any other script of version `0xc2` gives
/// [`VerifyError::UnsupportedScript`]. See the [module documentation](super) for the rules which
/// the drafts leave open and how this crate fills them in.
pub fn verify_mux_input<C: Verification>(
    secp: &Secp256k1<C>,
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
) -> Result<MuxSpend, VerifyError> {
    let txin = tx
        .input
        .get(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?;
    let prevout = prevouts
        .get(input_index)
        .ok_or(SighashError::MissingPrevout(input_index))?;
    let output_key = p2tr_output_key(&prevout.script_pubkey).ok_or(VerifyError::NotTaproot)?;
    if !txin.script_sig.is_empty() {
        return Err(VerifyError::NotMuxSpend);
    }

    let items: Vec<&[u8]> = txin.witness.iter().collect();
    if items.len() < 2 {
        return Err(VerifyError::NotMuxSpend);
    }
    if items.len() >= 3 && items[items.len() - 1].first() == Some(&TAPROOT_ANNEX_PREFIX) {
        return Err(VerifyError::AnnexUnsupported);
    }
    let control_block =
        ControlBlock::decode(items[items.len() - 1]).map_err(|_| VerifyError::NotMuxSpend)?;
    if control_block.leaf_version.to_consensus() != TAPROOT_LEAF_MUX {
        return Err(VerifyError::NotMuxSpend);
    }
    let script = Script::from_bytes(items[items.len() - 2]);
    if !control_block.verify_taproot_commitment(secp, output_key, script) {
        return Err(VerifyError::InvalidCommitment);
    }
    let leaf = MuxLeaf::parse_script(script).ok_or(VerifyError::UnsupportedScript)?;
    let leaf_hash = TapLeafHash::from_script(script, control_block.leaf_version);

    // The script consumes one element per key and must leave exactly one true element.
    let stack = &items[..items.len() - 2];
    if stack.len() != leaf.keys().len() {
        return Err(VerifyError::WrongStackSize {
            expected: leaf.keys().len(),
            found: stack.len(),
        });
    }
    if let Some(item) = stack
        .iter()
        .find(|item| item.len() > MUX_MAX_STACK_ELEMENT_SIZE)
    {
        return Err(VerifyError::StackElementTooLarge(item.len()));
    }

    // The budget is 50 plus the serialized size of the witness.
    let mut sigops_budget = 50 + bitcoin::consensus::encode::serialize(&txin.witness).len() as i64;
    let all_prevouts = Prevouts::All(prevouts);
    let mut signed = Vec::with_capacity(leaf.keys().len());
    let mut shrincs_signatures = Vec::new();

    for (i, key) in leaf.keys().iter().enumerate() {
        // The signature for the first key is the top of the stack.
        let sig = stack[stack.len() - 1 - i];
        if sig.is_empty() {
            signed.push(false);
            continue;
        }
        let valid = match key {
            MuxKey::Schnorr(xonly) => taproot::Signature::from_slice(sig)
                .ok()
                .and_then(|sig| {
                    let sighash = mux_sighash(
                        tx,
                        input_index,
                        &all_prevouts,
                        leaf_hash,
                        MUX_FLAG_BIP340,
                        sig.sighash_type,
                    )
                    .ok()?;
                    secp.verify_schnorr(&sig.signature, &Message::from(sighash), xonly)
                        .ok()
                })
                .is_some(),
            MuxKey::Shrincs(pk) => {
                let pk = PublicKey::from_bytes(pk.to_bytes());
                split_sighash_type(sig)
                    .and_then(|(sig, sighash_type)| {
                        let sighash = mux_sighash(
                            tx,
                            input_index,
                            &all_prevouts,
                            leaf_hash,
                            MUX_FLAG_SHRINCS,
                            sighash_type,
                        )
                        .ok()?;
                        bdk_shrincs::verify(sighash.as_ref(), sig, TAPSCRIPT_CONTEXT, &pk)
                            .then(|| bdk_shrincs::signature_kind(sig))
                            .flatten()
                    })
                    .map(|kind| shrincs_signatures.push((pk, kind)))
                    .is_some()
            }
        };
        // The budget is debited after verification and takes precedence over its result.
        sigops_budget -= SIGOPS_COST;
        if sigops_budget < 0 {
            return Err(VerifyError::SigopsBudgetExceeded);
        }
        if !valid {
            return Err(VerifyError::InvalidSignature(i));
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
    Ok(MuxSpend {
        leaf,
        leaf_hash,
        signed,
        shrincs_signatures,
    })
}

/// Verifies a **finalized** PSBT input as a spend through a taproot leaf of version `0xc2`.
///
/// See [`verify_mux_input`].
pub fn verify_finalized_psbt_input<C: Verification>(
    secp: &Secp256k1<C>,
    psbt: &Psbt,
    input_index: usize,
) -> Result<MuxSpend, VerifyError> {
    let prevouts = psbt_prevouts(psbt)?;
    let mut tx = psbt.unsigned_tx.clone();
    for (txin, input) in tx.input.iter_mut().zip(&psbt.inputs) {
        if let Some(witness) = &input.final_script_witness {
            txin.witness = witness.clone();
        }
    }
    verify_mux_input(secp, &tx, input_index, &prevouts)
}
