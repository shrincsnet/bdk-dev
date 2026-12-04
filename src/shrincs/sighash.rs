//! Signature messages for signature opcodes in tapscript leaves of version `0xc2`.

use alloc::vec::Vec;
use core::fmt;

use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{Psbt, TapSighash, TapSighashType, Transaction, TxOut};

/// The error returned when the signature message of an input cannot be computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SighashError {
    /// The input index is out of range.
    InputIndexOutOfRange(usize),
    /// The PSBT does not hold the previous output of this input, which the signature commits to.
    MissingPrevout(usize),
    /// The PSBT's sighash type for the input is not a taproot sighash type.
    InvalidSighashType,
    /// The transaction data cannot be signed with this sighash type, for example `SIGHASH_SINGLE`
    /// without a corresponding output.
    Unsignable,
}

impl fmt::Display for SighashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputIndexOutOfRange(i) => write!(f, "input index {i} is out of range"),
            Self::MissingPrevout(i) => write!(f, "missing previous output of input {i}"),
            Self::InvalidSighashType => f.write_str("not a taproot sighash type"),
            Self::Unsignable => {
                f.write_str("the transaction cannot be signed with this sighash type")
            }
        }
    }
}

impl core::error::Error for SighashError {}

/// Computes the signature message of a signature opcode in a tapscript leaf of version `0xc2`.
///
/// This is the BIP 341 common signature message with the BIP 342 tapscript extension, in which the
/// `key_version` byte is set to the scheme flag of the public key the signature is checked against
/// (`0x01` for SHRINCS, `0x02` for BIP 340) instead of `0x00`. The leaf version itself is committed
/// to through `leaf_hash`.
///
/// Leaves handled by this crate contain no `OP_CODESEPARATOR`, so the code separator position is
/// always `0xffffffff`. The annex is not supported.
pub fn mux_sighash<T: core::borrow::Borrow<TxOut>>(
    tx: &Transaction,
    input_index: usize,
    prevouts: &Prevouts<T>,
    leaf_hash: TapLeafHash,
    key_version: u8,
    sighash_type: TapSighashType,
) -> Result<TapSighash, SighashError> {
    if input_index >= tx.input.len() {
        return Err(SighashError::InputIndexOutOfRange(input_index));
    }
    let mut data = Vec::with_capacity(256);
    SighashCache::new(tx)
        .taproot_encode_signing_data_to(
            &mut data,
            input_index,
            prevouts,
            None,
            Some((leaf_hash, 0xFFFF_FFFF)),
            sighash_type,
        )
        .map_err(|_| SighashError::Unsignable)?;
    // The extension ends with `tapleaf_hash (32) || key_version (1) || codesep_pos (4)`.
    let key_version_pos = data.len() - 5;
    debug_assert_eq!(data[key_version_pos], 0);
    debug_assert_eq!(
        &data[key_version_pos - 32..key_version_pos],
        leaf_hash.as_byte_array()
    );
    data[key_version_pos] = key_version;

    let mut engine = TapSighash::engine();
    engine.input(&data);
    Ok(TapSighash::from_engine(engine))
}

/// The previous outputs of all inputs of a PSBT, which taproot signatures commit to.
pub(crate) fn psbt_prevouts(psbt: &Psbt) -> Result<Vec<TxOut>, SighashError> {
    psbt.unsigned_tx
        .input
        .iter()
        .enumerate()
        .map(|(i, txin)| {
            let input = psbt.inputs.get(i).ok_or(SighashError::MissingPrevout(i))?;
            if let Some(txout) = &input.witness_utxo {
                return Ok(txout.clone());
            }
            input
                .non_witness_utxo
                .as_ref()
                .filter(|tx| tx.compute_txid() == txin.previous_output.txid)
                .and_then(|tx| tx.output.get(txin.previous_output.vout as usize))
                .cloned()
                .ok_or(SighashError::MissingPrevout(i))
        })
        .collect()
}

/// The taproot sighash type requested by a PSBT input, [`TapSighashType::Default`] if none.
pub(crate) fn psbt_sighash_type(
    psbt: &Psbt,
    input_index: usize,
) -> Result<TapSighashType, SighashError> {
    let input = psbt
        .inputs
        .get(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?;
    match input.sighash_type {
        None => Ok(TapSighashType::Default),
        Some(ty) => ty
            .taproot_hash_ty()
            .map_err(|_| SighashError::InvalidSighashType),
    }
}

#[cfg(test)]
mod test {
    use bitcoin::taproot::LeafVersion;
    use bitcoin::{Amount, OutPoint, ScriptBuf, TxIn, absolute, transaction};

    use super::*;

    #[test]
    fn key_version_zero_matches_bip342() {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::null(),
                    ..Default::default()
                },
                TxIn::default(),
            ],
            output: vec![TxOut {
                value: Amount::from_sat(5),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let prevouts = vec![
            TxOut {
                value: Amount::from_sat(10),
                script_pubkey: ScriptBuf::from(vec![0x51]),
            },
            TxOut {
                value: Amount::from_sat(20),
                script_pubkey: ScriptBuf::from(vec![0x52]),
            },
        ];
        let prevouts = Prevouts::All(&prevouts);
        let script = ScriptBuf::from(vec![0xac]);
        let lh = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        for (index, ty) in [
            (1, TapSighashType::Default),
            (1, TapSighashType::All),
            (1, TapSighashType::NonePlusAnyoneCanPay),
            (0, TapSighashType::SinglePlusAnyoneCanPay),
        ] {
            let expected = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(index, &prevouts, lh, ty)
                .unwrap();
            assert_eq!(
                mux_sighash(&tx, index, &prevouts, lh, 0x00, ty).unwrap(),
                expected
            );
            // Each scheme flag gives a distinct message.
            let shrincs = mux_sighash(&tx, index, &prevouts, lh, 0x01, ty).unwrap();
            let schnorr = mux_sighash(&tx, index, &prevouts, lh, 0x02, ty).unwrap();
            assert_ne!(shrincs, expected);
            assert_ne!(schnorr, expected);
            assert_ne!(shrincs, schnorr);
        }
        assert_eq!(
            mux_sighash(&tx, 2, &prevouts, lh, 0x01, TapSighashType::Default),
            Err(SighashError::InputIndexOutOfRange(2))
        );
        // SIGHASH_SINGLE without a matching output.
        assert_eq!(
            mux_sighash(&tx, 1, &prevouts, lh, 0x01, TapSighashType::Single),
            Err(SighashError::Unsignable)
        );
    }
}
