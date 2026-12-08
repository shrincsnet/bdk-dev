//! SHRINCS post-quantum signatures in taproot script paths.
//!
//! [SHRINCS] is a hash-based signature scheme proposed for Bitcoin. Its security rests only on
//! SHA-256, and it pairs compact _stateful_ signatures (from 548 bytes) with a _stateless_
//! fallback (5777 bytes) under one 48-byte public key. The companion draft BIP defines tapscript
//! **leaf version `0xc2`**, in which `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` take
//! public keys prefixed with a signature scheme flag: `0x01` for SHRINCS, `0x02` for BIP 340.
//!
//! This module, together with a fork of rust-miniscript that understands such leaves, lets a
//! [`Wallet`](crate::Wallet) receive to and spend from taproot outputs with SHRINCS spending
//! paths.
//!
//! # Experimental: do not use with real funds
//!
//! * Both BIPs are drafts, and SHRINCS has no published security proof. Everything here can change
//!   incompatibly.
//! * **No network enforces leaf version `0xc2`.** Under today's consensus rules an unknown leaf
//!   version makes the script path spendable by anyone who knows the script, and spends from
//!   unknown leaf versions are non-standard, so they are not relayed. Outputs created with these
//!   descriptors are only as safe as their other spending paths until a soft fork activates.
//! * A P2TR output's key path remains spendable with a (quantum-vulnerable) Schnorr signature. A
//!   SHRINCS leaf gives a P2TR output a post-quantum spending path, not post-quantum security.
//!
//! # Descriptors
//!
//! A SHRINCS spending path is a leaf of a `tr()` descriptor:
//!
//! * `pk_mux(KEY)` is the script `<KEY> OP_CHECKSIG`;
//! * `multi_mux(k,KEY,...,KEY)` is a `k`-of-`n` threshold built with `OP_CHECKSIGADD`,
//!
//! where each `KEY` is `shrincs(<96 hex chars>)` for a SHRINCS key, or any ordinary key expression
//! for a BIP 340 key. Hash-based public keys cannot be derived from an extended public key, so the
//! SHRINCS key of a descriptor is fixed: every address has the same SHRINCS key in its script
//! tree, and differs by its BIP 32 derived keys. For example:
//!
//! ```text
//! tr(xpub.../0/*,pk_mux(shrincs(8f2a...)))                    key path, or SHRINCS alone
//! tr(<unspendable>,multi_mux(2,xpub.../0/*,shrincs(8f2a...))) Schnorr and SHRINCS together
//! ```
//!
//! [`fallback_descriptor`] and [`hybrid_descriptor`] build these strings.
//!
//! # Signing
//!
//! The wallet holds no keys. To spend through a SHRINCS path:
//!
//! 1. build a PSBT with [`Wallet::build_tx`](crate::Wallet::build_tx), telling the builder how
//!    large the SHRINCS signatures will be with
//!    [`TxBuilder::shrincs_signature_size`](crate::TxBuilder::shrincs_signature_size);
//! 2. sign with a [`ShrincsSigner`], and with [`sign_mux_schnorr`] for BIP 340 keys in the same
//!    leaves;
//! 3. finalize with [`Wallet::finalize_psbt`](crate::Wallet::finalize_psbt).
//!
//! [`verify_finalized_psbt_input`] checks the result against the draft rules.
//!
//! # State
//!
//! The compact signing path needs a counter which must never be reused or rolled back; see
//! [`state`]. A [`ShrincsSigner`] without trustworthy state signs statelessly: larger, but safe.
//!
//! # Where this crate fills in the drafts
//!
//! The leaf version BIP does not yet specify how a SHRINCS signature is checked against a
//! transaction. This crate follows the draft rules for the BIP 340 flag as closely as possible:
//!
//! * the witness element is the SHRINCS signature, whose length is determined by its first byte,
//!   optionally followed by one sighash type byte, which must not be `0x00`;
//! * the message is the 32-byte BIP 341 signature message with the BIP 342 extension, in which
//!   `key_version` is the scheme flag `0x01`;
//! * the SHRINCS context string is empty ([`TAPSCRIPT_CONTEXT`]);
//! * a signature check costs 50 units of the signature operations budget ([`SIGOPS_COST`]).
//!
//! These choices are **not** part of any specification and will be revised when the drafts settle.
//!
//! [SHRINCS]: https://github.com/SHRINCS/shrincs-bip

use alloc::string::String;
use core::fmt;

pub use bdk_shrincs::{
    self as scheme, MAX_SIGNATURE_SIZE, PUBLIC_KEY_SIZE, PublicKey, STATEFUL_SIGNATURE_SIZE_MIN,
    STATELESS_SIGNATURE_SIZE, SecretKey, Shape, SignatureKind, Structure,
};
use bitcoin::TapSighashType;
use bitcoin::bip32::{DerivationPath, Xpriv};
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha512};
use bitcoin::secp256k1::{Secp256k1, Signing};
pub use miniscript::descriptor::mux::{
    MUX_FLAG_BIP340, MUX_FLAG_SHRINCS, PSBT_SHRINCS_PREFIX, PSBT_SHRINCS_SIG_SUBTYPE,
    TAPROOT_LEAF_MUX,
};
pub use miniscript::descriptor::{MuxKey, MuxLeaf, ShrincsPk};

pub(crate) mod sighash;
mod signer;
pub mod state;
mod verify;

pub use sighash::{SighashError, mux_sighash};
pub use signer::{MuxSchnorrSignError, ShrincsSigned, ShrincsSigner, SignError, sign_mux_schnorr};
#[cfg(feature = "std")]
pub use state::{FileStateStore, FileStateStoreError};
pub use state::{KeyState, MemoryStateStore, StateStore};
pub use verify::{MuxSpend, VerifyError, verify_finalized_psbt_input, verify_mux_input};

/// The SHRINCS context string used for tapscript signatures. Not specified by the drafts; see the
/// [module documentation](self).
pub const TAPSCRIPT_CONTEXT: &[u8] = b"";

/// The signature operations budget cost of one signature check in a leaf of version `0xc2`. The
/// draft sets it for BIP 340 keys; this crate assumes the same for SHRINCS.
pub const SIGOPS_COST: i64 = 50;

/// The BIP 341 "nothing up my sleeve" point: an x-only public key with no known private key, for
/// use as the internal key of a taproot output which should only be spent through its scripts.
pub const UNSPENDABLE_INTERNAL_KEY: &str =
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// Splits a SHRINCS witness element into the SHRINCS signature and its sighash type.
///
/// The length of a SHRINCS signature is determined by its first byte. An element of exactly that
/// length uses [`TapSighashType::Default`]; an element one byte longer ends with an explicit
/// sighash type, which must be valid and must not be `0x00`. Anything else is malformed.
pub fn split_sighash_type(element: &[u8]) -> Option<(&[u8], TapSighashType)> {
    let expected = bdk_shrincs::signature_len_from_indicator(*element.first()?);
    if element.len() == expected {
        Some((element, TapSighashType::Default))
    } else if element.len() == expected + 1 {
        let (signature, ty) = element.split_at(expected);
        match TapSighashType::from_consensus_u8(ty[0]).ok()? {
            TapSighashType::Default => None,
            ty => Some((signature, ty)),
        }
    } else {
        None
    }
}

/// Derives a SHRINCS key generation seed from a BIP 32 extended private key.
///
/// The seed is the first 48 bytes of `HMAC-SHA512(key = "bdk SHRINCS seed", msg = k)`, where `k`
/// is the 32-byte private key at `path`. Use a path made only of hardened steps which is not used
/// for anything else, such as `m/360'/0'/0'`.
///
/// This derivation is specific to this crate: no standard for deriving hash-based keys from a
/// BIP 32 seed exists yet. A key derived this way can be regenerated from the wallet seed, but
/// its signing state cannot: a regenerated key must sign statelessly.
pub fn seed_from_xprv<C: Signing>(
    secp: &Secp256k1<C>,
    xprv: &Xpriv,
    path: &DerivationPath,
) -> Result<[u8; bdk_shrincs::SEED_SIZE], bitcoin::bip32::Error> {
    let child = xprv.derive_priv(secp, path)?;
    let mut engine = HmacEngine::<sha512::Hash>::new(b"bdk SHRINCS seed");
    engine.input(&child.private_key.secret_bytes());
    let mac = Hmac::<sha512::Hash>::from_engine(engine);
    let mut seed = [0u8; bdk_shrincs::SEED_SIZE];
    seed.copy_from_slice(&mac.as_byte_array()[..bdk_shrincs::SEED_SIZE]);
    Ok(seed)
}

/// A descriptor for taproot outputs which can be spent with the key `internal_key`, or with the
/// SHRINCS key alone: `tr(internal_key,pk_mux(shrincs(key)))`.
///
/// `internal_key` is any descriptor key expression, for example `xpub.../0/*`. The key path keeps
/// spends cheap and private today; the SHRINCS leaf is a post-quantum spending path to fall back
/// on.
pub fn fallback_descriptor(internal_key: impl fmt::Display, key: &PublicKey) -> String {
    format!("tr({internal_key},pk_mux(shrincs({key})))")
}

/// A descriptor for taproot outputs which can only be spent with both the BIP 340 key
/// `schnorr_key` and the SHRINCS key:
/// `tr(<unspendable>,multi_mux(2,schnorr_key,shrincs(key)))`.
///
/// `schnorr_key` is any descriptor key expression, for example `xpub.../0/*`. The internal key is
/// [`UNSPENDABLE_INTERNAL_KEY`], so there is no key path. A spend needs both signatures, so it is
/// as secure as the stronger of the two schemes.
pub fn hybrid_descriptor(schnorr_key: impl fmt::Display, key: &PublicKey) -> String {
    format!("tr({UNSPENDABLE_INTERNAL_KEY},multi_mux(2,{schnorr_key},shrincs({key})))")
}
