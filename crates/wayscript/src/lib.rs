#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

use core::fmt;

use bitcoin::consensus::Encodable;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_PUSHNUM_3};
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use bitcoin::{ScriptBuf, Transaction, TxOut, VarInt, Weight, Witness};

pub use bdk_shrincs as shrincs;
pub mod secp521r1;

use secp521r1::tagged_hash;

/// The leaf version of Wayscript, the whole first byte of a control block.
pub const LEAF_VERSION_WAYSCRIPT: u8 = 0xc2;
/// The key type bit of a secp256k1 (BIP 340) key.
pub const KEY_SECP256K1: u8 = 0x01;
/// The key type bit of a secp521r1 key.
pub const KEY_SECP521R1: u8 = 0x02;
/// The key type bit of a SHRINCS key.
pub const KEY_SHRINCS: u8 = 0x40;
/// The context of SHRINCS signatures in Wayscript.
pub const SHRINCS_CONTEXT: &[u8] = b"bitcoin0";
/// The deepest leaf of a tree.
pub const MAX_DEPTH: usize = 128;

const ANNEX_TAG: u8 = 0x50;
const SIGHASH_ALL: u8 = 0x01;
const SIGHASH_SINGLE: u8 = 0x03;
const SIGHASH_ANYONECANPAY: u8 = 0x80;

/// An error of this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not a secret key.
    InvalidSecretKey,
    /// The bytes are not a public key.
    InvalidPublicKey,
    /// No valid nonce came out. This does not happen by chance.
    Nonce,
    /// The key type has none of the known bits, or others.
    UnknownKeyType(u8),
    /// A key type and the component keys given for it do not match.
    MissingKey,
    /// The hash type is not one of `0x01`, `0x02`, `0x03`, `0x81`, `0x82` and `0x83`, or it is
    /// `SIGHASH_SINGLE` for an input without an output at its index.
    InvalidHashType(u8),
    /// The input index is out of range, or the number of spent outputs is not that of the inputs.
    InputMismatch,
    /// SHRINCS signing failed.
    Shrincs(shrincs::Error),
    /// An input breaks a rule of the node.
    InvalidSpend(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidSecretKey => f.write_str("invalid secp521r1 secret key"),
            Error::InvalidPublicKey => f.write_str("invalid public key"),
            Error::Nonce => f.write_str("secp521r1 signing failed"),
            Error::UnknownKeyType(t) => write!(f, "unknown Wayscript key type 0x{t:02x}"),
            Error::MissingKey => f.write_str("the key type needs other component keys"),
            Error::InvalidHashType(t) => write!(f, "invalid hash type 0x{t:02x}"),
            Error::InputMismatch => f.write_str("inputs and spent outputs do not match"),
            Error::Shrincs(e) => write!(f, "SHRINCS: {e}"),
            Error::InvalidSpend(why) => write!(f, "invalid Waystone spend: {why}"),
        }
    }
}

impl std::error::Error for Error {}

fn known_key_type(key_type: u8) -> bool {
    key_type != 0 && key_type & !(KEY_SECP256K1 | KEY_SECP521R1 | KEY_SHRINCS) == 0
}

/// The size of the component signatures before that of SHRINCS.
fn fixed_signature_size(key_type: u8) -> usize {
    (if key_type & KEY_SECP256K1 != 0 { 64 } else { 0 })
        + (if key_type & KEY_SECP521R1 != 0 {
            secp521r1::SIGNATURE_SIZE
        } else {
            0
        })
}

/// The size of a signature by a key of this type, hash type byte included. `shrincs` is the size of
/// the SHRINCS signature, which matters only if the type has one.
pub fn signature_size(key_type: u8, shrincs: usize) -> usize {
    fixed_signature_size(key_type)
        + (if key_type & KEY_SHRINCS != 0 {
            shrincs
        } else {
            0
        })
        + 1
}

/// What a signature of this size costs of the validation weight budget.
fn signature_cost(key_type: u8, size: usize) -> usize {
    (if key_type & KEY_SECP256K1 != 0 { 50 } else { 0 })
        + (if key_type & KEY_SECP521R1 != 0 {
            131
        } else {
            0
        })
        + (if key_type & KEY_SHRINCS != 0 {
            size - 1 - fixed_signature_size(key_type)
        } else {
            0
        })
}

/// The hash that a component signs which follows `signature` of `message`.
fn combine(message: &[u8; 32], signature: &[u8]) -> [u8; 32] {
    tagged_hash("TapCombine", &[message, signature])
}

/// A public key of a known type: the key type and the component keys.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Makes a key of the component keys that are given.
    pub fn new(
        secp256k1: Option<XOnlyPublicKey>,
        secp521r1: Option<secp521r1::PublicKey>,
        shrincs: Option<shrincs::PublicKey>,
    ) -> Result<Self, Error> {
        let mut bytes = vec![0];
        if let Some(key) = secp256k1 {
            bytes[0] |= KEY_SECP256K1;
            bytes.extend_from_slice(&key.serialize());
        }
        if let Some(key) = secp521r1 {
            bytes[0] |= KEY_SECP521R1;
            bytes.extend_from_slice(&key.to_bytes());
        }
        if let Some(key) = shrincs {
            bytes[0] |= KEY_SHRINCS;
            bytes.extend_from_slice(key.as_bytes());
        }
        if bytes[0] == 0 {
            return Err(Error::MissingKey);
        }
        Ok(PublicKey(bytes))
    }

    /// Parses a key as it is in a script.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let (&key_type, data) = bytes.split_first().ok_or(Error::InvalidPublicKey)?;
        if !known_key_type(key_type) {
            return Err(Error::UnknownKeyType(key_type));
        }
        let mut data = data;
        let mut take = |bit: u8, size: usize| -> Result<Option<&[u8]>, Error> {
            if key_type & bit == 0 {
                return Ok(None);
            }
            let (part, rest) = data.split_at_checked(size).ok_or(Error::InvalidPublicKey)?;
            data = rest;
            Ok(Some(part))
        };
        let secp256k1 = take(KEY_SECP256K1, 32)?
            .map(XOnlyPublicKey::from_slice)
            .transpose()
            .map_err(|_| Error::InvalidPublicKey)?;
        let secp521r1 = take(KEY_SECP521R1, 66)?
            .map(secp521r1::PublicKey::from_slice)
            .transpose()?;
        let shrincs = take(KEY_SHRINCS, shrincs::PUBLIC_KEY_SIZE)?
            .map(shrincs::PublicKey::from_slice)
            .transpose()
            .map_err(|_| Error::InvalidPublicKey)?;
        if !data.is_empty() {
            return Err(Error::InvalidPublicKey);
        }
        Self::new(secp256k1, secp521r1, shrincs)
    }

    /// The key as it is in a script.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The key type.
    pub fn key_type(&self) -> u8 {
        self.0[0]
    }

    /// The leaf script `<key> OP_CHECKSIG`.
    pub fn checksig_script(&self) -> ScriptBuf {
        let push = PushBytesBuf::try_from(self.0.clone()).expect("147 bytes at most");
        Builder::new()
            .push_slice(push)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    /// Verifies a signature of a signature message, without its hash type byte.
    pub fn verify(&self, message: &[u8; 32], signature: &[u8]) -> bool {
        let key_type = self.key_type();
        let fixed = fixed_signature_size(key_type);
        let size_ok = if key_type & KEY_SHRINCS != 0 {
            signature.len() > fixed
                && signature.len() - fixed
                    == shrincs::signature_len_from_indicator(signature[fixed])
        } else {
            signature.len() == fixed
        };
        if !size_ok {
            return false;
        }
        let (mut keys, mut sigs, mut message) = (&self.0[1..], signature, *message);
        if key_type & KEY_SECP256K1 != 0 {
            let (key, rest_keys) = keys.split_at(32);
            let (sig, rest_sigs) = sigs.split_at(64);
            let (Ok(key), Ok(parsed)) = (
                XOnlyPublicKey::from_slice(key),
                schnorr::Signature::from_slice(sig),
            ) else {
                return false;
            };
            let secp = Secp256k1::verification_only();
            if secp
                .verify_schnorr(&parsed, &Message::from_digest(message), &key)
                .is_err()
            {
                return false;
            }
            message = combine(&message, sig);
            (keys, sigs) = (rest_keys, rest_sigs);
        }
        if key_type & KEY_SECP521R1 != 0 {
            let (key, rest_keys) = keys.split_at(66);
            let (sig, rest_sigs) = sigs.split_at(secp521r1::SIGNATURE_SIZE);
            if !secp521r1::verify(key, sig, &message) {
                return false;
            }
            message = combine(&message, sig);
            (keys, sigs) = (rest_keys, rest_sigs);
        }
        if key_type & KEY_SHRINCS != 0 {
            let Ok(key) = shrincs::PublicKey::from_slice(keys) else {
                return false;
            };
            return shrincs::verify(&message, sigs, SHRINCS_CONTEXT, &key);
        }
        true
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// The secret keys behind a [`PublicKey`]: the components that are set.
#[derive(Clone, Default, Debug)]
pub struct Signer {
    /// The secp256k1 key.
    pub secp256k1: Option<Keypair>,
    /// The secp521r1 key.
    pub secp521r1: Option<secp521r1::SecretKey>,
    /// The SHRINCS key.
    pub shrincs: Option<shrincs::SecretKey>,
}

impl Signer {
    /// The public key.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        PublicKey::new(
            self.secp256k1.as_ref().map(|k| k.x_only_public_key().0),
            self.secp521r1
                .as_ref()
                .map(secp521r1::SecretKey::public_key),
            self.shrincs.as_ref().map(shrincs::SecretKey::public_key),
        )
    }

    /// Signs a signature message, and appends the hash type that it was made for.
    ///
    /// `counter` selects the one-time key of a stateful SHRINCS signature. **The caller must have
    /// durably recorded it as used before this call, and never use it again with this key**, not
    /// even for the same message. Without a counter, or with one beyond the key's last, the
    /// signature is stateless. `aux` should be fresh randomness.
    pub fn sign(
        &self,
        message: &[u8; 32],
        hash_type: u8,
        counter: Option<u64>,
        aux: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        let mut message = *message;
        let mut out = Vec::new();
        if let Some(key) = &self.secp256k1 {
            let aux = tagged_hash("bdk_wayscript/aux", &[aux, b"secp256k1", &message]);
            let sig = Secp256k1::signing_only()
                .sign_schnorr_with_aux_rand(&Message::from_digest(message), key, &aux)
                .serialize();
            message = combine(&message, &sig);
            out.extend_from_slice(&sig);
        }
        if let Some(key) = &self.secp521r1 {
            let aux = tagged_hash("bdk_wayscript/aux", &[aux, b"secp521r1", &message]);
            let sig = key.sign(&message, &aux)?;
            message = combine(&message, &sig);
            out.extend_from_slice(&sig);
        }
        if let Some(key) = &self.shrincs {
            let rand = tagged_hash("bdk_wayscript/aux", &[aux, b"shrincs", &message]);
            let rand: [u8; 16] = rand[..16].try_into().expect("16 bytes");
            let sig = shrincs::sign(&message, SHRINCS_CONTEXT, key, counter, Some(&rand))
                .map_err(Error::Shrincs)?;
            out.extend_from_slice(&sig);
        }
        if out.is_empty() {
            return Err(Error::MissingKey);
        }
        out.push(hash_type);
        Ok(out)
    }
}

/// A leaf of a script tree, with its Merkle path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Leaf {
    /// The leaf version, a whole byte.
    pub version: u8,
    /// The script.
    pub script: ScriptBuf,
    /// The Merkle path: the siblings of the leaf's ancestors, from the leaf up.
    pub path: Vec<[u8; 32]>,
}

impl Leaf {
    /// The TapLeaf hash.
    pub fn hash(&self) -> [u8; 32] {
        leaf_hash(self.version, self.script.as_bytes())
    }

    /// The control block.
    pub fn control_block(&self) -> Vec<u8> {
        let mut out = vec![self.version];
        out.extend(self.path.iter().flatten());
        out
    }

    /// The Merkle root that the path leads to.
    pub fn root(&self) -> [u8; 32] {
        self.path
            .iter()
            .fold(self.hash(), |node, sibling| branch_hash(&node, sibling))
    }

    /// What the signature message commits to: the leaf and its path.
    pub fn path_hash(&self) -> [u8; 32] {
        tagged_hash("TapLeafPath", &[&self.hash(), &self.path.concat()])
    }
}

fn leaf_hash(version: u8, script: &[u8]) -> [u8; 32] {
    let size = bitcoin::consensus::serialize(&VarInt::from(script.len()));
    tagged_hash("TapLeaf", &[&[version], &size, script])
}

fn branch_hash(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    tagged_hash(
        "TapBranch",
        if a < b { [a, b] } else { [b, a] }
            .map(|n| &n[..])
            .as_slice(),
    )
}

/// A script tree.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ScriptTree {
    /// A Wayscript leaf.
    Leaf(ScriptBuf),
    /// Two subtrees.
    Branch(Box<ScriptTree>, Box<ScriptTree>),
}

impl ScriptTree {
    /// The Merkle root, and the leaves from left to right.
    ///
    /// Trees deeper than [`MAX_DEPTH`] have leaves that cannot be spent.
    pub fn build(&self) -> ([u8; 32], Vec<Leaf>) {
        match self {
            ScriptTree::Leaf(script) => {
                let leaf = Leaf {
                    version: LEAF_VERSION_WAYSCRIPT,
                    script: script.clone(),
                    path: vec![],
                };
                (leaf.hash(), vec![leaf])
            }
            ScriptTree::Branch(left, right) => {
                let (left_hash, mut leaves) = left.build();
                let (right_hash, mut right_leaves) = right.build();
                leaves.iter_mut().for_each(|l| l.path.push(right_hash));
                right_leaves.iter_mut().for_each(|l| l.path.push(left_hash));
                leaves.append(&mut right_leaves);
                (branch_hash(&left_hash, &right_hash), leaves)
            }
        }
    }
}

/// The output script of a Merkle root: `OP_3 <root>`.
pub fn script_pubkey(root: &[u8; 32]) -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_PUSHNUM_3)
        .push_slice(root)
        .into_script()
}

/// Whether a script is that of a Waystone output.
pub fn is_waystone(script_pubkey: &bitcoin::Script) -> bool {
    let bytes = script_pubkey.as_bytes();
    bytes.len() == 34 && bytes[..2] == [0x53, 0x20]
}

fn annex<'a>(witness: &'a Witness, spent: &TxOut) -> Option<&'a [u8]> {
    if !is_waystone(&spent.script_pubkey) || witness.len() < 2 {
        return None;
    }
    witness
        .last()
        .filter(|item| item.first() == Some(&ANNEX_TAG))
}

fn sha256_of(write: impl FnOnce(&mut Vec<u8>)) -> [u8; 32] {
    let mut data = vec![];
    write(&mut data);
    sha256::Hash::hash(&data).to_byte_array()
}

fn put(out: &mut Vec<u8>, item: &impl Encodable) {
    item.consensus_encode(out)
        .expect("writing to memory does not fail");
}

/// Computes the signature messages of a transaction.
///
/// The hashes cover the annexes in the witnesses of the transaction, so they must be there before
/// signing. This crate makes no annexes.
#[derive(Debug)]
pub struct SighashCache<'a> {
    tx: &'a Transaction,
    spent: &'a [TxOut],
    prevouts: [u8; 32],
    amounts: [u8; 32],
    script_pubkeys: [u8; 32],
    sequences: [u8; 32],
    annexes: [u8; 32],
    outputs: [u8; 32],
}

impl<'a> SighashCache<'a> {
    /// `spent` are the outputs that the inputs of `tx` spend, in order.
    pub fn new(tx: &'a Transaction, spent: &'a [TxOut]) -> Result<Self, Error> {
        if tx.input.len() != spent.len() {
            return Err(Error::InputMismatch);
        }
        Ok(SighashCache {
            tx,
            spent,
            prevouts: sha256_of(|d| tx.input.iter().for_each(|i| put(d, &i.previous_output))),
            amounts: sha256_of(|d| spent.iter().for_each(|o| put(d, &o.value))),
            script_pubkeys: sha256_of(|d| spent.iter().for_each(|o| put(d, &o.script_pubkey))),
            sequences: sha256_of(|d| tx.input.iter().for_each(|i| put(d, &i.sequence))),
            annexes: sha256_of(|d| {
                for (input, spent) in tx.input.iter().zip(spent) {
                    put(
                        d,
                        &annex(&input.witness, spent).unwrap_or_default().to_vec(),
                    );
                }
            }),
            outputs: sha256_of(|d| tx.output.iter().for_each(|o| put(d, o))),
        })
    }

    /// The message that a key in `leaf` signs, without an `OP_CODESEPARATOR` before the check.
    pub fn message(
        &self,
        index: usize,
        hash_type: u8,
        leaf: &Leaf,
        key: &PublicKey,
    ) -> Result<[u8; 32], Error> {
        let output_type = hash_type & !SIGHASH_ANYONECANPAY;
        if !(1..=3).contains(&output_type) {
            return Err(Error::InvalidHashType(hash_type));
        }
        let anyone_can_pay = hash_type & SIGHASH_ANYONECANPAY != 0;
        let (input, spent) = self
            .tx
            .input
            .get(index)
            .zip(self.spent.get(index))
            .ok_or(Error::InputMismatch)?;
        let annex = annex(&input.witness, spent).map(<[u8]>::to_vec);

        let mut m = vec![1, hash_type];
        put(&mut m, &self.tx.version);
        put(&mut m, &self.tx.lock_time);
        if !anyone_can_pay {
            m.extend(self.prevouts);
            m.extend(self.amounts);
            m.extend(self.script_pubkeys);
            m.extend(self.sequences);
            m.extend(self.annexes);
        }
        if output_type == SIGHASH_ALL {
            m.extend(self.outputs);
        }
        m.push(2 + u8::from(annex.is_some()));
        if anyone_can_pay {
            put(&mut m, &input.previous_output);
            put(&mut m, spent);
            put(&mut m, &input.sequence);
            if let Some(annex) = &annex {
                m.extend(sha256_of(|d| put(d, annex)));
            }
        } else {
            m.extend((index as u32).to_le_bytes());
        }
        if output_type == SIGHASH_SINGLE {
            let output = self
                .tx
                .output
                .get(index)
                .ok_or(Error::InvalidHashType(hash_type))?;
            m.extend(sha256_of(|d| put(d, output)));
        }
        m.extend(leaf.path_hash());
        m.extend(key.as_bytes());
        m.extend(u32::MAX.to_le_bytes());
        Ok(tagged_hash("TapSighash", &[&m]))
    }
}

/// The witness of an input that spends a `<key> OP_CHECKSIG` leaf.
pub fn key_spend_witness(signature: &[u8], leaf: &Leaf) -> Witness {
    Witness::from_slice(&[signature, leaf.script.as_bytes(), &leaf.control_block()])
}

/// The weight of such a witness, for a signature of a given size. It includes the byte with the
/// number of elements.
pub fn key_spend_witness_weight(signature_size: usize, leaf: &Leaf) -> Weight {
    Weight::from_witness_data_size(key_spend_witness(&vec![0; signature_size], leaf).size() as u64)
}

/// Checks an input that spends a `<key> OP_CHECKSIG` leaf of a known key type, without an annex,
/// by the rules of the node. Returns its key.
pub fn verify_key_spend(cache: &SighashCache<'_>, index: usize) -> Result<PublicKey, Error> {
    let fail = |why| Err(Error::InvalidSpend(why));
    let (input, spent) = cache
        .tx
        .input
        .get(index)
        .zip(cache.spent.get(index))
        .ok_or(Error::InputMismatch)?;
    if !is_waystone(&spent.script_pubkey) {
        return fail("not a Waystone output");
    }
    if !input.script_sig.is_empty() {
        return fail("the scriptSig is not empty");
    }
    let [signature, script, control] = input.witness.iter().collect::<Vec<_>>()[..] else {
        return fail("the witness is not a signature, a script and a control block");
    };
    if control.first() != Some(&LEAF_VERSION_WAYSCRIPT) {
        return fail("not a Wayscript leaf");
    }
    let path = control[1..]
        .chunks(32)
        .map(<[u8; 32]>::try_from)
        .collect::<Result<Vec<_>, _>>();
    let Some(path) = path.ok().filter(|p| p.len() <= MAX_DEPTH) else {
        return fail("the control block has a wrong size");
    };
    let leaf = Leaf {
        version: LEAF_VERSION_WAYSCRIPT,
        script: ScriptBuf::from_bytes(script.to_vec()),
        path,
    };
    if spent.script_pubkey.as_bytes()[2..] != leaf.root() {
        return fail("the leaf is not in the output's tree");
    }
    let mut pushes = leaf.script.instructions_minimal();
    let key = match (pushes.next(), pushes.next(), pushes.next()) {
        (
            Some(Ok(bitcoin::script::Instruction::PushBytes(key))),
            Some(Ok(bitcoin::script::Instruction::Op(OP_CHECKSIG))),
            None,
        ) => PublicKey::from_slice(key.as_bytes())?,
        _ => return fail("the script is not a key and OP_CHECKSIG"),
    };
    let Some((&hash_type, body)) = signature.split_last() else {
        return fail("no signature");
    };
    let message = cache.message(index, hash_type, &leaf, &key)?;
    if !key.verify(&message, body) {
        return fail("invalid signature");
    }
    if signature_cost(key.key_type(), signature.len()) > input.witness.size() {
        return fail("too much signature validation for the witness size");
    }
    Ok(key)
}
