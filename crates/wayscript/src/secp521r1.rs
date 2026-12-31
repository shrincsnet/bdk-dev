//! Schnorr signatures over secp521r1 (NIST P-521), by BIP-Schnorr-secp521r1.
//!
//! This is not the scheme of the `bdk_p521` crate, nor that of Hashstone.
//!
//! A point is 66 bytes: a header byte and 65 bytes of X. The header has bit 520 of X (`0x01`), the
//! parity of Y (`0x02`) and the marker `0x08`. A signature is 131 bytes: a header byte, 65 bytes of
//! the X of R, and 65 bytes of s, where the header also has bit 520 of s (`0x04`) and the marker
//! `0x10`.

use core::fmt;

use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};
use p521::elliptic_curve::point::{AffineCoordinates as _, DecompressPoint as _};
use p521::elliptic_curve::subtle::Choice;
use p521::elliptic_curve::PrimeField as _;
use p521::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};

use crate::Error;

/// The byte size of a secret key.
pub const SECRET_KEY_SIZE: usize = 66;
/// The byte size of a public key.
pub const PUBLIC_KEY_SIZE: usize = 66;
/// The byte size of a signature.
pub const SIGNATURE_SIZE: usize = 131;

const X_TOP: u8 = 0x01;
const Y_ODD: u8 = 0x02;
const S_TOP: u8 = 0x04;
const HAS_POINT: u8 = 0x08;
const HAS_SCALAR: u8 = 0x10;

pub(crate) fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_ref());
    engine.input(tag_hash.as_ref());
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// The first 66 bytes of the xSHA256 output for a message made of `parts`.
fn xsha256_66(tag: &str, parts: &[&[u8]]) -> [u8; 66] {
    let size: usize = parts.iter().map(|p| p.len()).sum();
    let size = u32::try_from(size)
        .expect("a message is shorter than 4 GiB")
        .to_be_bytes();
    let mut out = [0u8; 66];
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let index = (i as u32).to_be_bytes();
        let mut all: Vec<&[u8]> = vec![&size];
        all.extend_from_slice(parts);
        all.push(&index);
        chunk.copy_from_slice(&tagged_hash(tag, &all)[..chunk.len()]);
    }
    out
}

fn scalar(bytes: &[u8; 66]) -> Option<Scalar> {
    let mut repr = FieldBytes::default();
    repr.copy_from_slice(bytes);
    Scalar::from_repr(repr).into()
}

fn is_zero(s: &Scalar) -> bool {
    *s == Scalar::ZERO
}

fn encode_point(point: &AffinePoint) -> [u8; 66] {
    let mut out = [0u8; 66];
    out.copy_from_slice(&point.x());
    out[0] |= HAS_POINT
        | if bool::from(point.y_is_odd()) {
            Y_ODD
        } else {
            0
        };
    out
}

fn decode_point(bytes: &[u8; 66]) -> Option<AffinePoint> {
    if bytes[0] & !(X_TOP | Y_ODD) != HAS_POINT {
        return None;
    }
    let mut x = FieldBytes::default();
    x.copy_from_slice(bytes);
    x[0] = bytes[0] & X_TOP;
    let y_odd = Choice::from(u8::from(bytes[0] & Y_ODD != 0));
    let point: Option<AffinePoint> = AffinePoint::decompress(&x, y_odd).into();
    // The decoding must not have reduced X.
    point.filter(|p| p.x() == x)
}

fn challenge(r: &[u8; 66], pubkey: &[u8; 66], message: &[u8]) -> Scalar {
    let mut bytes = [0u8; 66];
    bytes[34..].copy_from_slice(&tagged_hash(
        "secp521r1-schnorr/challenge",
        &[r, pubkey, message],
    ));
    scalar(&bytes).expect("256 bits are below the order of the curve")
}

/// A public key: a point of the curve.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; PUBLIC_KEY_SIZE]);

impl PublicKey {
    /// Parses a public key, and checks that it is a point of the curve.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; 66] = bytes.try_into().map_err(|_| Error::InvalidPublicKey)?;
        decode_point(&bytes).ok_or(Error::InvalidPublicKey)?;
        Ok(PublicKey(bytes))
    }

    /// The encoded key.
    pub const fn to_bytes(self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// A secret key.
#[derive(Clone)]
pub struct SecretKey(Scalar);

impl SecretKey {
    /// Parses a secret key: 66 big-endian bytes of a number from 1 to the order of the curve less 1.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; 66] = bytes.try_into().map_err(|_| Error::InvalidSecretKey)?;
        scalar(&bytes)
            .filter(|s| !is_zero(s))
            .map(SecretKey)
            .ok_or(Error::InvalidSecretKey)
    }

    /// The secret key as 66 big-endian bytes.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_SIZE] {
        let mut out = [0u8; 66];
        out.copy_from_slice(&self.0.to_repr());
        out
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(encode_point(
            &(ProjectivePoint::GENERATOR * self.0).to_affine(),
        ))
    }

    /// Signs a message of any length. `aux` should be 32 fresh random bytes. With a constant, the
    /// signature is deterministic.
    pub fn sign(&self, message: &[u8], aux: &[u8; 32]) -> Result<[u8; SIGNATURE_SIZE], Error> {
        let pubkey = self.public_key().0;
        let mut masked = xsha256_66("secp521r1-schnorr/aux", &[aux, &pubkey]);
        for (m, d) in masked.iter_mut().zip(self.to_bytes()) {
            *m ^= d;
        }
        // 521 bits: at or above the order, or zero, with negligible probability.
        let mut k = xsha256_66("secp521r1-schnorr/nonce", &[&masked, &pubkey, message]);
        k[0] &= 1;
        let k = scalar(&k).filter(|k| !is_zero(k)).ok_or(Error::Nonce)?;
        let r = encode_point(&(ProjectivePoint::GENERATOR * k).to_affine());
        let s = (k + challenge(&r, &pubkey, message) * self.0).to_repr();

        let mut signature = [0u8; SIGNATURE_SIZE];
        signature[..66].copy_from_slice(&r);
        signature[66..].copy_from_slice(&s[1..]);
        signature[0] |= HAS_SCALAR | if s[0] & 1 != 0 { S_TOP } else { 0 };
        // Guards against faults in the computation.
        if !verify(&pubkey, &signature, message) {
            return Err(Error::Nonce);
        }
        Ok(signature)
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// Verifies a signature. Returns false for a key or signature of a wrong size or encoding.
pub fn verify(pubkey: &[u8], signature: &[u8], message: &[u8]) -> bool {
    let (Ok(pubkey), Ok(signature)) = (
        <[u8; 66]>::try_from(pubkey),
        <[u8; SIGNATURE_SIZE]>::try_from(signature),
    ) else {
        return false;
    };
    let header = signature[0];
    if header & !(X_TOP | Y_ODD | S_TOP) != HAS_POINT | HAS_SCALAR {
        return false;
    }
    let mut r = [0u8; 66];
    r.copy_from_slice(&signature[..66]);
    r[0] = HAS_POINT | header & (X_TOP | Y_ODD);
    let mut s = [0u8; 66];
    s[0] = u8::from(header & S_TOP != 0);
    s[1..].copy_from_slice(&signature[66..]);
    let (Some(p), Some(r_point), Some(s)) = (decode_point(&pubkey), decode_point(&r), scalar(&s))
    else {
        return false;
    };
    let e = challenge(&r, &pubkey, message);
    ProjectivePoint::GENERATOR * s == ProjectivePoint::from(r_point) + ProjectivePoint::from(p) * e
}
