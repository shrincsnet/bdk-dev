//! BIP 340 style Schnorr signatures over the NIST curve P-521 (secp521r1).
//!
//! This is the signature scheme of the ECC leaf version, and of the P-521 half of hybrid keys, of
//! the Pay-to-Merkle-Root prototype described in `doc/p2mr-pqc.md` of
//! <https://github.com/shrincsnet/bitcoin-dev> (branch `26-12-08-p2mr-shrincs-p521`). It is BIP 340
//! with these changes, where `p` is the field size `2^521 - 1`, `n` the order of the curve and
//! numbers are 66 bytes, big-endian:
//!
//! * a public key is the X coordinate of a point with an even Y coordinate;
//! * tagged hashes use SHA-512: `hash_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x)`;
//! * the challenge is `int(hash_"P521Schnorr/challenge"(r || P || m))`, which needs no reduction as
//!   `n > 2^512`;
//! * a signature is `r || s`, 132 bytes.
//!
//! Messages can have any length.
//!
//! # Experimental
//!
//! No standard defines this scheme, and nobody has reviewed this crate. The arithmetic is that of
//! the [`p521`] crate. Secret keys are not zeroized. Do not use it for anything of value.

#![no_std]
#![warn(missing_docs)]

#[cfg(feature = "std")]
extern crate std;

use core::fmt;

use p521::elliptic_curve::point::{AffineCoordinates as _, DecompressPoint as _};
use p521::elliptic_curve::subtle::Choice;
use p521::elliptic_curve::{Group as _, PrimeField as _};
use p521::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use sha2::{Digest as _, Sha512};

/// The byte size of a secret key.
pub const SECRET_KEY_SIZE: usize = 66;
/// The byte size of an x-only public key.
pub const PUBLIC_KEY_SIZE: usize = 66;
/// The byte size of a signature.
pub const SIGNATURE_SIZE: usize = 132;

const ELEMENT_SIZE: usize = 66;

/// An error of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The bytes are not a secret key: the wrong size, zero, or not below the curve order.
    InvalidSecretKey,
    /// The bytes are not a public key: the wrong size, or not the X coordinate of a point.
    InvalidPublicKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidSecretKey => f.write_str("invalid P-521 secret key"),
            Error::InvalidPublicKey => f.write_str("invalid P-521 public key"),
        }
    }
}

impl core::error::Error for Error {}

fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 64] {
    let tag_hash = Sha512::digest(tag.as_bytes());
    let mut engine = Sha512::new();
    engine.update(tag_hash);
    engine.update(tag_hash);
    for part in parts {
        engine.update(part);
    }
    engine.finalize().into()
}

// The scalar of a 512-bit big-endian number, which is below the order of the curve.
fn scalar_from_512(bytes: &[u8; 64]) -> Scalar {
    let mut repr = FieldBytes::default();
    repr[ELEMENT_SIZE - 64..].copy_from_slice(bytes);
    Option::from(Scalar::from_repr(repr)).expect("2^512 is below the order of the curve")
}

// The scalar of a 1024-bit big-endian number, reduced modulo the order of the curve.
fn scalar_from_1024(hi: &[u8; 64], lo: &[u8; 64]) -> Scalar {
    let mut two_512 = FieldBytes::default();
    two_512[ELEMENT_SIZE - 65] = 1;
    let two_512: Scalar =
        Option::from(Scalar::from_repr(two_512)).expect("2^512 is below the order of the curve");
    scalar_from_512(hi) * two_512 + scalar_from_512(lo)
}

fn lift_x(x: &[u8]) -> Option<AffinePoint> {
    if x.len() != PUBLIC_KEY_SIZE {
        return None;
    }
    let mut repr = FieldBytes::default();
    repr.copy_from_slice(x);
    let point: Option<AffinePoint> = AffinePoint::decompress(&repr, Choice::from(0)).into();
    // The decoding must not have reduced the coordinate.
    point.filter(|point| point.x()[..] == *x)
}

/// An x-only P-521 public key: the big-endian X coordinate of a point with an even Y coordinate.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; PUBLIC_KEY_SIZE]);

impl PublicKey {
    /// Parses a public key, checking that it is the X coordinate of a point of the curve.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        lift_x(bytes).ok_or(Error::InvalidPublicKey)?;
        let mut out = [0u8; PUBLIC_KEY_SIZE];
        out.copy_from_slice(bytes);
        Ok(PublicKey(out))
    }

    /// The serialized public key.
    pub const fn to_bytes(self) -> [u8; PUBLIC_KEY_SIZE] {
        self.0
    }

    /// The serialized public key.
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.0
    }

    /// Verifies a signature of `message` by this key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        verify(&self.0, signature, message)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A P-521 secret key.
#[derive(Clone)]
pub struct SecretKey(Scalar);

impl SecretKey {
    /// Parses a secret key: 66 big-endian bytes of a number that is not zero and is below the
    /// order of the curve.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SECRET_KEY_SIZE {
            return Err(Error::InvalidSecretKey);
        }
        let mut repr = FieldBytes::default();
        repr.copy_from_slice(bytes);
        let scalar: Option<Scalar> = Scalar::from_repr(repr).into();
        match scalar {
            Some(scalar) if !bool::from(scalar.is_zero()) => Ok(SecretKey(scalar)),
            _ => Err(Error::InvalidSecretKey),
        }
    }

    /// Derives a secret key from a seed, which should have at least 32 bytes of entropy.
    ///
    /// The key is `int(hash_"P521Schnorr/keygen"(0x00 || seed) ||
    /// hash_"P521Schnorr/keygen"(0x01 || seed)) mod n`. This derivation is specific to this crate.
    pub fn from_seed(seed: &[u8]) -> Self {
        let hi = tagged_hash("P521Schnorr/keygen", &[&[0], seed]);
        let lo = tagged_hash("P521Schnorr/keygen", &[&[1], seed]);
        let scalar = scalar_from_1024(&hi, &lo);
        assert!(
            !bool::from(scalar.is_zero()),
            "a hash is not a multiple of the order"
        );
        SecretKey(scalar)
    }

    /// The serialized secret key.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_SIZE] {
        let mut out = [0u8; SECRET_KEY_SIZE];
        out.copy_from_slice(&self.0.to_repr());
        out
    }

    /// The x-only public key of this secret key.
    pub fn public_key(&self) -> PublicKey {
        let point = (ProjectivePoint::generator() * self.0).to_affine();
        let mut out = [0u8; PUBLIC_KEY_SIZE];
        out.copy_from_slice(&point.x());
        PublicKey(out)
    }

    /// Signs `message`.
    ///
    /// `aux` is auxiliary randomness, as in BIP 340: 32 fresh random bytes harden the signature
    /// against fault attacks, and 32 zero bytes make it deterministic. The nonce is derived from
    /// 1024 bits of hash output, so that its bias modulo the 521-bit order is negligible.
    pub fn sign(&self, message: &[u8], aux: &[u8; 32]) -> [u8; SIGNATURE_SIZE] {
        let point = (ProjectivePoint::generator() * self.0).to_affine();
        let d = if bool::from(point.y_is_odd()) {
            -self.0
        } else {
            self.0
        };
        let pubkey = point.x();

        let t = tagged_hash("P521Schnorr/aux", &[&d.to_repr(), aux]);
        let hi = tagged_hash("P521Schnorr/nonce", &[&[0], &t, &pubkey, message]);
        let lo = tagged_hash("P521Schnorr/nonce", &[&[1], &t, &pubkey, message]);
        let mut k = scalar_from_1024(&hi, &lo);
        assert!(
            !bool::from(k.is_zero()),
            "a hash is not a multiple of the order"
        );
        let nonce_point = (ProjectivePoint::generator() * k).to_affine();
        if bool::from(nonce_point.y_is_odd()) {
            k = -k;
        }
        let r = nonce_point.x();
        let e = scalar_from_512(&tagged_hash(
            "P521Schnorr/challenge",
            &[&r, &pubkey, message],
        ));
        let s = k + e * d;

        let mut signature = [0u8; SIGNATURE_SIZE];
        signature[..ELEMENT_SIZE].copy_from_slice(&r);
        signature[ELEMENT_SIZE..].copy_from_slice(&s.to_repr());
        debug_assert!(verify(&pubkey, &signature, message));
        signature
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

/// Verifies a signature of `message` under the x-only public key `pubkey`.
///
/// Returns false if the public key is not 66 bytes or not on the curve, and if the signature is
/// not 132 bytes.
pub fn verify(pubkey: &[u8], signature: &[u8], message: &[u8]) -> bool {
    if signature.len() != SIGNATURE_SIZE {
        return false;
    }
    let point = match lift_x(pubkey) {
        Some(point) => point,
        None => return false,
    };
    let (r, s) = signature.split_at(ELEMENT_SIZE);
    let mut repr = FieldBytes::default();
    repr.copy_from_slice(s);
    let s: Scalar = match Scalar::from_repr(repr).into() {
        Some(s) => s,
        None => return false,
    };
    let e = scalar_from_512(&tagged_hash("P521Schnorr/challenge", &[r, pubkey, message]));
    let nonce_point = ProjectivePoint::generator() * s - ProjectivePoint::from(point) * e;
    if bool::from(nonce_point.is_identity()) {
        return false;
    }
    let nonce_point = nonce_point.to_affine();
    // `r` is compared as bytes, so an `r` that is not below the field size never matches.
    !bool::from(nonce_point.y_is_odd()) && nonce_point.x()[..] == *r
}
