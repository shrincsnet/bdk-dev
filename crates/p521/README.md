# bdk_p521

BIP 340 style Schnorr signatures over the NIST curve **P-521** (secp521r1).

This is the signature scheme of the ECC leaf version, and of the P-521 half of hybrid keys, of
the Pay-to-Merkle-Root prototype of
[shrincsnet/bitcoin-dev](https://github.com/shrincsnet/bitcoin-dev/blob/26-12-08-p2mr-shrincs-p521/doc/p2mr-pqc.md).
It is BIP 340 with these changes:

* a public key is the 66-byte big-endian X coordinate of a point with an even Y coordinate;
* tagged hashes use SHA-512: `hash_tag(x) = SHA512(SHA512(tag) || SHA512(tag) || x)`;
* the challenge is `int(hash_"P521Schnorr/challenge"(r || P || m))`, which needs no reduction
  because the order of the curve is above `2^512`;
* a signature is `r || s`, 132 bytes, and messages can have any length.

```rust
use bdk_p521::SecretKey;

let secret_key = SecretKey::from_seed(&[7u8; 32]);
let public_key = secret_key.public_key();
// 32 fresh random bytes harden the signature; zeros make it deterministic.
let signature = secret_key.sign(b"message", &[0u8; 32]);
assert!(public_key.verify(b"message", &signature));
```

Verification is checked against the 64 test vectors of the node, which its independent Python
implementation generated, and signing gives the same bytes as that implementation.

**Experimental.** No standard defines this scheme and nobody has reviewed this crate. The curve
arithmetic is that of the [`p521`](https://crates.io/crates/p521) crate. Secret keys are not
zeroized. Do not use it for anything of value.
