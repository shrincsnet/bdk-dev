# bdk_shrincs

A Rust implementation of **SHRINCS** (_Shrunken SPHINCS_), the hash-based post-quantum signature
scheme specified by the [draft SHRINCS BIP](https://github.com/SHRINCS/shrincs-bip).

SHRINCS binds two signing paths under one 48-byte public key:

| Path | Construction | Signature size | Needs state |
|:--|:--|:--|:--|
| stateful | FXMSS, a tree of WOTS+C one-time signatures | 548 to 4619 bytes | yes |
| stateless | SLH-DSA (FIPS 205 algorithms, non-standard parameters) | 5777 bytes | no |

Either signature verifies against the same key. The stateful path is an optimization; a signer
which has lost its state falls back to the stateless path.

```rust
use bdk_shrincs::{keygen, sign, verify, Structure};

// 48 bytes from a cryptographically secure random source.
let seed = [7u8; 48];
// An unbalanced tree of depth 8 holds 9 stateful signatures.
let (sk, pk) = keygen(&seed, Structure::unbalanced(8)).unwrap();

// Stateful: the caller owns the counter and must never reuse one.
let sig = sign(b"message", b"", &sk, Some(0), None).unwrap();
assert_eq!(sig.len(), 548);
assert!(verify(b"message", &sig, b"", &pk));

// Stateless: no counter.
let sig = sign(b"message", b"", &sk, None, None).unwrap();
assert_eq!(sig.len(), 5777);
assert!(verify(b"message", &sig, b"", &pk));
```

## State

`sign` takes the state counter as an argument and does nothing to stop a counter from being used
twice. Signing two different messages with the same key and counter lets anyone who sees both
signatures forge. Record the consumption of a counter durably **before** signing, never restore
counters from a backup, and sign statelessly (`None`) whenever the state is in doubt. The
`bdk_wallet::shrincs` module provides a signer and state stores that follow these rules.

## Conformance

This crate transcribes the normative Python reference, `impl/shrincs.py`, at commit
`ab78e53e09736576adc53a76a0e6aa0efbc8b6b7` of `SHRINCS/shrincs-bip`.

`tests/upstream_vectors.rs` regenerates the specification's two test vector files, `keygen.csv`
and `signatures_valid.csv`, and checks them against the SHA-256 fingerprints committed upstream.
These cover key generation for balanced and unbalanced trees (including depth 255) and signing on
the unbalanced, balanced and stateless paths, byte for byte.

The specification does not yet publish negative test vectors. The verifier's rejection behavior
is tested for self-consistency in `tests/properties.rs` (mutated, truncated, extended and
re-labelled signatures, wrong keys, contexts and messages), not against the reference verifier.

## Status

* The specification is a draft, without a published security proof, and can change.
* This crate has not been audited or reviewed by the specification's authors.
* It is not constant-time, and secret material is scrubbed on a best-effort basis only.

Do not use it to protect real funds.

## License

MIT or Apache-2.0, at your option.
