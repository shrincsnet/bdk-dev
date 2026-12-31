<div align="center">
  <h1>BDK</h1>

  <img src="https://raw.githubusercontent.com/bitcoindevkit/bdk/master/static/bdk.png" width="220" />

  <p>
    <strong>A modern, lightweight, descriptor-based wallet library written in Rust!</strong>
  </p>

  <p>
    <a href="https://crates.io/crates/bdk_wallet"><img alt="Crate Info" src="https://img.shields.io/crates/v/bdk_wallet.svg"/></a>
    <a href="https://github.com/bitcoindevkit/bdk/blob/master/LICENSE"><img alt="MIT or Apache-2.0 Licensed" src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg"/></a>
    <a href="https://github.com/bitcoindevkit/bdk/actions?query=workflow%3ACI"><img alt="CI Status" src="https://github.com/bitcoindevkit/bdk/workflows/CI/badge.svg"></a>
    <a href="https://codecov.io/github/bitcoindevkit/bdk_wallet" ><img src="https://codecov.io/github/bitcoindevkit/bdk_wallet/graph/badge.svg"/></a>
    <a href="https://docs.rs/bdk_wallet"><img alt="API Docs" src="https://img.shields.io/badge/docs.rs-bdk_wallet-green"/></a>
    <a href="https://blog.rust-lang.org/2025/02/20/Rust-1.85.0/"><img alt="Rustc Version 1.85.0+" src="https://img.shields.io/badge/rustc-1.85.0%2B-lightgrey.svg"/></a>
    <a href="https://discord.gg/d7NkDKm"><img alt="Chat on Discord" src="https://img.shields.io/discord/753336465005608961?logo=discord"></a>
  </p>

  <h4>
    <a href="https://bitcoindevkit.org">Project Homepage</a>
    <span> | </span>
    <a href="https://docs.rs/bdk_wallet">Documentation</a>
  </h4>
</div>

## About

The `bdk_wallet` project provides a high level descriptor based wallet API for building Bitcoin applications.

## Architecture

[`bdk_wallet`] contains the central high level [`Wallet`] type that is built from the other low-level components.

Core BDK crates that `bdk_wallet` depends on are found in the [`bdk`] repository. This works by
leveraging the functionality in [`rust-bitcoin`] and [`rust-miniscript`].

# BDK Wallet

The `bdk_wallet` provides the [`Wallet`] type which is a simple, high-level
interface built from the low-level components of [`bdk_chain`]. `Wallet` is a good starting point
for many simple applications as well as a good demonstration of how to use the other mechanisms to
construct a wallet. It has two keychains (external and internal) that are defined by
[miniscript descriptors][`rust-miniscript`] and uses them to generate addresses. When you give it
chain data it also uses the descriptors to find transaction outputs owned by them. From there, you
can create and sign transactions.

For details about the API of `Wallet` see the [module-level documentation][`Wallet`].

## Blockchain data

In order to get blockchain data for `Wallet` to consume, you should configure a client from
an available chain source. Typically you make a request to the chain source and get a response
that the `Wallet` can use to update its view of the chain.

**Blockchain Data Sources**

* [`bdk_esplora`]: Gets blockchain data from Esplora for updating BDK structures.
* [`bdk_electrum`]: Gets blockchain data from Electrum for updating BDK structures.
* [`bdk_bitcoind_rpc`]: Gets blockchain data from Bitcoin Core for updating BDK structures.

**Examples**

* [`examples/esplora_async`](https://github.com/bitcoindevkit/bdk_wallet/blob/master/examples/esplora_async.rs)
* [`examples/esplora_blocking`](https://github.com/bitcoindevkit/bdk_wallet/blob/master/examples/esplora_blocking.rs)
* [`examples/electrum`](https://github.com/bitcoindevkit/bdk_wallet/blob/master/examples/electrum.rs)
* [`examples/bitcoind_rpc`](https://github.com/bitcoindevkit/bdk_wallet/blob/master/examples/bitcoind_rpc.rs)

## Persistence

To persist `Wallet` state use a data storage crate that reads and writes [`ChangeSet`].

**Implementations**

* [`bdk_file_store`]: Stores wallet changes in a simple flat file.
* `rusqlite`: Stores wallet changes in a SQLite database.

**Example**

```rust,no_run
use bdk_wallet::rusqlite;
use bdk_wallet::{KeychainKind, Wallet};

// Open or create a new SQLite database for wallet data.
let db_path = "my_wallet.sqlite";
let mut conn = rusqlite::Connection::open(db_path)?;

let network = bitcoin::Network::Testnet;
let descriptor = "wpkh(tprv8ZgxMBicQKsPdcAqYBpzAFwU5yxBUo88ggoBqu1qPcHUfSbKK1sKMLmC7EAk438btHQrSdu3jGGQa6PA71nvH5nkDexhLteJqkM4dQmWF9g/84'/1'/0'/0/*)";
let change_descriptor = "wpkh(tprv8ZgxMBicQKsPdcAqYBpzAFwU5yxBUo88ggoBqu1qPcHUfSbKK1sKMLmC7EAk438btHQrSdu3jGGQa6PA71nvH5nkDexhLteJqkM4dQmWF9g/84'/1'/0'/1/*)";

let mut wallet = match Wallet::load()
    .descriptor(KeychainKind::External, Some(descriptor))
    .descriptor(KeychainKind::Internal, Some(change_descriptor))
    .check_network(network)
    .load_wallet(&mut conn)?
{
    Some(wallet) => wallet,
    None => Wallet::create(descriptor, change_descriptor)
        .network(network)
        .create_wallet(&mut conn)?,
};

// Get a new address to receive bitcoin!
let address_info = wallet.reveal_next_address(KeychainKind::External);

// Persist new wallet state to database.
wallet.persist(&mut conn)?;

println!("Next receive address: {}", address_info.address);
Ok::<_, anyhow::Error>(())
```

## Waystone and Wayscript (experimental)

[`crates/wayscript`](crates/wayscript) signs and checks spends of Waystone outputs with Wayscript
leaves, in witness version 3, as SHRINCSnet enforces them from block 4800. It stands alone:
`bdk_wallet` and its descriptors do not know these outputs. The section below is about an earlier
design in witness version 2, which SHRINCSnet no longer enforces.

## Pay-to-Merkle-Root with SHRINCS, P-521 and secp256k1 (experimental)

This branch (`feat/p2mr`) can receive to and spend from Pay-to-Merkle-Root
outputs ([BIP 360], witness version 2) as the prototype node of [shrincsnet/bitcoin-dev] enforces
them on its test network: a script tree with no key path, whose leaves take, in the PQC leaf
version `0xc2`, [SHRINCS] keys (key type `0x01`), hybrid SHRINCS + P-521 keys (`0x03`) or hybrid
SHRINCS + P-521 + secp256k1 keys (`0x07`), and in the ECC leaf version `0xc4`, P-521 keys (66
bytes) or hybrid P-521 + secp256k1 keys (98 bytes). secp256k1 is only ever a part of a hybrid
key. See the [`p2mr`] module documentation, `tests/p2mr.rs` and `examples/p2mr_signet.rs`.

```text
mr({pk_mr(shrincs(S)),pk_mr(p521(P))})          SHRINCS, or P-521 while it holds
mr({pk_mr(hybrid(S,P)),pk_mr(p521(P))})         SHRINCS and P-521 together, or P-521
mr({pk_mr(shrincs(S)),pk_mr(p521(P,X))})        SHRINCS, or P-521 and secp256k1 together
mr({pk_mr(hybrid(S,P,X)),pk_mr(p521(P,X))})     all three together, or P-521 and secp256k1

S: SHRINCS key, 96 hex   P: x-only P-521 key, 132 hex   X: x-only secp256k1 key, 64 hex
```

The signature of a hybrid key is the signature of each of its schemes, weakest first
(secp256k1, P-521, SHRINCS), and each signs the signature message followed by the signatures
before it, so that breaking a weaker scheme does not let anyone replace its part.

* BIP 340 style Schnorr signatures over P-521 are in the `bdk_p521` crate (`crates/p521`),
  checked against the test vectors of the node.
* `mr()` descriptors come from the [fork of rust-miniscript] (branch `p2mr`).
* None of these keys can be derived from an extended public key, so such a wallet has **one
  address**: create it with `Wallet::create_single`. Change returns to that address.
* **A script tree of a single leaf is spendable by anyone**, so a descriptor has two leaves or
  more.
* The wallet holds no keys. `p2mr::sign_p521` signs PSBTs through leaves of the ECC leaf version,
  `p2mr::sign_pqc` through leaves of the PQC leaf version with a `shrincs::ShrincsSigner`. Both
  take the secret keys of the other schemes of hybrid keys (a P-521 key, a secp256k1 `Keypair`),
  and sign for a hybrid key only when they have all of its secret keys.
  `TxBuilder::p2mr_ecc_spend` and `TxBuilder::shrincs_signature_size` tell the wallet which
  witness to estimate the fee for; by default it assumes the largest one, about 6 kWU.
* `p2mr::verify_finalized_psbt_input` checks a spend against the rules of the node, and says
  which part of a hybrid signature fails. `tests/p2mr_vectors.rs` checks the secp256k1 hybrid
  key types against the node's test vectors, and `tests/p2mr_regtest.rs` (ignored by default)
  spends them through a regtest node of the prototype, before and after the Tripwire.

To try it against a signet which runs that node, through its Electrum server:

```shell
cargo test --test p2mr
export ELECTRUM_URL=tcp://<host>:50001
cargo run --release --example p2mr_signet -- --dir ./p2mr-signet init [--hybrid] [--secp256k1]
cargo run --release --example p2mr_signet -- --dir ./p2mr-signet spend --leaf ecc <ADDRESS> <SATS>
cargo run --release --example p2mr_signet -- --dir ./p2mr-signet spend --leaf pqc <ADDRESS> <SATS>
```

**Do not use this with real funds.** Outside such a test network a witness program of version 2
is spendable by anyone. The taproot based descriptors of the next section are still here, but no
network enforces their leaf version.

A project which depends on this branch needs the `miniscript` patch of the next section, with the
branches `feat/p2mr` and `p2mr`.

[BIP 360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[shrincsnet/bitcoin-dev]: https://github.com/shrincsnet/bitcoin-dev/blob/26-12-08-p2mr-shrincs-p521/doc/p2mr-pqc.md
[`p2mr`]: https://docs.rs/bdk_wallet/latest/bdk_wallet/p2mr/index.html

## SHRINCS post-quantum spending paths (experimental)

This fork can receive to and spend from taproot outputs which have a [SHRINCS] spending path: a
tapscript leaf of the draft leaf version `0xc2`, in which signature opcodes take keys flagged with
a signature scheme. See the [`shrincs`] module documentation and `examples/shrincs.rs`.

```text
tr(xpub.../0/*,pk_mux(shrincs(<96 hex chars>)))                    key path, or SHRINCS alone
tr(<unspendable>,multi_mux(2,xpub.../0/*,shrincs(<96 hex chars>))) BIP 340 and SHRINCS together
```

* The SHRINCS scheme itself is in the `bdk_shrincs` crate (`crates/shrincs`), checked against the
  specification's test vector fingerprints.
* Descriptor support for these leaves comes from a [fork of rust-miniscript] 12.x (branch
  `shrincs`), which this repository patches in through `[patch.crates-io]` in `Cargo.toml`.
* The wallet holds no keys and no signing state. `shrincs::ShrincsSigner` signs PSBTs, taking the
  one-time-key counter from a `shrincs::StateStore`, and falls back to stateless signatures when
  it has no trustworthy state.

**Do not use this with real funds.** SHRINCS and leaf version `0xc2` are draft proposals; no
network enforces them, so today such a leaf can be spent by anyone who knows the script, and the
parts the drafts leave open are filled in by this crate in ways that may not match the final
specifications. The unstable `bdk_tx`-based `Wallet::create_psbt` does not plan spends through
these leaves; use `Wallet::build_tx`.

### Using this branch

Cargo applies `[patch]` sections of the top-level workspace only, so a project which depends on
this branch must repeat the `miniscript` patch in its own `Cargo.toml`:

```toml
[dependencies]
bdk_wallet = { git = "https://github.com/shrincsnet/bdk-dev", branch = "feat/p2mr" }

[patch.crates-io]
miniscript = { git = "https://github.com/shrincsnet/rust-miniscript-dev", branch = "p2mr" }
```

Without the patch the build fails, because the released `miniscript` has no `pk_mux`,
`multi_mux` or `shrincs()` support. To try it from a checkout of this repository:

```shell
cargo run --example shrincs
cargo test --test shrincs
```

[SHRINCS]: https://github.com/SHRINCS/shrincs-bip
[fork of rust-miniscript]: https://github.com/shrincsnet/rust-miniscript-dev/tree/p2mr
[`shrincs`]: https://docs.rs/bdk_wallet/latest/bdk_wallet/shrincs/index.html

## Security Policy

To report a security issue, please refer to the [security policy](SECURITY.md).

## Minimum Supported Rust Version (MSRV)

The libraries in this repository maintain a MSRV of 1.85.0.

To build with the MSRV of 1.85.0 you may need to pin dependencies by running the [`pin-msrv.sh`](./ci/pin-msrv.sh) script.

## Just

This project has a [`justfile`](/justfile) for easy command running. You must have [`just`](https://github.com/casey/just) installed.

To see a list of available recipes: `just -l`

## Testing

### Unit testing

```bash
just test
```

# License

Licensed under either of

* Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
* MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

# Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

[`Wallet`]: https://docs.rs/bdk_wallet/latest/bdk_wallet/struct.Wallet.html
[`ChangeSet`]: https://docs.rs/bdk_wallet/latest/bdk_wallet/struct.ChangeSet.html
[`bdk`]: https://github.com/bitcoindevkit/bdk
[`bdk_wallet`]: https://docs.rs/bdk_wallet/latest
[`bdk_chain`]: https://docs.rs/bdk_chain/latest
[`bdk_file_store`]: https://docs.rs/bdk_file_store/latest
[`bdk_electrum`]: https://docs.rs/bdk_electrum/latest
[`bdk_esplora`]: https://docs.rs/bdk_esplora/latest
[`bdk_bitcoind_rpc`]: https://docs.rs/bdk_bitcoind_rpc/latest
[`rust-bitcoin`]: https://docs.rs/bitcoin/latest/bitcoin/
[`rust-miniscript`]: https://docs.rs/miniscript/latest/miniscript/index.html
