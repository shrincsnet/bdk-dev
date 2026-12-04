//! SHRINCS spends against a real `bitcoind` in regtest mode.
//!
//! Bitcoin Core does not implement tapscript leaf version `0xc2`. By the taproot upgrade rules its
//! consensus code accepts a spend through such a leaf without evaluating the script, as long as
//! the taproot commitment is valid, while its mempool policy refuses to relay it. These tests
//! therefore check everything *except* signature validity against the node: that the wallet
//! funds, tracks, builds and finalizes transactions which the node's mempool refuses for exactly
//! that policy reason and which the node accepts in a block. Signature validity is checked with
//! [`bdk_wallet::shrincs::verify_finalized_psbt_input`].
//!
//! The tests are ignored by default. To run them, start a node:
//!
//! ```sh
//! bitcoind -regtest -fallbackfee=0.0001 -datadir=/some/dir
//! ```
//!
//! and run
//!
//! ```sh
//! SHRINCS_RPC_URL=http://127.0.0.1:18443 SHRINCS_RPC_COOKIE=/some/dir/regtest/.cookie \
//!     cargo test --features test-utils --test shrincs_regtest -- --ignored
//! ```

use std::str::FromStr;

use bdk_bitcoind_rpc::Emitter;
use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client, RpcApi};
use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, Transaction};
use bdk_wallet::shrincs::{self, MemoryStateStore, ShrincsSigner, SignatureKind, Structure};
use bdk_wallet::{KeychainKind, Wallet};

const TPRV: &str = "tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L";

fn client() -> Client {
    let url = std::env::var("SHRINCS_RPC_URL").expect("set SHRINCS_RPC_URL");
    let cookie = std::env::var("SHRINCS_RPC_COOKIE").expect("set SHRINCS_RPC_COOKIE");
    let base = Client::new(&url, Auth::CookieFile(cookie.clone().into())).unwrap();
    if base.list_wallets().unwrap().is_empty() && base.load_wallet("shrincs-test").is_err() {
        base.create_wallet("shrincs-test", None, None, None, None)
            .unwrap();
    }
    let client = Client::new(
        &format!("{url}/wallet/shrincs-test"),
        Auth::CookieFile(cookie.into()),
    )
    .unwrap();
    let address = client.get_new_address(None, None).unwrap().assume_checked();
    if client.get_balance(None, None).unwrap() < Amount::from_btc(1.0).unwrap() {
        client.generate_to_address(101, &address).unwrap();
    }
    client
}

fn sync(wallet: &mut Wallet, client: &Client) {
    let tip = wallet.latest_checkpoint();
    let mut emitter = Emitter::new(
        client,
        tip.clone(),
        tip.height(),
        core::iter::empty::<Transaction>(),
    );
    while let Some(event) = emitter.next_block().unwrap() {
        wallet
            .apply_block_connected_to(&event.block, event.block_height(), event.connected_to())
            .unwrap();
    }
}

fn mine(client: &Client) {
    let address = client.get_new_address(None, None).unwrap().assume_checked();
    client.generate_to_address(1, &address).unwrap();
}

/// Funds `wallet` from the node, spends everything back through the SHRINCS path with the given
/// signers, and has the node accept and mine the spend.
fn round_trip(
    wallet: &mut Wallet,
    client: &Client,
    signer: &mut ShrincsSigner<MemoryStateStore>,
    schnorr: Option<&Xpriv>,
) -> Vec<SignatureKind> {
    let secp = Secp256k1::new();
    let fee_rate = FeeRate::from_sat_per_vb(4).unwrap();

    // Receive two outputs.
    for _ in 0..2 {
        let address = wallet.reveal_next_address(KeychainKind::External).address;
        client
            .send_to_address(
                &address,
                Amount::from_sat(200_000),
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .unwrap();
    }
    mine(client);
    sync(wallet, client);
    assert_eq!(wallet.balance().confirmed, Amount::from_sat(400_000));

    // Spend both back to the node.
    let back = client.get_new_address(None, None).unwrap().assume_checked();
    let mut builder = wallet.build_tx();
    builder
        .drain_wallet()
        .drain_to(back.script_pubkey())
        .fee_rate(fee_rate)
        .shrincs_signature_size(signer.max_next_signature_size(2).unwrap());
    let mut psbt = builder.finish().unwrap();
    assert_eq!(psbt.inputs.len(), 2);

    let signed = signer.sign_psbt(&mut psbt, &secp).unwrap();
    assert_eq!(signed.len(), 2);
    if let Some(xprv) = schnorr {
        assert_eq!(
            shrincs::sign_mux_schnorr(&mut psbt, xprv, &secp)
                .unwrap()
                .len(),
            2
        );
    }
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    for i in 0..2 {
        shrincs::verify_finalized_psbt_input(&secp, &psbt, i).unwrap();
    }
    let fee = psbt.fee().unwrap();
    let tx = psbt.extract_tx().unwrap();
    assert!(fee / tx.weight() >= fee_rate);

    // Policy: the node's mempool refuses to relay spends through leaf versions it does not know.
    let accept = client.test_mempool_accept(&[&tx]).unwrap();
    assert!(!accept[0].allowed);
    assert!(
        accept[0]
            .reject_reason
            .as_deref()
            .unwrap_or_default()
            .contains("Taproot version reserved"),
        "unexpected policy rejection: {:?}",
        accept[0].reject_reason
    );
    // Consensus: the transaction is valid in a block. `generateblock` mines exactly the given
    // transactions, bypassing the mempool, and fails if the block is invalid.
    let txid = tx.compute_txid();
    let coinbase = client.get_new_address(None, None).unwrap().assume_checked();
    let mined: serde_json::Value = client
        .call(
            "generateblock",
            &[
                serde_json::json!(coinbase.to_string()),
                serde_json::json!([bdk_wallet::bitcoin::consensus::encode::serialize_hex(&tx)]),
            ],
        )
        .expect("the node rejected a block with the SHRINCS spend");
    let block_hash = mined["hash"].as_str().expect("block hash").parse().unwrap();
    let block = client.get_block(&block_hash).unwrap();
    assert!(block.txdata.iter().any(|t| t.compute_txid() == txid));
    assert_eq!(client.get_best_block_hash().unwrap(), block_hash);

    sync(wallet, client);
    assert_eq!(wallet.balance().total(), Amount::ZERO);
    assert!(wallet.get_tx(txid).unwrap().chain_position.is_confirmed());
    signed.into_iter().map(|s| s.kind).collect()
}

fn new_wallet(client: &Client, external: String, internal: String) -> Wallet {
    let mut wallet = Wallet::create(external, internal)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap();
    // Start from the node's current tip.
    let hash = client.get_best_block_hash().unwrap();
    let height = client.get_block_count().unwrap() as u32;
    let genesis = wallet.latest_checkpoint();
    let update = bdk_wallet::Update {
        chain: Some(genesis.insert(bdk_wallet::chain::BlockId { height, hash })),
        ..Default::default()
    };
    wallet.apply_update(update).unwrap();
    wallet
}

#[test]
#[ignore = "needs a regtest bitcoind, see the module documentation"]
fn shrincs_fallback_leaf_round_trip() {
    let client = client();
    let seed: [u8; 48] = core::array::from_fn(|i| i as u8 ^ 0x5a);
    let mut signer =
        ShrincsSigner::generate(&seed, Structure::unbalanced(4), MemoryStateStore::new()).unwrap();
    let pk = signer.public_key();
    let mut wallet = new_wallet(
        &client,
        shrincs::fallback_descriptor(format!("{TPRV}/86'/1'/0'/0/*"), &pk),
        shrincs::fallback_descriptor(format!("{TPRV}/86'/1'/0'/1/*"), &pk),
    );
    // The address is an ordinary bech32m taproot address the node pays to.
    let address = wallet.peek_address(KeychainKind::External, 0).address;
    assert!(
        Address::from_str(&address.to_string())
            .unwrap()
            .is_valid_for_network(Network::Regtest)
    );

    let kinds = round_trip(&mut wallet, &client, &mut signer, None);
    assert!(
        kinds
            .iter()
            .all(|k| matches!(k, SignatureKind::Stateful { .. }))
    );

    // A second round with a signer which lost its state: stateless signatures, 5777 bytes each,
    // in elements beyond the 520 bytes that leaf version 0xc0 would allow.
    let (sk, _) = shrincs::scheme::keygen(&seed, Structure::unbalanced(4)).unwrap();
    let mut stateless = ShrincsSigner::new(sk, MemoryStateStore::new());
    let kinds = round_trip(&mut wallet, &client, &mut stateless, None);
    assert_eq!(kinds, vec![SignatureKind::Stateless; 2]);
}

#[test]
#[ignore = "needs a regtest bitcoind, see the module documentation"]
fn shrincs_hybrid_leaf_round_trip() {
    let client = client();
    let seed: [u8; 48] = core::array::from_fn(|i| i as u8 ^ 0xc3);
    let mut signer = ShrincsSigner::generate(
        &seed,
        Structure::balanced(5).unwrap(),
        MemoryStateStore::new(),
    )
    .unwrap();
    let pk = signer.public_key();
    let mut wallet = new_wallet(
        &client,
        shrincs::hybrid_descriptor(format!("{TPRV}/86'/1'/0'/0/*"), &pk),
        shrincs::hybrid_descriptor(format!("{TPRV}/86'/1'/0'/1/*"), &pk),
    );
    let master = Xpriv::from_str(TPRV).unwrap();
    let kinds = round_trip(&mut wallet, &client, &mut signer, Some(&master));
    assert_eq!(kinds.len(), 2);
}
