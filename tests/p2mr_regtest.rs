//! Pay-to-Merkle-Root spends with the secp256k1 hybrid key types against the prototype node in
//! regtest mode.
//!
//! The node is the P2MR branch of <https://github.com/shrincsnet/bitcoin-dev>
//! (`26-12-08-p2mr-shrincs-p521`, see its `doc/p2mr-pqc.md`). The test funds a wallet whose
//! descriptor is `mr({pk_mr(hybrid(S,P,X)),pk_mr(p521(P,X))})` and spends it through each leaf,
//! through the node's mempool and into a block. Then it trips the Tripwire, checks that the node
//! refuses a spend through the ECC leaf, in its mempool and in a block, and that the PQC leaf still
//! spends.
//!
//! The test is ignored by default, and trips the Tripwire of the chain for good: it needs a
//! **fresh** regtest node, with P2MR active and a Tripwire key the test has the secret key of:
//!
//! ```sh
//! bitcoind -regtest -datadir=/some/dir -fallbackfee=0.0001 -testactivationheight=p2mr@1 \
//!     -testp2mrtripwirekey=0128064f0a52cd6a89d070e366613d7262036b795aad38988d5c1a31beaea1cb841d21793a79e5fe33063d6cdc12725fc02fe735fd278706b3e7ca57dced4695c602
//! ```
//!
//! (the key is that of `p521::SecretKey::from_seed(TRIPWIRE_SEED)`: the test says so if the node
//! has another one), and run
//!
//! ```sh
//! P2MR_RPC_URL=http://127.0.0.1:18443 P2MR_RPC_COOKIE=/some/dir/regtest/.cookie \
//!     cargo test --features test-utils --test p2mr_regtest -- --ignored --nocapture
//! ```

#![allow(clippy::print_stdout)]

use bdk_bitcoind_rpc::Emitter;
use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client, RpcApi};
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::secp256k1::{Keypair, Secp256k1};
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, OutPoint, Transaction, Txid};
use bdk_wallet::p2mr::{self, MrKey, MrLeafVersion, p521};
use bdk_wallet::shrincs::{MemoryStateStore, ShrincsSigner, Structure};
use bdk_wallet::{KeychainKind, Wallet};

/// The seed of the P-521 key of the Tripwire the node must be started with.
const TRIPWIRE_SEED: &[u8] = b"bdk_wallet p2mr regtest tripwire";

fn client() -> Client {
    let url = std::env::var("P2MR_RPC_URL").expect("set P2MR_RPC_URL");
    let cookie = std::env::var("P2MR_RPC_COOKIE").expect("set P2MR_RPC_COOKIE");
    let base = Client::new(&url, Auth::CookieFile(cookie.clone().into())).unwrap();
    if base.list_wallets().unwrap().is_empty() && base.load_wallet("p2mr-test").is_err() {
        base.create_wallet("p2mr-test", None, None, None, None)
            .unwrap();
    }
    let client = Client::new(
        &format!("{url}/wallet/p2mr-test"),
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

fn tripwire_info(client: &Client) -> serde_json::Value {
    client.call("getp2mrtripwireinfo", &[]).unwrap()
}

/// A wallet of the single address of `descriptor`, starting from the node's tip.
fn new_wallet(client: &Client, descriptor: String) -> Wallet {
    let mut wallet = Wallet::create_single(descriptor)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap();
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

/// Pays `count` outputs of `amount` to the wallet's address from the node, and confirms them.
fn fund(wallet: &mut Wallet, client: &Client, address: &Address, count: usize, amount: Amount) {
    let before = wallet.balance().confirmed;
    for _ in 0..count {
        client
            .send_to_address(address, amount, None, None, None, None, None, None)
            .unwrap();
    }
    mine(client);
    sync(wallet, client);
    assert_eq!(wallet.balance().confirmed, before + amount * count as u64);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Leaf {
    Ecc,
    Pqc,
}

/// Spends `outpoint` of `wallet` back to the node through `leaf`, signing with `sign`, and
/// checks the result with [`p2mr::verify_finalized_psbt_input`].
fn spend(
    wallet: &mut Wallet,
    client: &Client,
    outpoint: OutPoint,
    leaf: Leaf,
    shrincs_sig_size: usize,
    sign: impl FnOnce(&mut bdk_wallet::bitcoin::Psbt) -> Vec<p2mr::P2mrSigned>,
) -> Transaction {
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
    let back = client.get_new_address(None, None).unwrap().assume_checked();
    let mut builder = wallet.build_tx();
    builder
        .add_utxo(outpoint)
        .unwrap()
        .manually_selected_only()
        .drain_to(back.script_pubkey())
        .fee_rate(fee_rate);
    match leaf {
        Leaf::Ecc => builder.p2mr_ecc_spend(),
        Leaf::Pqc => builder.shrincs_signature_size(shrincs_sig_size),
    };
    let mut psbt = builder.finish().unwrap();
    let signed = sign(&mut psbt);
    assert_eq!(signed.len(), 1, "{leaf:?}");
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    let expected = match leaf {
        Leaf::Ecc => MrLeafVersion::Ecc,
        Leaf::Pqc => MrLeafVersion::Pqc,
    };
    assert_eq!(spend.leaf.leaf_version(), expected);
    let fee = psbt.fee().unwrap();
    let tx = psbt.extract_tx().unwrap();
    assert!(fee / tx.weight() >= fee_rate);
    tx
}

/// Has the node accept `tx` in its mempool, broadcasts it and mines it.
fn accept_and_mine(wallet: &mut Wallet, client: &Client, tx: &Transaction, what: &str) -> Txid {
    let accept = client.test_mempool_accept(&[tx]).unwrap();
    assert!(
        accept[0].allowed,
        "{what}: the mempool refused it: {:?}",
        accept[0].reject_reason
    );
    let txid = client.send_raw_transaction(tx).unwrap();
    assert_eq!(txid, tx.compute_txid());
    mine(client);
    sync(wallet, client);
    let block = client
        .get_block(&client.get_best_block_hash().unwrap())
        .unwrap();
    assert!(block.txdata.iter().any(|t| t.compute_txid() == txid));
    assert!(wallet.get_tx(txid).unwrap().chain_position.is_confirmed());
    println!(
        "{what}: {txid}, {} vbytes, mined in {}",
        tx.vsize(),
        block.block_hash()
    );
    txid
}

/// Mines a block of exactly `tx`, bypassing the mempool.
fn generate_block(client: &Client, tx: &Transaction) -> Result<serde_json::Value, String> {
    let coinbase = client.get_new_address(None, None).unwrap().assume_checked();
    client
        .call::<serde_json::Value>(
            "generateblock",
            &[
                serde_json::json!(coinbase.to_string()),
                serde_json::json!([serialize_hex(tx)]),
            ],
        )
        .map_err(|e| e.to_string())
}

fn utxos(wallet: &Wallet) -> Vec<OutPoint> {
    wallet.list_unspent().map(|utxo| utxo.outpoint).collect()
}

#[test]
#[ignore = "needs a fresh regtest node of the P2MR branch, see the module documentation"]
fn secp256k1_hybrid_spends_and_the_tripwire() {
    let client = client();
    let tripwire_key = p521::SecretKey::from_seed(TRIPWIRE_SEED);
    let tripwire_descriptor = format!(
        "mr({{pk_mr(p521({0})),pk_mr(p521({0}))}})",
        tripwire_key.public_key()
    );
    let mut tripwire = new_wallet(&client, tripwire_descriptor);
    let info = tripwire_info(&client);
    assert_eq!(info["active"], true, "P2MR is not active: {info}");
    assert_eq!(
        info["tripped"], false,
        "this test needs a fresh node: {info}"
    );
    let tripwire_address = tripwire.peek_address(KeychainKind::External, 0).address;
    assert_eq!(
        info["address"].as_str().unwrap(),
        tripwire_address.to_string(),
        "start the node with -testp2mrtripwirekey={}",
        tripwire_key.public_key()
    );

    // The keys and the wallet.
    let mut signer = ShrincsSigner::generate(
        &core::array::from_fn(|i| i as u8 ^ 0x7e),
        Structure::unbalanced(8),
        MemoryStateStore::new(),
    )
    .unwrap();
    let p521_key = p521::SecretKey::from_seed(b"bdk_wallet p2mr regtest");
    let secp_key = Keypair::from_seckey_slice(&Secp256k1::new(), &[0x42; 32]).unwrap();
    let descriptor = p2mr::hybrid_secp256k1_and_ecc_descriptor(
        &signer.public_key(),
        &p521_key.public_key(),
        &secp_key.x_only_public_key().0,
    );
    let mut wallet = new_wallet(&client, descriptor);
    let address = wallet.peek_address(KeychainKind::External, 0).address;
    println!("wallet address: {address}");
    fund(&mut wallet, &client, &address, 3, Amount::from_sat(100_000));
    let coins = utxos(&wallet);
    assert_eq!(coins.len(), 3);

    // Two signatures on the stateful path, at most this size.
    let pqc_size = signer.max_next_signature_size(2).unwrap();
    let mut sign_pqc = |psbt: &mut bdk_wallet::bitcoin::Psbt| {
        let signed = p2mr::sign_pqc(psbt, &mut signer, Some(&p521_key), Some(&secp_key)).unwrap();
        assert!(matches!(signed[0].key, MrKey::HybridSecp256k1(..)));
        signed
    };
    let sign_ecc = |psbt: &mut bdk_wallet::bitcoin::Psbt| {
        let signed = p2mr::sign_p521(psbt, &p521_key, Some(&secp_key), &[3; 32]).unwrap();
        assert!(matches!(signed[0].key, MrKey::P521Secp256k1(..)));
        signed
    };

    // A spend through the PQC leaf, key type 0x07.
    let tx = spend(
        &mut wallet,
        &client,
        coins[0],
        Leaf::Pqc,
        pqc_size,
        &mut sign_pqc,
    );
    accept_and_mine(&mut wallet, &client, &tx, "PQC 0x07 spend");
    // A spend through the ECC leaf, 98-byte key.
    let tx = spend(&mut wallet, &client, coins[1], Leaf::Ecc, 0, sign_ecc);
    accept_and_mine(&mut wallet, &client, &tx, "ECC P-521+secp256k1 spend");

    // Trip the Tripwire: pay to its address, and spend that through its ECC leaf.
    fund(
        &mut tripwire,
        &client,
        &tripwire_address,
        1,
        Amount::from_sat(50_000),
    );
    let tripwire_coin = utxos(&tripwire)[0];
    let tripping = spend(
        &mut tripwire,
        &client,
        tripwire_coin,
        Leaf::Ecc,
        0,
        |psbt| p2mr::sign_p521(psbt, &tripwire_key, None, &[0; 32]).unwrap(),
    );
    accept_and_mine(&mut tripwire, &client, &tripping, "Tripwire spend");
    let info = tripwire_info(&client);
    assert_eq!(info["tripped"], true, "{info}");
    println!("Tripwire tripped at height {}", info["height"]);

    // The ECC leaf is now disabled, in the mempool and in blocks, though the signature is valid.
    let tx = spend(&mut wallet, &client, coins[2], Leaf::Ecc, 0, sign_ecc);
    let accept = client.test_mempool_accept(&[&tx]).unwrap();
    assert!(!accept[0].allowed);
    println!(
        "ECC P-521+secp256k1 spend {} after the Tripwire, mempool: {:?}",
        tx.compute_txid(),
        accept[0].reject_reason
    );
    let tip = client.get_best_block_hash().unwrap();
    let error = generate_block(&client, &tx).expect_err("a block with an ECC spend is invalid");
    println!("  in a block: {error}");
    assert_eq!(client.get_best_block_hash().unwrap(), tip);

    // The PQC leaf still spends the same coin.
    let tx = spend(
        &mut wallet,
        &client,
        coins[2],
        Leaf::Pqc,
        pqc_size,
        &mut sign_pqc,
    );
    accept_and_mine(
        &mut wallet,
        &client,
        &tx,
        "PQC 0x07 spend after the Tripwire",
    );
    assert_eq!(wallet.balance().total(), Amount::ZERO);
}
