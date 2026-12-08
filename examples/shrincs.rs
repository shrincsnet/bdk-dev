//! Receive to, and spend from, taproot outputs with a SHRINCS post-quantum spending path.
//!
//! The example runs offline against a fake funded wallet:
//!
//! ```sh
//! cargo run --release --example shrincs
//! ```
//!
//! SHRINCS and tapscript leaf version `0xc2` are draft proposals which no network enforces.
//! See the `bdk_wallet::shrincs` module documentation before doing anything else with this.

#![allow(clippy::print_stdout)]

use std::str::FromStr;

use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network};
use bdk_wallet::shrincs::{self, FileStateStore, ShrincsSigner, StateStore, Structure};
use bdk_wallet::test_utils::receive_output_in_latest_block;
use bdk_wallet::{KeychainKind, Wallet};

const TPRV: &str = "tprv8ZgxMBicQKsPdy6LMhUtFHAgpocR8GC6QmwMSFpZs7h6Eziw3SpThFfczTDh5rW2krkqffa11UpX3XkeTTB2FvzZKWXqPY54Y6Rq4AQ5R8L";

fn main() -> anyhow::Result<()> {
    let secp = Secp256k1::new();
    let master = Xpriv::from_str(TPRV)?;

    // 1. Generate a SHRINCS key.
    //
    // The seed is derived from the wallet's master key, so the key can be regenerated from the
    // wallet backup. Its signing state cannot: the state lives in `state_dir`, which must never be
    // backed up, restored or copied. An unbalanced tree of depth 16 gives 17 compact signatures,
    // the first of 548 bytes and each later one 16 bytes larger, before falling back to stateless
    // signatures of 5777 bytes.
    let seed = shrincs::seed_from_xprv(&secp, &master, &DerivationPath::from_str("m/360'/1'/0'")?)?;
    let state_dir = tempfile::tempdir()?;
    let store = FileStateStore::open(state_dir.path())?;
    let mut signer = ShrincsSigner::generate(&seed, Structure::unbalanced(16), store)?;
    let shrincs_key = signer.public_key();
    println!("SHRINCS public key: {shrincs_key}");

    // 2. Create a wallet whose outputs can be spent by key path as usual, or with the SHRINCS key
    //    alone through a leaf of version 0xc2.
    let external = shrincs::fallback_descriptor(format!("{TPRV}/86'/1'/0'/0/*"), &shrincs_key);
    let internal = shrincs::fallback_descriptor(format!("{TPRV}/86'/1'/0'/1/*"), &shrincs_key);
    let mut wallet = Wallet::create(external, internal)
        .network(Network::Regtest)
        .create_wallet_no_persist()?;
    println!(
        "descriptor: {}",
        wallet.public_descriptor(KeychainKind::External)
    );
    println!(
        "address:    {}",
        wallet.peek_address(KeychainKind::External, 0)
    );

    // 3. Receive some coins (faked here).
    bdk_wallet::test_utils::insert_checkpoint(
        &mut wallet,
        bdk_wallet::chain::BlockId {
            height: 1_000,
            hash: bdk_wallet::bitcoin::hashes::Hash::all_zeros(),
        },
    );
    for _ in 0..2 {
        receive_output_in_latest_block(&mut wallet, Amount::from_sat(100_000));
    }
    println!("balance:    {}", wallet.balance().total());

    // 4. Build a transaction, telling the wallet how large the signatures of the two inputs will be
    //    so that it pays the right fee.
    let fee_rate = FeeRate::from_sat_per_vb(2).expect("valid fee rate");
    let recipient = wallet
        .peek_address(KeychainKind::External, 5)
        .script_pubkey();
    let signature_size = signer.max_next_signature_size(2)?;
    let mut builder = wallet.build_tx();
    builder
        .drain_wallet()
        .drain_to(recipient)
        .fee_rate(fee_rate)
        .shrincs_signature_size(signature_size);
    let mut psbt = builder.finish()?;

    // 5. Sign with SHRINCS. Each signature consumes a state counter, which the store records before
    //    the signature is made.
    for signed in signer.sign_psbt(&mut psbt, &secp)? {
        println!(
            "input {}: {} byte signature, {:?}",
            signed.input_index, signed.size, signed.kind
        );
    }
    println!(
        "state:      {:?}",
        signer.store().expect("stateful").state(&shrincs_key)?
    );

    // 6. Finalize, and check the spend against the draft rules.
    assert!(wallet.finalize_psbt(&mut psbt)?, "every input is signed");
    for index in 0..psbt.inputs.len() {
        shrincs::verify_finalized_psbt_input(&secp, &psbt, index)?;
    }
    let fee = psbt.fee()?;
    let tx = psbt.extract_tx()?;
    println!(
        "transaction: {} vbytes, fee {} ({} sat/kwu)",
        tx.vsize(),
        fee,
        (fee / tx.weight()).to_sat_per_kwu()
    );

    // 7. A signer without state, for example after restoring the wallet from its seed, still signs:
    //    with the stateless fallback.
    let (secret_key, _) = shrincs::scheme::keygen(&seed, Structure::unbalanced(16))?;
    let restored = ShrincsSigner::stateless(secret_key);
    println!(
        "after a restore, signatures are {} bytes",
        restored.next_signature_sizes(1)?[0]
    );
    Ok(())
}
