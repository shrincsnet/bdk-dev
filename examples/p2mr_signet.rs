//! Receive to, and spend from, a Pay-to-Merkle-Root output on a signet that enforces P2MR with
//! SHRINCS and P-521 (see the `p2mr` module), through an Electrum server.
//!
//! ```sh
//! export ELECTRUM_URL=tcp://host:50001
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet init
//! # ... pay the printed address ...
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet status
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet spend --leaf ecc <ADDRESS> <SATS>
//! cargo run --release --example p2mr_signet -- --dir ./p2mr-signet spend --leaf pqc <ADDRESS> <SATS>
//! ```
//!
//! `init` makes a SHRINCS key and a P-521 key and prints the one address of the wallet. By
//! default the address has two leaves, `pk_mr(shrincs(S))` and `pk_mr(p521(P))`; with `--hybrid`
//! the first one is `pk_mr(hybrid(S,P))`, which takes a signature of each key.
//!
//! With `--secp256k1`, `init` makes a secp256k1 key too, and every leaf with a P-521 key gets it
//! as well: the ECC leaf is `pk_mr(p521(P,X))`, a hybrid key of the ECC leaf version which takes
//! a BIP 340 signature and a P-521 signature, and with `--hybrid` the PQC leaf is
//! `pk_mr(hybrid(S,P,X))`, which takes a signature of each of the three keys.
//!
//! `spend --leaf ecc` signs through the leaf of the ECC leaf version, with the P-521 key (and the
//! secp256k1 key, if there is one). `spend --leaf pqc` signs through the leaf of the PQC leaf
//! version: with the SHRINCS key, and with the other keys too if the wallet is a hybrid one. The
//! change returns to the same address.
//!
//! `<dir>` holds the seeds of the keys and the SHRINCS signing state. Never copy or restore it.

#![allow(clippy::print_stdout)]

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, bail, ensure};
use bdk_electrum::{BdkElectrumClient, electrum_client};
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::secp256k1::rand::{RngCore, thread_rng};
use bdk_wallet::bitcoin::secp256k1::{Keypair, Secp256k1};
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network};
use bdk_wallet::p2mr::{self, MrLeafVersion, p521};
use bdk_wallet::shrincs::{self, FileStateStore, ShrincsSigner, Structure};
use bdk_wallet::{KeychainKind, Wallet};
use clap::{Parser, Subcommand, ValueEnum};

/// The number of compact (stateful) signatures of the key is one more than this depth.
const TREE_DEPTH: u8 = 16;

#[derive(Parser)]
struct Args {
    /// Directory holding the seeds of the keys and the SHRINCS signing state.
    #[clap(long, env = "P2MR_DIR")]
    dir: PathBuf,
    /// Bitcoin network.
    #[clap(long, env = "BITCOIN_NETWORK", default_value = "signet")]
    network: Network,
    /// Electrum server URL.
    #[clap(long, env = "ELECTRUM_URL")]
    electrum: String,
    #[clap(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Leaf {
    /// The leaf of the ECC leaf version: a P-521 signature, or a P-521 and secp256k1 one.
    Ecc,
    /// The leaf of the PQC leaf version: a SHRINCS signature, or a hybrid one.
    Pqc,
}

#[derive(Subcommand)]
enum Command {
    /// Generate the keys, and print the receive address.
    Init {
        /// Make the PQC leaf a hybrid one, which takes a SHRINCS and a P-521 signature.
        #[clap(long)]
        hybrid: bool,
        /// Add a secp256k1 key to every key with a P-521 key: the ECC leaf takes a BIP 340
        /// signature too, and so does the PQC leaf if it is a hybrid one.
        #[clap(long)]
        secp256k1: bool,
    },
    /// Sync, and print the address, balance and coins.
    Status,
    /// Send SATS to ADDRESS, signing through the chosen leaf, and broadcast.
    Spend {
        #[clap(long, value_enum)]
        leaf: Leaf,
        address: String,
        sats: u64,
        /// Fee rate in sat/vB.
        #[clap(long, default_value = "2")]
        fee_rate: u64,
    },
}

/// What `init` writes to `<dir>/wallet`.
struct Stored {
    shrincs_seed: [u8; 48],
    p521_seed: [u8; 32],
    hybrid: bool,
    /// The secret key of the secp256k1 key, if the wallet has one.
    secp256k1_secret: Option<[u8; 32]>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(s: &str) -> anyhow::Result<[u8; N]> {
    ensure!(s.len() == 2 * N, "wrong length in wallet file");
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

impl Stored {
    fn path(dir: &Path) -> PathBuf {
        dir.join("wallet")
    }

    fn load(dir: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(Self::path(dir))
            .context("no wallet in this directory: run `init` first")?;
        let mut lines = text.lines();
        let mut next = || lines.next().context("truncated wallet file");
        Ok(Self {
            shrincs_seed: unhex(next()?)?,
            p521_seed: unhex(next()?)?,
            hybrid: next()? == "hybrid",
            // Absent from the files of wallets without a secp256k1 key.
            secp256k1_secret: lines.next().map(unhex).transpose()?,
        })
    }

    fn save(&self, dir: &Path) -> anyhow::Result<()> {
        use std::io::Write as _;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(Self::path(dir))?;
        writeln!(
            file,
            "{}\n{}\n{}",
            hex(&self.shrincs_seed),
            hex(&self.p521_seed),
            if self.hybrid { "hybrid" } else { "plain" }
        )?;
        if let Some(secret) = &self.secp256k1_secret {
            writeln!(file, "{}", hex(secret))?;
        }
        Ok(())
    }

    fn p521_key(&self) -> p521::SecretKey {
        p521::SecretKey::from_seed(&self.p521_seed)
    }

    fn secp256k1_key(&self) -> anyhow::Result<Option<Keypair>> {
        self.secp256k1_secret
            .map(|secret| Ok(Keypair::from_seckey_slice(&Secp256k1::new(), &secret)?))
            .transpose()
    }

    fn descriptor(&self, shrincs: &shrincs::PublicKey) -> anyhow::Result<String> {
        let p521 = self.p521_key().public_key();
        let secp256k1 = self.secp256k1_key()?.map(|key| key.x_only_public_key().0);
        Ok(match (self.hybrid, secp256k1) {
            (false, None) => p2mr::pqc_and_ecc_descriptor(shrincs, &p521),
            (true, None) => p2mr::hybrid_and_ecc_descriptor(shrincs, &p521),
            (false, Some(secp256k1)) => {
                p2mr::pqc_and_ecc_secp256k1_descriptor(shrincs, &p521, &secp256k1)
            }
            (true, Some(secp256k1)) => {
                p2mr::hybrid_secp256k1_and_ecc_descriptor(shrincs, &p521, &secp256k1)
            }
        })
    }
}

fn open_wallet(
    stored: &Stored,
    shrincs: &shrincs::PublicKey,
    network: Network,
) -> anyhow::Result<Wallet> {
    Ok(Wallet::create_single(stored.descriptor(shrincs)?)
        .network(network)
        .create_wallet_no_persist()?)
}

fn print_status(wallet: &Wallet) {
    println!(
        "descriptor: {}",
        wallet.public_descriptor(KeychainKind::External)
    );
    println!(
        "address:    {}",
        wallet.peek_address(KeychainKind::External, 0).address
    );
    let balance = wallet.balance();
    println!(
        "balance:    {} confirmed, {} pending",
        balance.confirmed,
        balance.trusted_pending + balance.untrusted_pending
    );
    for utxo in wallet.list_unspent() {
        println!("  {} {}", utxo.outpoint, utxo.txout.value);
    }
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let state_dir = args.dir.join("shrincs-state");

    if let Command::Init { hybrid, secp256k1 } = args.command {
        fs::create_dir_all(&args.dir)?;
        ensure!(
            !Stored::path(&args.dir).exists(),
            "this directory already holds a wallet"
        );
        let mut stored = Stored {
            shrincs_seed: [0; 48],
            p521_seed: [0; 32],
            hybrid,
            secp256k1_secret: None,
        };
        thread_rng().fill_bytes(&mut stored.shrincs_seed);
        thread_rng().fill_bytes(&mut stored.p521_seed);
        if secp256k1 {
            let (secret, _) = Secp256k1::new().generate_keypair(&mut thread_rng());
            stored.secp256k1_secret = Some(secret.secret_bytes());
        }
        stored.save(&args.dir)?;
        // Registering the key is what entitles it to compact, stateful signatures. It happens
        // exactly once, here, when the key is generated.
        let signer = ShrincsSigner::generate(
            &stored.shrincs_seed,
            Structure::unbalanced(TREE_DEPTH),
            FileStateStore::open(&state_dir)?,
        )?;
        print_status(&open_wallet(&stored, &signer.public_key(), args.network)?);
        return Ok(());
    }

    let stored = Stored::load(&args.dir)?;
    let (secret_key, shrincs_key) =
        shrincs::scheme::keygen(&stored.shrincs_seed, Structure::unbalanced(TREE_DEPTH))?;
    let mut wallet = open_wallet(&stored, &shrincs_key, args.network)?;

    let client = BdkElectrumClient::new(electrum_client::Client::new(&args.electrum)?);
    let update = client.full_scan(wallet.start_full_scan(), 1, 1, false)?;
    wallet.apply_update(update)?;

    match args.command {
        Command::Init { .. } => unreachable!("handled above"),
        Command::Status => print_status(&wallet),
        Command::Spend {
            leaf,
            address,
            sats,
            fee_rate,
        } => {
            let address = Address::from_str(&address)?.require_network(args.network)?;
            let fee_rate = FeeRate::from_sat_per_vb(fee_rate).context("fee rate too high")?;
            let mut signer = ShrincsSigner::new(secret_key, FileStateStore::open(&state_dir)?);
            let p521_key = stored.p521_key();
            let secp256k1_key = stored.secp256k1_key()?;

            let inputs = wallet_inputs_upper_bound(&wallet);
            let mut builder = wallet.build_tx();
            builder
                .add_recipient(address.script_pubkey(), Amount::from_sat(sats))
                .fee_rate(fee_rate);
            match leaf {
                // Tell the wallet which witness to budget the fee for.
                Leaf::Ecc => builder.p2mr_ecc_spend(),
                Leaf::Pqc => {
                    builder.shrincs_signature_size(signer.max_next_signature_size(inputs)?)
                }
            };
            let mut psbt = builder.finish()?;

            let signed = match leaf {
                Leaf::Ecc => {
                    p2mr::sign_p521(&mut psbt, &p521_key, secp256k1_key.as_ref(), &random_aux())?
                }
                Leaf::Pqc => p2mr::sign_pqc(
                    &mut psbt,
                    &mut signer,
                    stored.hybrid.then_some(&p521_key),
                    secp256k1_key.as_ref().filter(|_| stored.hybrid),
                )?,
            };
            ensure!(!signed.is_empty(), "no leaf of the inputs has these keys");
            for signature in &signed {
                println!(
                    "input {}: signed for {} ({} bytes{})",
                    signature.input_index,
                    signature.key,
                    signature.size,
                    match signature.shrincs {
                        Some(kind) => format!(", SHRINCS {kind:?}"),
                        None => String::new(),
                    }
                );
            }
            if !wallet.finalize_psbt(&mut psbt)? {
                bail!("the transaction could not be finalized");
            }
            // Check the spend against the rules of the node before it leaves.
            for index in 0..psbt.inputs.len() {
                let spend = p2mr::verify_finalized_psbt_input(&psbt, index)?;
                let expected = match leaf {
                    Leaf::Ecc => MrLeafVersion::Ecc,
                    Leaf::Pqc => MrLeafVersion::Pqc,
                };
                ensure!(
                    spend.leaf.leaf_version() == expected,
                    "spent through the wrong leaf"
                );
            }
            let fee = psbt.fee()?;
            let tx = psbt.extract_tx()?;
            println!(
                "{} vbytes, fee {} ({:.2} sat/vB)",
                tx.vsize(),
                fee,
                fee.to_sat() as f64 / tx.vsize() as f64
            );
            fs::write(args.dir.join("last-spend.hex"), serialize_hex(&tx))?;
            let txid = client.transaction_broadcast(&tx)?;
            println!("broadcast {txid}");
        }
    }
    Ok(())
}

/// An upper bound on the number of inputs the next transaction can have: every coin.
fn wallet_inputs_upper_bound(wallet: &Wallet) -> usize {
    wallet.list_unspent().count().max(1)
}

fn random_aux() -> [u8; 32] {
    let mut aux = [0u8; 32];
    thread_rng().fill_bytes(&mut aux);
    aux
}
