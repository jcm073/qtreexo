use blockchain::adapters::bft_driver::{BftDriverConfig, spawn_bft_driver};
use blockchain::adapters::keystore::EncryptedKeystore;
use blockchain::adapters::node_actor::{NodeConfig, NodeMode, spawn_node_actor};
use blockchain::adapters::p2p_network::{P2pConfig, spawn_p2p};
use blockchain::adapters::rest_api::{RpcState, spawn_rpc_server};
use blockchain::domain::crypto::{MlDsaPublicKey, MlDsaSecretSeed, PqKemSecretKey};
use blockchain::domain::model::CommitteeConfig;
use clap::{Parser, Subcommand, ValueEnum};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CliMode {
    Bridge,
    Validator,
}

impl From<CliMode> for NodeMode {
    fn from(m: CliMode) -> Self {
        match m {
            CliMode::Bridge => NodeMode::Bridge,
            CliMode::Validator => NodeMode::Validator,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "blockchain",
    version = "0.2.0",
    author = "Qtreexo",
    about = "Qtreexo — High-Performance Post-Quantum UTXO Sovereign L2 (Hexagonal + Utreexo + BFT + ML-DSA-65 + ML-KEM-768)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a post-quantum ML-DSA-65 keypair (optionally encrypted to wallet.key with Argon2id)
    Keygen {
        /// Also generate an ML-KEM-768 key encapsulation pair
        #[arg(long, default_value_t = false)]
        kem: bool,
        /// Save encrypted keystore file (Argon2id + ChaCha20-Poly1305) instead of printing plaintext seed
        #[arg(long)]
        out: Option<PathBuf>,
        /// Password used to encrypt `--out` keystore file
        #[arg(long)]
        password: Option<String>,
    },
    /// Start the node in `--mode bridge` or `--mode validator` (100% stateless Utreexo Stump)
    Start {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        #[arg(long, value_enum, default_value_t = CliMode::Bridge)]
        mode: CliMode,
        /// Committee member ML-DSA-65 public keys (hex); specify 4+ for BFT quorum or 1 for local dev
        #[arg(long)]
        committee_pk: Vec<String>,
        /// Optional libp2p listen multiaddr (e.g. /ip4/0.0.0.0/tcp/9000)
        #[arg(long)]
        p2p_listen: Option<String>,
        /// Optional bootstrap peer multiaddr(s) to dial
        #[arg(long)]
        bootstrap_peer: Vec<String>,
        /// Optional path to persist libp2p Ed25519 identity keypair for a stable PeerId
        #[arg(long)]
        p2p_key: Option<PathBuf>,
        /// Optional HTTP/JSON RPC listen address (e.g. 127.0.0.1:8080)
        #[arg(long)]
        rpc_listen: Option<SocketAddr>,
        /// Participate in live distributed BFT consensus as this 0-based committee validator index
        #[arg(long)]
        validator_index: Option<u16>,
        /// Encrypted keystore (`wallet.key`) for BFT validator signing
        #[arg(long)]
        validator_wallet: Option<PathBuf>,
        /// Password to unlock `--validator-wallet`
        #[arg(long)]
        validator_password: Option<String>,
        /// Plaintext 32-byte ML-DSA-65 seed (hex, dev/testing only) for BFT validator signing
        #[arg(long)]
        validator_sk: Option<String>,
        /// Proposal delay (ms) when this validator is round proposer
        #[arg(long, default_value_t = 2000)]
        block_interval_ms: u64,
        /// Base BFT step timeout (ms) before view-change
        #[arg(long, default_value_t = 3000)]
        bft_timeout_ms: u64,
        /// Optional coinbase recipient PK hash (hex) when proposing blocks
        #[arg(long)]
        reward_to: Option<String>,
    },
    /// Query balance and UTXOs for an address (Bridge DB)
    Balance {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        #[arg(short, long)]
        address: String,
    },
    /// Build, sign (ML-DSA-65), and optionally mine a payment transaction
    Send {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        /// Encrypted wallet keystore file (`wallet.key`)
        #[arg(long)]
        wallet: Option<PathBuf>,
        /// Password to unlock `--wallet`
        #[arg(long)]
        password: Option<String>,
        /// Plaintext 32-byte ML-DSA-65 seed (hex, dev/testing only; prefer `--wallet`)
        #[arg(long)]
        sk: Option<String>,
        /// Recipient 32-byte PK hash (hex)
        #[arg(long)]
        to: String,
        /// Amount in satoshis
        #[arg(long)]
        amount: u64,
        /// Fee in satoshis
        #[arg(long, default_value_t = 100)]
        fee: u64,
        /// Immediately mine a block including this transaction
        #[arg(long, default_value_t = false)]
        mine_now: bool,
        /// Optional validator wallet(s) or dev seed(s) to sign block votes
        #[arg(long)]
        voter_sk: Vec<String>,
        /// Optional coinbase recipient PK hash (hex) when mining
        #[arg(long)]
        reward_to: Option<String>,
    },
    /// Mine a valid block in Bridge mode (with optional BFT committee votes and coinbase payout)
    Mine {
        #[arg(short, long, default_value = "./pql2_db")]
        db_path: PathBuf,
        /// Optional 32-byte recipient PK hash (hex) to receive block subsidy + fees
        #[arg(short, long)]
        reward_to: Option<String>,
        /// Optional validator seed(s) (hex) signing block votes (indexed 0..k)
        #[arg(long)]
        voter_sk: Vec<String>,
        /// Optional encrypted validator keystore file (for single-dev local voting)
        #[arg(long)]
        voter_wallet: Option<PathBuf>,
        /// Password to unlock `--voter-wallet`
        #[arg(long)]
        voter_password: Option<String>,
    },
}

fn parse_hash32(hex_str: &str, label: &str) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    let bytes = hex::decode(hex_str)?;
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be a 32-byte hex string").into())
}

fn load_ml_dsa_seed(
    wallet: Option<PathBuf>,
    password: Option<String>,
    sk: Option<String>,
) -> Result<Option<MlDsaSecretSeed>, Box<dyn std::error::Error>> {
    if let Some(wallet_path) = wallet {
        let pwd = password.ok_or("password is required to unlock wallet keystore")?;
        let ks = EncryptedKeystore::load_from_file(wallet_path)?;
        Ok(Some(ks.open(&pwd)?.0))
    } else if let Some(sk_hex) = sk {
        Ok(Some(MlDsaSecretSeed::from_bytes(&hex::decode(sk_hex)?)?))
    } else {
        Ok(None)
    }
}

fn build_committee_from_pks(
    pks: &[MlDsaPublicKey],
) -> Result<Option<CommitteeConfig>, Box<dyn std::error::Error>> {
    match pks.len() {
        0 => Ok(None),
        1 => Ok(Some(CommitteeConfig::single_dev(pks[0].clone()))),
        _ => Ok(Some(CommitteeConfig::bft(pks.to_vec())?)),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { kem, out, password } => {
            let (dsa_seed, dsa_pk) = MlDsaSecretSeed::generate()?;
            let kem_pair = if kem {
                Some(PqKemSecretKey::generate()?)
            } else {
                None
            };

            println!("ML-DSA-65 Public Key (hex): {}", hex::encode(dsa_pk.as_bytes()));
            println!(
                "Recipient PK Hash (hex): {}",
                hex::encode(dsa_pk.to_pubkey_hash())
            );
            if let Some((_, ref ek)) = kem_pair {
                println!("ML-KEM-768 Public Key (hex): {}", hex::encode(&ek.0));
            }

            if let Some(path) = out {
                let pwd = password.ok_or("--password is required when using --out")?;
                let ks = EncryptedKeystore::seal(
                    &dsa_seed,
                    kem_pair.as_ref().map(|(dk, _)| dk),
                    &pwd,
                )?;
                ks.save_to_file(&path)?;
                println!(
                    "Encrypted keystore saved to {} (Argon2id 64MiB + ChaCha20-Poly1305).",
                    path.display()
                );
            } else {
                println!(
                    "ML-DSA-65 Secret Seed (hex): {}",
                    hex::encode(dsa_seed.as_bytes())
                );
                if let Some((ref dk, _)) = kem_pair {
                    println!(
                        "ML-KEM-768 Secret Seed (hex): {}",
                        hex::encode(dk.as_bytes())
                    );
                }
            }
        }
        Commands::Start {
            db_path,
            mode,
            committee_pk,
            p2p_listen,
            bootstrap_peer,
            p2p_key,
            rpc_listen,
            validator_index,
            validator_wallet,
            validator_password,
            validator_sk,
            block_interval_ms,
            bft_timeout_ms,
            reward_to,
        } => {
            let mut pks = Vec::with_capacity(committee_pk.len());
            for pk_hex in committee_pk {
                pks.push(MlDsaPublicKey::from_bytes(&hex::decode(pk_hex)?)?);
            }

            let mut cfg = match NodeMode::from(mode) {
                NodeMode::Bridge => NodeConfig::bridge(db_path),
                NodeMode::Validator => NodeConfig::validator(db_path),
            };
            let committee_cfg = build_committee_from_pks(&pks)?;
            cfg.committee = committee_cfg.clone();

            let handle = spawn_node_actor(cfg)?;
            let status = handle.status().await?;
            println!(
                "Node initialized ({:?}) at height {}. Tip: {}",
                status.mode, status.height, status.tip_hash
            );
            println!(
                "UTXO index count: {} | Committee: {} (quorum {})",
                status.utxo_count, status.committee_size, status.committee_quorum
            );

            let kem_pair = Arc::new(PqKemSecretKey::generate()?);

            let mut p2p_handle = None;
            if let Some(listen_str) = p2p_listen {
                let listen_addr = listen_str.parse()?;
                let bootstrap_peers = bootstrap_peer
                    .iter()
                    .map(|s| s.parse())
                    .collect::<Result<Vec<_>, _>>()?;
                let mut p2p = spawn_p2p(
                    P2pConfig {
                        listen_addr,
                        bootstrap_peers,
                        kem_secret: Some(Arc::new(kem_pair.0.clone())),
                        identity_path: p2p_key,
                    },
                    handle.clone(),
                )?;
                if let Some(bound) = p2p.wait_for_listen_addr().await {
                    println!("P2P listening on {} (PeerId: {})", bound, p2p.peer_id);
                }
                p2p_handle = Some(p2p);
            }

            let mut bft_handle = None;
            if let Some(val_idx) = validator_index {
                let p2p = p2p_handle
                    .as_ref()
                    .ok_or("--p2p-listen is required when --validator-index is set")?;
                let committee = committee_cfg
                    .ok_or("--committee-pk is required when --validator-index is set")?;
                let seed = load_ml_dsa_seed(validator_wallet, validator_password, validator_sk)?
                    .ok_or("provide --validator-wallet + --validator-password or --validator-sk")?;
                let mut bft_cfg = BftDriverConfig::new(committee, Some((val_idx, seed)));
                bft_cfg.propose_interval_ms = block_interval_ms;
                bft_cfg.base_timeout_ms = bft_timeout_ms;
                bft_cfg.reward_to = match reward_to {
                    Some(r) => Some(parse_hash32(&r, "reward_to")?),
                    None => None,
                };
                bft_handle = Some(spawn_bft_driver(bft_cfg, handle.clone(), p2p.clone()).await?);
                println!(
                    "Live BFT driver active as validator #{} (propose {}ms, timeout {}ms).",
                    val_idx, block_interval_ms, bft_timeout_ms
                );
            }

            let mut rpc_handle = None;
            if let Some(rpc_addr) = rpc_listen {
                println!("ML-KEM-768 RPC pubkey: {}", hex::encode(&kem_pair.1.0));
                let rpc = spawn_rpc_server(
                    rpc_addr,
                    RpcState {
                        handle: handle.clone(),
                        kem_keypair: Some(kem_pair.clone()),
                    },
                )
                .await?;
                println!("HTTP/JSON RPC listening on http://{}", rpc.local_addr);
                rpc_handle = Some(rpc);
            }

            if p2p_handle.is_some() || rpc_handle.is_some() {
                println!("Node running. Press Ctrl+C to shut down gracefully.");
                tokio::signal::ctrl_c().await?;
                if let Some(bft) = bft_handle {
                    bft.shutdown();
                }
                if let Some(rpc) = rpc_handle {
                    rpc.shutdown();
                }
                if let Some(p2p) = p2p_handle {
                    p2p.shutdown();
                }
            }
            handle.shutdown().await;
        }
        Commands::Balance { db_path, address } => {
            let pk_hash = parse_hash32(&address, "address")?;
            let handle = spawn_node_actor(NodeConfig::bridge(db_path))?;
            let info = handle.get_balance(pk_hash).await?;
            println!("Address: {}", info.address);
            println!("Balance: {} sats ({} UTXOs)", info.balance, info.utxos.len());
            for (op, entry) in &info.utxos {
                println!(
                    "  - {}:{} => {} sats (height {})",
                    hex::encode(op.txid),
                    op.vout,
                    entry.value,
                    entry.height
                );
            }
            handle.shutdown().await;
        }
        Commands::Send {
            db_path,
            wallet,
            password,
            sk,
            to,
            amount,
            fee,
            mine_now,
            voter_sk,
            reward_to,
        } => {
            let sender_seed = load_ml_dsa_seed(wallet, password, sk)?
                .ok_or("provide either --wallet <file> --password <pwd> or --sk <hex>")?;

            let recipient = parse_hash32(&to, "to")?;
            let mut voters = Vec::new();
            let mut voter_pks = Vec::new();
            for (i, hex_sk) in voter_sk.iter().enumerate() {
                let s = MlDsaSecretSeed::from_bytes(&hex::decode(hex_sk)?)?;
                voter_pks.push(s.public_key());
                voters.push((i as u16, s));
            }

            let mut cfg = NodeConfig::bridge(db_path);
            if !voter_pks.is_empty() {
                cfg.committee = build_committee_from_pks(&voter_pks)?;
            }

            let handle = spawn_node_actor(cfg)?;
            let tx = handle
                .build_and_submit_payment(sender_seed, recipient, amount, fee)
                .await?;
            println!("Signed & submitted tx: {}", hex::encode(tx.txid()?));

            if mine_now {
                let reward = match reward_to {
                    Some(r) => Some(parse_hash32(&r, "reward_to")?),
                    None => None,
                };
                let pkg = handle
                    .produce_block(reward, vec![], voters, [0u8; 32], 1000)
                    .await?;
                println!(
                    "Mined block {}! Hash: {}",
                    pkg.block.header.height,
                    hex::encode(pkg.block.hash())
                );
            }
            handle.shutdown().await;
        }
        Commands::Mine {
            db_path,
            reward_to,
            voter_sk,
            voter_wallet,
            voter_password,
        } => {
            let mut voters = Vec::new();
            let mut voter_pks = Vec::new();
            if let Some(wallet_path) = voter_wallet {
                let pwd = voter_password.ok_or("--voter-password required for --voter-wallet")?;
                let seed = EncryptedKeystore::load_from_file(wallet_path)?.open(&pwd)?.0;
                voter_pks.push(seed.public_key());
                voters.push((0u16, seed));
            }
            for (i, hex_sk) in voter_sk.iter().enumerate() {
                let seed = MlDsaSecretSeed::from_bytes(&hex::decode(hex_sk)?)?;
                voter_pks.push(seed.public_key());
                voters.push((i as u16, seed));
            }

            let mut cfg = NodeConfig::bridge(db_path);
            if !voter_pks.is_empty() {
                cfg.committee = build_committee_from_pks(&voter_pks)?;
            }

            let reward = match reward_to {
                Some(r) => Some(parse_hash32(&r, "reward_to")?),
                None => None,
            };

            let handle = spawn_node_actor(cfg)?;
            let pkg = handle
                .produce_block(reward, vec![], voters, [0u8; 32], 1000)
                .await?;
            println!(
                "Successfully mined and applied block {}! Hash: {}",
                pkg.block.header.height,
                hex::encode(pkg.block.hash())
            );
            handle.shutdown().await;
        }
    }

    Ok(())
}
