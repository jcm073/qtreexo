//! R6b: Peg-Out burn proofs linked to an authorized L1 anchor (COMMITTEE_ROTATION.md §15.13).

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    routing::get,
};
use bitcoin::Txid;
use bitcoin::hashes::Hash;
use blockchain::adapters::bitcoin_taproot::{TaprootKeypair, build_anchor_op_return};
use blockchain::adapters::checkpoint_file::{ReleaseFile, checkpoints_to_json};
use blockchain::adapters::genesis_file::genesis_to_json;
use blockchain::adapters::l1_settlement::StaticL1Settlement;
use blockchain::adapters::node_actor::{NodeConfig, NodeError, NodeHandle, spawn_node_actor};
use blockchain::adapters::rest_api::{RpcState, spawn_rpc_server};
use blockchain::domain::anchor::{
    AnchorIndex, AnchorRecord, AnchorSource, AnchoringAmendment, AnchoringParams, RecoveryParams,
    SignerPolicy, verify_anchor_target,
};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::genesis::Genesis;
use blockchain::domain::l1::{
    AnchorLink, L2AnchorCommitment, MAX_ANCHOR_LINK_HEADERS, PegOutBurnProof,
};
use blockchain::domain::model::{BlockPackage, CommitteeMember};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHAIN: u32 = 0x5154_5354;

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let id = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("qtreexo_r6b_{name}_{}_{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A network: genesis (committee with PeerIds, anchor key) plus the committee seeds.
struct Net {
    genesis: Genesis,
    seeds: Vec<MlDsaSecretSeed>,
}

fn net(anchored: bool) -> Net {
    let seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().unwrap().0)
        .collect();
    let anchor_key = anchor_keypair();
    let genesis = Genesis {
        chain_id: CHAIN,
        btc_network: "regtest".into(),
        timestamp: 1_766_000_000,
        committee: seeds
            .iter()
            .map(|s| CommitteeMember {
                ml_dsa_pk: s.public_key(),
                p2p_peer_id: libp2p::identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
                    .to_bytes(),
            })
            .collect(),
        vaults: Vec::new(),
        rotation: Default::default(),
        vault_rotation: Default::default(),
        anchoring: if anchored {
            AnchoringParams {
                signers: Some(SignerPolicy::new(
                    vec![anchor_key.x_only_public_key().unwrap().serialize()],
                    1,
                )),
                max_gap_blocks: 64,
                recovery: Some(RecoveryParams {
                    keys: vec![
                        TaprootKeypair::generate()
                            .unwrap()
                            .x_only_public_key()
                            .unwrap()
                            .serialize(),
                    ],
                    threshold: 1,
                    max_revoke_l1_blocks: 144,
                }),
            }
        } else {
            AnchoringParams::default()
        },
    };
    Net { genesis, seeds }
}

/// Bridge of `n`: block 1 pays `owner`, block 2 burns 10 000 sats of it, then empty blocks
/// up to `blocks`. Returns the node, the burn txid and every package.
async fn burn_chain(
    n: &Net,
    dir: &TempDir,
    name: &str,
    blocks: u64,
    l1: Arc<StaticL1Settlement>,
) -> (NodeHandle, [u8; 32], Vec<BlockPackage>) {
    let mut cfg = NodeConfig::bridge(dir.0.join(format!("{name}.redb"))).with_chain_id(CHAIN);
    cfg.committee = Some(n.genesis.committee_config().unwrap());
    cfg.anchoring = n.genesis.anchoring.clone().into();
    cfg.l1_settlement = l1;
    let node = spawn_node_actor(cfg).unwrap();
    let voters: Vec<(u16, MlDsaSecretSeed)> = n
        .seeds
        .iter()
        .take(3)
        .cloned()
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();
    let owner = MlDsaSecretSeed::generate().unwrap().0;
    let mut pkgs = vec![
        node.produce_block(
            Some(owner.public_key().to_pubkey_hash()),
            vec![],
            voters.clone(),
            [0; 32],
            100,
        )
        .await
        .unwrap(),
    ];
    let burn = node
        .build_and_submit_pegout(owner, vec![0x51, 0x20, 0xaa], 10_000, 500, false)
        .await
        .unwrap();
    for _ in 1..blocks {
        pkgs.push(
            node.produce_block(None, vec![], voters.clone(), [0; 32], 100)
                .await
                .unwrap(),
        );
    }
    assert!(
        pkgs[1]
            .block
            .transactions
            .iter()
            .any(|t| t.txid().unwrap() == burn.txid().unwrap()),
        "block 2 carries the burn"
    );
    (node, burn.txid().unwrap(), pkgs)
}

/// The network's (fixed) anchor key, so anchor records can name their signer.
fn anchor_keypair() -> TaprootKeypair {
    TaprootKeypair::from_bytes(&[0x11; 32]).unwrap()
}

/// The genesis anchor signers: the anchor key alone, 1 of 1.
fn anchor_policy() -> SignerPolicy {
    SignerPolicy::new(
        vec![anchor_keypair().x_only_public_key().unwrap().serialize()],
        1,
    )
}

fn anchor(pkg: &BlockPackage, l1_height: u64, txid: u8) -> AnchorRecord {
    AnchorRecord {
        l2_height: pkg.block.header.height,
        l2_block_hash: pkg.block.hash(),
        l1_height,
        l1_txid: [txid; 32],
        signer: anchor_policy().output_key().unwrap(),
    }
}

fn verify_genesis(n: &Net, proof: &PegOutBurnProof) {
    proof
        .verify(
            &n.genesis.committee_config().unwrap(),
            &n.genesis.rotation,
            CHAIN,
            &blockchain::adapters::peer_identity::Libp2pPeerVerifier,
        )
        .unwrap();
}

#[tokio::test]
async fn proofs_link_the_burn_to_the_first_anchor_or_stay_pending() {
    let n = net(true);
    let dir = TempDir::new("node");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "honest", 6, l1.clone()).await;

    // No mature anchor yet: pending (REST 202), unless exported for inspection.
    match node.get_pegout_proof(burn, 0, None, false).await {
        Err(NodeError::PegOutProofPending {
            burn_height,
            anchored_height,
            ..
        }) => assert_eq!((burn_height, anchored_height), (2, None)),
        other => panic!("expected pending, got {other:?}"),
    }
    let unanchored = node
        .get_pegout_proof(burn, 0, None, true)
        .await
        .unwrap()
        .unwrap();
    assert!(unanchored.anchor_link.is_none());

    // An anchor above this node's tip (it has not synced that far yet): pending.
    let mut ahead = anchor(&pkgs[5], 905, 9);
    ahead.l2_height = 7;
    l1.register_anchor(ahead);
    assert!(matches!(
        node.get_pegout_proof(burn, 0, None, false).await,
        Err(NodeError::PegOutProofPending { reason, .. }) if reason.contains("not synced")
    ));

    // Anchors at 4 and 6: the proof links to the first one at or above the burn.
    l1.register_anchor(anchor(&pkgs[5], 910, 6));
    l1.register_anchor(anchor(&pkgs[3], 900, 4));
    let proof = node
        .get_pegout_proof(burn, 0, None, false)
        .await
        .unwrap()
        .unwrap();
    verify_genesis(&n, &proof);
    let link = proof.anchor_link.clone().unwrap();
    assert_eq!(link.headers.len(), 2, "heights 3 and 4");
    assert_eq!((link.l1_txid, link.l1_block_height), ([4; 32], 900));
    assert_eq!(
        proof.anchor_target().unwrap(),
        Some((4, pkgs[3].block.hash()))
    );

    // Trust sources: the winning anchor, or a checkpoint.
    let mut index = AnchorIndex::default();
    index.insert(anchor(&pkgs[3], 900, 4));
    assert!(matches!(
        verify_anchor_target(&index, 4, &pkgs[3].block.hash()),
        Ok(AnchorSource::L1 { l1_height: 900, .. })
    ));
    let cps = AnchorIndex::new(BTreeMap::from([(4, pkgs[3].block.hash())]));
    assert_eq!(
        verify_anchor_target(&cps, 4, &pkgs[3].block.hash()),
        Ok(AnchorSource::Checkpoint)
    );
    assert!(verify_anchor_target(&AnchorIndex::default(), 4, &pkgs[3].block.hash()).is_err());

    // A later winning anchor is also acceptable to a verifier (the hash covers the history).
    let mut later = proof.clone();
    let mut headers = link.headers.clone();
    headers.extend([pkgs[4].block.header.clone(), pkgs[5].block.header.clone()]);
    later.anchor_link = Some(AnchorLink {
        headers,
        l1_txid: [6; 32],
        l1_block_height: 910,
    });
    assert_eq!(
        later.anchor_target().unwrap(),
        Some((6, pkgs[5].block.hash()))
    );
    node.shutdown().await;
}

#[tokio::test]
async fn broken_or_forged_links_are_refused() {
    let n = net(true);
    let dir = TempDir::new("forged");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "honest", 4, l1.clone()).await;
    l1.register_anchor(anchor(&pkgs[3], 900, 4));
    let proof = node
        .get_pegout_proof(burn, 0, None, false)
        .await
        .unwrap()
        .unwrap();
    node.shutdown().await;
    let link = proof.anchor_link.clone().unwrap();

    let with = |headers: Vec<_>| {
        let mut p = proof.clone();
        p.anchor_link = Some(AnchorLink {
            headers,
            ..link.clone()
        });
        p.anchor_target()
    };
    // Out of order, a gap, another network, a broken prev hash, too many headers.
    let swapped = vec![link.headers[1].clone(), link.headers[0].clone()];
    assert!(with(swapped).is_err());
    assert!(
        with(vec![link.headers[1].clone()]).is_err(),
        "height 3 skipped"
    );
    let mut foreign = link.headers.clone();
    foreign[0].chain_id = CHAIN + 1;
    assert!(matches!(
        with(foreign),
        Err(DomainError::InvalidChainId { .. })
    ));
    let mut broken = link.headers.clone();
    broken[1].prev_block_hash = [7; 32];
    assert!(with(broken).is_err());
    // A chain whose hashes link but skips a height: only the height rule refuses it.
    let mut skip = link.headers[0].clone();
    skip.height += 2;
    skip.prev_block_hash = link.headers[0].hash();
    assert!(matches!(
        with(vec![link.headers[0].clone(), skip]),
        Err(DomainError::InvalidPegOutProof(m)) if m.contains("consecutive")
    ));
    // A well-formed chain of exactly the limit links; one header more is refused.
    let chain = |len: usize| {
        let mut prev = proof.block_header.clone();
        (0..len)
            .map(|_| {
                let mut h = prev.clone();
                h.height += 1;
                h.prev_block_hash = prev.hash();
                prev = h.clone();
                h
            })
            .collect::<Vec<_>>()
    };
    let at_limit = chain(MAX_ANCHOR_LINK_HEADERS);
    let last = at_limit.last().unwrap().clone();
    assert_eq!(
        with(at_limit).unwrap(),
        Some((2 + MAX_ANCHOR_LINK_HEADERS as u64, last.hash()))
    );
    assert!(matches!(
        with(chain(MAX_ANCHOR_LINK_HEADERS + 1)),
        Err(DomainError::InvalidPegOutProof(m)) if m.contains("MAX_ANCHOR_LINK_HEADERS")
    ));
    assert_eq!(
        with(vec![]).unwrap(),
        Some((2, pkgs[1].block.hash())),
        "burn block itself"
    );

    // A retired quorum forges its own chain with a burn and links it to its own block 4:
    // the honest network's winning anchor at 4 refuses it.
    let (forger, fburn, fpkgs) = burn_chain(
        &n,
        &dir,
        "forger",
        4,
        Arc::new(StaticL1Settlement::new(1000)),
    )
    .await;
    let forged = forger
        .get_pegout_proof(fburn, 0, None, true)
        .await
        .unwrap()
        .unwrap()
        .with_anchor_link(AnchorLink {
            headers: vec![fpkgs[2].block.header.clone(), fpkgs[3].block.header.clone()],
            l1_txid: [4; 32],
            l1_block_height: 900,
        });
    forger.shutdown().await;
    verify_genesis(&n, &forged); // the epoch chain and quorum alone accept it ...
    let (h, hash) = forged.anchor_target().unwrap().unwrap();
    let mut honest = AnchorIndex::default();
    honest.insert(anchor(&pkgs[3], 900, 4));
    assert!(matches!(
        verify_anchor_target(&honest, h, &hash), // ... the anchor does not
        Err(DomainError::AnchorConflict { height: 4, .. })
    ));
}

#[tokio::test]
async fn conflicted_nodes_refuse_and_dev_networks_skip_the_link() {
    let n = net(true);
    let dir = TempDir::new("conflict");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "conflicted", 4, l1.clone()).await;
    // A (leaked-key) anchor commits to another block at height 4.
    let mut bogus = anchor(&pkgs[3], 900, 4);
    bogus.l2_block_hash = [9; 32];
    l1.register_anchor(bogus);
    assert!(matches!(
        node.get_pegout_proof(burn, 0, None, false).await,
        Err(NodeError::PegOutProofConflict { height: 4 })
    ));
    node.shutdown().await;

    // The anchor is the burn block itself (no headers) but commits to another hash.
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "at-burn", 2, l1.clone()).await;
    let mut bogus = anchor(&pkgs[1], 900, 2);
    bogus.l2_block_hash = [9; 32];
    l1.register_anchor(bogus);
    assert!(matches!(
        node.get_pegout_proof(burn, 0, None, false).await,
        Err(NodeError::PegOutProofConflict { height: 2 })
    ));
    node.shutdown().await;

    // A checkpoint contradicts block 3, below the (honest) anchor at 4 the proof would use.
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "cp", 4, l1.clone()).await;
    node.shutdown().await;
    let mut cfg = NodeConfig::bridge(dir.0.join("cp.redb")).with_chain_id(CHAIN);
    cfg.committee = Some(n.genesis.committee_config().unwrap());
    cfg.anchoring = n.genesis.anchoring.clone().into();
    cfg.checkpoints.insert(3, [5; 32]);
    l1.register_anchor(anchor(&pkgs[3], 900, 4));
    cfg.l1_settlement = l1;
    let node = spawn_node_actor(cfg).unwrap();
    assert!(matches!(
        node.get_pegout_proof(burn, 0, None, false).await,
        Err(NodeError::PegOutProofConflict { height: 3 })
    ));
    node.shutdown().await;

    let dev = net(false);
    let (node, burn, _) = burn_chain(
        &dev,
        &dir,
        "dev",
        2,
        Arc::new(StaticL1Settlement::new(1000)),
    )
    .await;
    let proof = node
        .get_pegout_proof(burn, 0, None, false)
        .await
        .unwrap()
        .unwrap();
    assert!(proof.anchor_link.is_none(), "no anchor keys: no link");
    node.shutdown().await;
}

async fn http_get(addr: SocketAddr, path: &str) -> (u16, String, String) {
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    let (head, body) = resp.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, head.to_ascii_lowercase(), body.to_string())
}

#[tokio::test]
async fn rest_answers_202_until_the_anchor_matures() {
    let n = net(true);
    let dir = TempDir::new("rest");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "rest", 4, l1.clone()).await;
    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        RpcState::new(node.clone(), None),
    )
    .await
    .unwrap();
    let path = format!("/l1/pegouts/{}/0/proof", hex::encode(burn));

    let (status, head, body) = http_get(rpc.local_addr, &path).await;
    assert_eq!(status, 202, "{body}");
    assert!(head.contains("retry-after: 30"), "{head}");
    let pending: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["burn_height"], 2);

    let (status, _, body) =
        http_get(rpc.local_addr, &format!("{path}?allow_unanchored=true")).await;
    assert_eq!(status, 200);
    assert!(
        serde_json::from_str::<PegOutBurnProof>(&body)
            .unwrap()
            .anchor_link
            .is_none()
    );

    l1.register_anchor(anchor(&pkgs[3], 900, 4));
    let (status, _, body) = http_get(rpc.local_addr, &path).await;
    assert_eq!(status, 200);
    assert!(
        serde_json::from_str::<PegOutBurnProof>(&body)
            .unwrap()
            .anchor_link
            .is_some()
    );

    let mut bogus = anchor(&pkgs[3], 901, 3);
    bogus.l2_height = 3;
    bogus.l2_block_hash = [9; 32];
    l1.register_anchor(bogus);
    let (status, _, _) = http_get(rpc.local_addr, &path).await;
    assert_eq!(status, 409, "node in conflict below the link target");

    let (status, _, body) = http_get(rpc.local_addr, "/anchoring").await;
    assert_eq!(status, 200, "{body}");
    let anchoring: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(anchoring["enforced"], true);
    let signer = anchor_policy().output_key().unwrap();
    assert_eq!(
        anchoring["anchor_keys"],
        serde_json::json!([hex::encode(signer)])
    );
    // The genesis names the policy behind the script in force (R8).
    assert_eq!(
        anchoring["signers"],
        serde_json::json!([{
            "output_key": hex::encode(signer),
            "threshold": 1,
            "keys": [hex::encode(anchor_policy().keys[0])],
        }])
    );
    assert_eq!(anchoring["max_revoke_l1_blocks"], 144);
    assert!(anchoring["recovery_key"].is_string());
    assert_eq!(anchoring["recoveries"], serde_json::json!([]));
    assert!(anchoring["anchor_ahead_of_tip"].is_null());
    rpc.shutdown();
    node.shutdown().await;
}

// --- CLI: verify-peg-out-proof --esplora-url / --checkpoint ----------------------------

#[derive(Default)]
struct Mock {
    tip: u32,
    confirmed: Vec<serde_json::Value>,
}

async fn tip(State(s): State<Arc<Mutex<Mock>>>) -> String {
    s.lock().unwrap().tip.to_string()
}

async fn txs(
    State(s): State<Arc<Mutex<Mock>>>,
    AxumPath(_addr): AxumPath<String>,
) -> Json<Vec<serde_json::Value>> {
    Json(s.lock().unwrap().confirmed.clone())
}

async fn txs_chain(
    State(_s): State<Arc<Mutex<Mock>>>,
    AxumPath((_addr, _last)): AxumPath<(String, String)>,
) -> Json<Vec<serde_json::Value>> {
    Json(Vec::new())
}

/// An anchor tx spending `key` with the OP_RETURN v2 of (`height`, `hash`).
fn anchor_tx(
    key: &bitcoin::Script,
    txid: u8,
    height: u64,
    hash: [u8; 32],
    l1: u32,
) -> serde_json::Value {
    let op = build_anchor_op_return(&L2AnchorCommitment {
        chain_id: CHAIN,
        l2_height: height,
        l2_block_hash: hash,
        utreexo_root_hash: [0; 32],
        pegout_merkle_root: [0; 32],
        zk_anchor: None,
    })
    .unwrap();
    serde_json::json!({
        "txid": Txid::from_byte_array([txid; 32]).to_string(),
        "version": 2, "locktime": 0,
        "vin": [{
            "txid": Txid::from_byte_array([0xee; 32]).to_string(), "vout": 0,
            "prevout": { "value": 10_000u64, "scriptpubkey": hex::encode(key.as_bytes()) },
            "scriptsig": "", "witness": [], "sequence": 4294967293u32, "is_coinbase": false
        }],
        "vout": [{ "value": 0u64, "scriptpubkey": hex::encode(op.as_bytes()) }],
        "size": 200, "weight": 600,
        "status": { "confirmed": true, "block_height": l1,
            "block_hash": bitcoin::BlockHash::all_zeros().to_string(), "block_time": 1u64 },
        "fee": 300u64
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_verifies_the_anchor_link_via_esplora_or_checkpoint() {
    let n = net(true);
    let dir = TempDir::new("cli");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "cli", 4, l1.clone()).await;
    l1.register_anchor(anchor(&pkgs[3], 900, 4));
    let proof = node
        .get_pegout_proof(burn, 0, None, false)
        .await
        .unwrap()
        .unwrap();
    let unanchored = node
        .get_pegout_proof(burn, 0, None, true)
        .await
        .unwrap()
        .unwrap();
    node.shutdown().await;

    let genesis_path = dir.0.join("genesis.json");
    std::fs::write(&genesis_path, genesis_to_json(&n.genesis).unwrap()).unwrap();
    let proof_path = dir.0.join("proof.json");
    std::fs::write(&proof_path, serde_json::to_string(&proof).unwrap()).unwrap();
    let unanchored_path = dir.0.join("unanchored.json");
    std::fs::write(
        &unanchored_path,
        serde_json::to_string(&unanchored).unwrap(),
    )
    .unwrap();

    // Mock Esplora: the anchor key's history holds the honest anchor of height 4.
    let key_spk = n
        .genesis
        .anchoring
        .signers
        .as_ref()
        .unwrap()
        .script_pubkey()
        .unwrap();
    let honest = anchor_tx(&key_spk, 0x44, 4, pkgs[3].block.hash(), 900);
    let state = Arc::new(Mutex::new(Mock {
        tip: 1000,
        confirmed: vec![honest.clone()],
    }));
    let app = Router::new()
        .route("/blocks/tip/height", get(tip))
        .route("/address/{addr}/txs", get(txs))
        .route("/address/{addr}/txs/chain/{last}", get(txs_chain))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let run = |proof: PathBuf, extra: Vec<String>| {
        let genesis = genesis_path.clone();
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_blockchain"))
                .arg("verify-peg-out-proof")
                .arg("--proof")
                .arg(proof)
                .arg("--genesis")
                .arg(genesis)
                .args(extra)
                .env_remove("QTREEXO_GENESIS")
                .output()
                .unwrap()
        })
    };
    let text = |o: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    };

    let out = run(proof_path.clone(), vec![]).await.unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("enforces L1 anchors"), "{}", text(&out));

    let out = run(proof_path.clone(), vec!["--allow-unanchored".into()])
        .await
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("NOT anchored"), "{}", text(&out));

    let cp = format!("4:{}", hex::encode(pkgs[3].block.hash()));
    let out = run(proof_path.clone(), vec!["--checkpoint".into(), cp])
        .await
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("trusted checkpoint at L2 4"),
        "{}",
        text(&out)
    );

    let out = run(
        proof_path.clone(),
        vec!["--esplora-url".into(), url.clone()],
    )
    .await
    .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("verified via Esplora"),
        "{}",
        text(&out)
    );

    let out = run(unanchored_path, vec!["--esplora-url".into(), url.clone()])
        .await
        .unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("no anchor link"), "{}", text(&out));

    // An earlier authorized anchor at height 4 commits to another block: the proof's
    // anchor is not the first, so it is refused.
    state.lock().unwrap().confirmed =
        vec![honest.clone(), anchor_tx(&key_spk, 0x45, 4, [9; 32], 890)];
    let out = run(
        proof_path.clone(),
        vec!["--esplora-url".into(), url.clone()],
    )
    .await
    .unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("INVALID"), "{}", text(&out));

    // R7b: a release amendment revoking from L1 850 voids the genesis key's anchor at 900, so
    // it no longer sustains the proof; an anchor of the amended key D does.
    let d_key = TaprootKeypair::from_bytes(&[0x0d; 32])
        .unwrap()
        .x_only_public_key()
        .unwrap()
        .serialize();
    let e_key = TaprootKeypair::from_bytes(&[0x0e; 32])
        .unwrap()
        .x_only_public_key()
        .unwrap()
        .serialize();
    let release = ReleaseFile {
        checkpoints: BTreeMap::from([(1, pkgs[0].block.hash())]),
        amendments: vec![AnchoringAmendment {
            from_l1_height: 950,
            revoke_from_l1: 850,
            signers: vec![SignerPolicy::new(vec![d_key], 1)],
            recovery: RecoveryParams {
                keys: vec![e_key],
                threshold: 1,
                max_revoke_l1_blocks: 144,
            },
            reason: "drill".into(),
        }],
    };
    let release_path = dir.0.join("checkpoints.json");
    std::fs::write(
        &release_path,
        checkpoints_to_json(&n.genesis.genesis_hash().unwrap(), &release).unwrap(),
    )
    .unwrap();
    let with_release = || {
        vec![
            "--esplora-url".to_string(),
            url.clone(),
            "--checkpoints-file".to_string(),
            release_path.display().to_string(),
        ]
    };
    state.lock().unwrap().confirmed = vec![honest.clone()];
    let out = run(proof_path.clone(), with_release()).await.unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("INVALID"), "{}", text(&out));

    let d_spk = SignerPolicy::new(vec![d_key], 1).script_pubkey().unwrap();
    state.lock().unwrap().confirmed = vec![
        honest,
        anchor_tx(&d_spk, 0x46, 4, pkgs[3].block.hash(), 960),
    ];
    let out = run(proof_path, with_release()).await.unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("L1 height 960"), "{}", text(&out));
}

#[tokio::test]
async fn grpc_fails_precondition_until_anchored_then_reports_the_anchor() {
    use blockchain::adapters::grpc_api::proto::GetPegOutProofRequest;
    use blockchain::adapters::grpc_api::proto::qtreexo_node_client::QtreexoNodeClient;
    use blockchain::adapters::grpc_api::{GrpcState, spawn_grpc_server};

    let n = net(true);
    let dir = TempDir::new("grpc");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, burn, pkgs) = burn_chain(&n, &dir, "grpc", 4, l1.clone()).await;
    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().unwrap(),
        GrpcState::new(node.clone(), None),
    )
    .await
    .unwrap();
    let mut client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .unwrap();
    let req = |allow_unanchored| GetPegOutProofRequest {
        l2_txid: burn.to_vec(),
        l2_vout: 0,
        from_epoch: None,
        allow_unanchored,
    };

    let err = client.get_peg_out_proof(req(false)).await.unwrap_err();
    assert_eq!(err.code(), tonic::Code::FailedPrecondition, "{err}");
    assert!(err.message().contains("pending"), "{err}");
    let resp = client
        .get_peg_out_proof(req(true))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.anchored_height, None);

    l1.register_anchor(anchor(&pkgs[3], 900, 4));
    let resp = client
        .get_peg_out_proof(req(false))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(resp.anchored_height, Some(4));
    assert_eq!(resp.anchor_l1_txid, vec![4u8; 32]);
    let proof: PegOutBurnProof = postcard::from_bytes(&resp.proof_bytes).unwrap();
    assert_eq!(
        proof.anchor_target().unwrap(),
        Some((4, pkgs[3].block.hash()))
    );

    // `GetAnchoring` mirrors `GET /anchoring` field by field.
    let anchoring = client
        .get_anchoring(blockchain::adapters::grpc_api::proto::GetAnchoringRequest {})
        .await
        .unwrap()
        .into_inner();
    let rest = node.anchoring_status().await.unwrap();
    assert!(anchoring.enforced);
    assert_eq!(anchoring.anchor_keys, rest.anchor_keys);
    assert_eq!(
        anchoring,
        blockchain::adapters::grpc_api::anchoring_status_to_proto(rest)
    );
    grpc.shutdown();
    node.shutdown().await;
}

// --- CLI: checkpoints export / amend (R7b) ---------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_exports_checkpoints_confirmed_by_bitcoin_and_the_node_then_amends_them() {
    use blockchain::adapters::checkpoint_file::load_checkpoints_file;

    let n = net(true);
    let dir = TempDir::new("export");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let (node, _burn, pkgs) = burn_chain(&n, &dir, "export", 5, l1.clone()).await;
    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        RpcState::new(node.clone(), None),
    )
    .await
    .unwrap();
    let rpc_url = format!("http://{}", rpc.local_addr);

    // Bitcoin anchors heights 2, 3 and 4; the anchor of 5 is still immature.
    let key_spk = n
        .genesis
        .anchoring
        .signers
        .as_ref()
        .unwrap()
        .script_pubkey()
        .unwrap();
    let a = |txid: u8, h: usize, l1: u32| {
        anchor_tx(&key_spk, txid, h as u64, pkgs[h - 1].block.hash(), l1)
    };
    let state = Arc::new(Mutex::new(Mock {
        tip: 1000,
        confirmed: vec![
            a(0x52, 2, 900),
            a(0x53, 3, 910),
            a(0x54, 4, 920),
            a(0x55, 5, 999),
        ],
    }));
    let app = Router::new()
        .route("/blocks/tip/height", get(tip))
        .route("/address/{addr}/txs", get(txs))
        .route("/address/{addr}/txs/chain/{last}", get(txs_chain))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let esplora = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let genesis_path = dir.0.join("genesis.json");
    std::fs::write(&genesis_path, genesis_to_json(&n.genesis).unwrap()).unwrap();
    let run = |args: Vec<String>| {
        tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_blockchain"))
                .args(args)
                .env_remove("QTREEXO_API_TOKEN")
                .output()
                .unwrap()
        })
    };
    let text = |o: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    };
    let s = |p: &std::path::Path| p.display().to_string();
    let export = |extra: &[&str], out: &std::path::Path| {
        let mut v: Vec<String> = [
            "checkpoints",
            "export",
            "--rpc-url",
            &rpc_url,
            "--genesis",
            &s(&genesis_path),
            "--esplora-url",
            &esplora,
            "--out",
            &s(out),
        ]
        .iter()
        .map(|x| x.to_string())
        .collect();
        v.extend(extra.iter().map(|x| x.to_string()));
        v
    };
    let g_hash = n.genesis.genesis_hash().unwrap();

    // Windows of 2: [2,4) -> 3, [4,6) -> 4 (5 is not mature).
    let every = dir.0.join("every.json");
    let out = run(export(&["--every", "2"], &every)).await.unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let release = load_checkpoints_file(&every, &g_hash).unwrap();
    assert_eq!(
        release.checkpoints.keys().copied().collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert_eq!(release.checkpoints[&4], pkgs[3].block.hash());

    let out = run(export(&["--at", "5"], &dir.0.join("x.json")))
        .await
        .unwrap();
    assert!(!out.status.success(), "immature anchor: {}", text(&out));

    // Only --at 2, merged with the file above.
    let merged = dir.0.join("merged.json");
    let out = run(export(&["--at", "2", "--merge", &s(&every)], &merged))
        .await
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let release = load_checkpoints_file(&merged, &g_hash).unwrap();
    assert_eq!(release.checkpoints.len(), 3);

    // Bitcoin and the node disagree at height 3 (an earlier anchor of another block).
    state
        .lock()
        .unwrap()
        .confirmed
        .push(anchor_tx(&key_spk, 0x5a, 3, [9; 32], 905));
    let out = run(export(&["--at", "3"], &dir.0.join("y.json")))
        .await
        .unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("the node holds"), "{}", text(&out));
    state.lock().unwrap().confirmed.pop();

    // A file pinning only height 2, then an amendment revoking from L1 930: the history
    // anchored at 3 and 4 before X is not covered by the newest checkpoint -> warning.
    let only2 = dir.0.join("only2.json");
    let out = run(export(&["--at", "2"], &only2)).await.unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let d_key = hex::encode(
        TaprootKeypair::from_bytes(&[0x0d; 32])
            .unwrap()
            .x_only_public_key()
            .unwrap()
            .serialize(),
    );
    let e_key = hex::encode(
        TaprootKeypair::from_bytes(&[0x0e; 32])
            .unwrap()
            .x_only_public_key()
            .unwrap()
            .serialize(),
    );
    let amend = |file: &std::path::Path, x: &str, y: &str| -> Vec<String> {
        [
            "checkpoints",
            "amend",
            "--file",
            &s(file),
            "--genesis",
            &s(&genesis_path),
            "--from-l1-height",
            y,
            "--revoke-from-l1",
            x,
            "--anchor-signers",
            &format!("1:{d_key}"),
            "--recovery-key",
            &e_key,
            "--recovery-threshold",
            "1",
            "--max-revoke-l1-blocks",
            "144",
            "--reason",
            "drill",
            "--esplora-url",
            &esplora,
        ]
        .iter()
        .map(|x| x.to_string())
        .collect()
    };
    let out = run(amend(&only2, "930", "1000")).await.unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("WARNING"), "{}", text(&out));
    let release = load_checkpoints_file(&only2, &g_hash).unwrap();
    assert_eq!(release.amendments.len(), 1);
    assert_eq!(release.amendments[0].from_l1_height, 1000);

    // With checkpoints up to 4 there is nothing to warn about.
    let out = run(amend(&every, "930", "1000")).await.unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(!text(&out).contains("WARNING"), "{}", text(&out));

    // A second amendment must come later; a file without checkpoints takes none.
    let out = run(amend(&every, "950", "1000")).await.unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    let empty = dir.0.join("empty.json");
    std::fs::write(
        &empty,
        format!(
            r#"{{"genesis_hash":"{}","checkpoints":[]}}"#,
            hex::encode(g_hash)
        ),
    )
    .unwrap();
    let out = run(amend(&empty, "930", "1000")).await.unwrap();
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("no checkpoint"), "{}", text(&out));

    rpc.shutdown();
    node.shutdown().await;
}
