//! R6a: L1 anchors order competing L2 histories (PROTOCOL.md §4).

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    routing::get,
};
use bitcoin::hashes::Hash;
use bitcoin::{Address, Txid};
use blockchain::adapters::bitcoin_taproot::{
    BitcoinNetwork, TaprootKeypair, build_anchor_op_return, parse_anchor_op_return_script,
};
use blockchain::adapters::l1_settlement::{
    BitcoinEsploraSettlement, EsploraConfig, StaticL1Settlement,
};
use blockchain::adapters::node_actor::{NodeConfig, NodeError, NodeHandle, spawn_node_actor};
use blockchain::domain::anchor::{
    AnchorIndex, AnchorRecord, AnchoringAmendment, AnchoringParams, AnchoringRules, KeyEpochs,
    RecoveryParams, SignerPolicy,
};
use blockchain::domain::anchor_recovery::{encode_recovery_payload, p2tr_script};

use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::l1::{
    ANCHOR_OP_RETURN_LEN, L2AnchorCommitment, ZkL1AnchorExtension, parse_anchor_op_return_payload,
};
use blockchain::domain::model::{BlockPackage, CommitteeConfig};
use blockchain::ports::settlement::L1Settlement;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const CHAIN: u32 = 0x5154_5354;

/// Anchoring rules with `key` as the only anchor signer, 1 of 1 (and a throwaway recovery
/// quorum).
fn anchoring_with(key: [u8; 32]) -> AnchoringParams {
    AnchoringParams {
        signers: Some(SignerPolicy::new(vec![key], 1)),
        max_gap_blocks: 16,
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
}

fn commitment(height: u64, hash: u8) -> L2AnchorCommitment {
    L2AnchorCommitment {
        chain_id: CHAIN,
        l2_height: height,
        l2_block_hash: [hash; 32],
        utreexo_root_hash: [2; 32],
        pegout_merkle_root: [3; 32],
        zk_anchor: None,
    }
}

#[test]
fn op_return_v2_carries_the_block_hash_and_rejects_foreign_payloads() {
    let c = commitment(42, 7);
    let payload = c.op_return_payload();
    assert_eq!(payload.len(), ANCHOR_OP_RETURN_LEN);
    let claim = parse_anchor_op_return_payload(&payload, CHAIN).unwrap();
    assert_eq!(claim.l2_height, 42);
    assert_eq!(claim.l2_block_hash, [7; 32]);
    assert_eq!(claim.commitment_hash, c.commitment_hash());
    assert!(!claim.zk);

    assert!(parse_anchor_op_return_payload(&payload, CHAIN + 1).is_none());
    assert!(parse_anchor_op_return_payload(&payload[..48], CHAIN).is_none());
    let mut bad_magic = payload;
    bad_magic[0] = b'X';
    assert!(parse_anchor_op_return_payload(&bad_magic, CHAIN).is_none());

    let zk = L2AnchorCommitment {
        zk_anchor: Some(ZkL1AnchorExtension {
            epoch_start_height: 1,
            prev_zk_utxo_root: [0; 32],
            new_zk_utxo_root: [1; 32],
            new_next_leaf_index: 2,
            zk_proof_hash: [3; 32],
        }),
        ..c
    };
    assert!(
        parse_anchor_op_return_payload(&zk.op_return_payload(), CHAIN)
            .unwrap()
            .zk
    );

    // The script stays within the 83-byte standard OP_RETURN relay limit.
    let script = build_anchor_op_return(&c).unwrap();
    assert!(script.len() <= 83, "{} bytes", script.len());
    assert_eq!(parse_anchor_op_return_script(&script, CHAIN), Some(claim));
}

// --- Esplora anchor scan ---------------------------------------------------------------

#[derive(Default)]
struct MockState {
    tip: u32,
    /// address -> (mempool txs, confirmed txs newest first)
    history: HashMap<String, (Vec<serde_json::Value>, Vec<serde_json::Value>)>,
    /// `/txs/chain/{last}` pages served (older history).
    chain_pages: usize,
}

type Shared = Arc<Mutex<MockState>>;

const PAGE: usize = 2;

async fn tip(State(s): State<Shared>) -> String {
    s.lock().unwrap().tip.to_string()
}

async fn addr_txs(
    State(s): State<Shared>,
    AxumPath(addr): AxumPath<String>,
) -> Json<Vec<serde_json::Value>> {
    let g = s.lock().unwrap();
    let (mempool, confirmed) = g.history.get(&addr).cloned().unwrap_or_default();
    let mut out = mempool;
    out.extend(confirmed.into_iter().take(PAGE));
    Json(out)
}

async fn addr_txs_chain(
    State(s): State<Shared>,
    AxumPath((addr, last)): AxumPath<(String, String)>,
) -> Json<Vec<serde_json::Value>> {
    let mut g = s.lock().unwrap();
    g.chain_pages += 1;
    let (_, confirmed) = g.history.get(&addr).cloned().unwrap_or_default();
    let from = confirmed
        .iter()
        .position(|t| t["txid"] == last.as_str())
        .map_or(confirmed.len(), |i| i + 1);
    Json(confirmed.into_iter().skip(from).take(PAGE).collect())
}

fn esplora_tx(
    txid: u8,
    spends: &bitcoin::Script,
    op_return: &bitcoin::Script,
    confirmed_at: Option<u32>,
) -> serde_json::Value {
    let txid = Txid::from_byte_array([txid; 32]);
    serde_json::json!({
        "txid": txid.to_string(),
        "version": 2,
        "locktime": 0,
        "vin": [{
            "txid": Txid::from_byte_array([0xee; 32]).to_string(),
            "vout": 0,
            "prevout": { "value": 10_000u64, "scriptpubkey": hex::encode(spends.as_bytes()) },
            "scriptsig": "",
            "witness": [],
            "sequence": 4294967293u32,
            "is_coinbase": false
        }],
        "vout": [
            { "value": 546u64, "scriptpubkey": hex::encode(spends.as_bytes()) },
            { "value": 0u64, "scriptpubkey": hex::encode(op_return.as_bytes()) }
        ],
        "size": 200,
        "weight": 600,
        "status": match confirmed_at {
            Some(h) => serde_json::json!({
                "confirmed": true,
                "block_height": h,
                "block_hash": bitcoin::BlockHash::all_zeros().to_string(),
                "block_time": 1_700_000_000u64
            }),
            None => serde_json::json!({ "confirmed": false }),
        },
        "fee": 300u64
    })
}

#[test]
fn esplora_scan_counts_only_mature_authorized_anchors_of_this_chain() {
    let key = TaprootKeypair::generate().unwrap();
    let xonly = key.x_only_public_key().unwrap().serialize();
    let key_spk = SignerPolicy::new(vec![xonly], 1).script_pubkey().unwrap();
    assert_ne!(
        key_spk,
        key.p2tr_script_pubkey().unwrap(),
        "R8: the anchor script is the signers' multi_a leaf, not the key path"
    );
    let other_spk = TaprootKeypair::generate()
        .unwrap()
        .p2tr_script_pubkey()
        .unwrap();
    let addr = Address::from_script(&key_spk, bitcoin::Network::Regtest)
        .unwrap()
        .to_string();

    let op = |h: u64, hash: u8| build_anchor_op_return(&commitment(h, hash)).unwrap();
    let foreign = build_anchor_op_return(&L2AnchorCommitment {
        chain_id: CHAIN + 1,
        ..commitment(12, 9)
    })
    .unwrap();
    let mempool = vec![esplora_tx(0x10, &key_spk, &op(20, 1), None)];
    // Newest first (tip 1000: mature means confirmed at <= 994).
    let confirmed = vec![
        esplora_tx(0x11, &key_spk, &op(16, 2), Some(997)), // 3 confirmations: not yet
        esplora_tx(0x12, &other_spk, &op(12, 3), Some(990)), // pays the address, not from it
        esplora_tx(0x13, &key_spk, &foreign, Some(985)),   // another network
        esplora_tx(0x14, &key_spk, &op(8, 4), Some(980)),  // counts
        esplora_tx(0x15, &key_spk, &op(4, 5), Some(970)),  // counts (second page)
    ];
    let state: Shared = Arc::new(Mutex::new(MockState {
        tip: 1000,
        history: HashMap::from([(addr, (mempool, confirmed))]),
        chain_pages: 0,
    }));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let url = rt.block_on(async {
        let app = Router::new()
            .route("/blocks/tip/height", get(tip))
            .route("/address/{addr}/txs", get(addr_txs))
            .route("/address/{addr}/txs/chain/{last}", get(addr_txs_chain))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        url
    });

    let settlement =
        BitcoinEsploraSettlement::new(EsploraConfig::new(url, BitcoinNetwork::Regtest, CHAIN))
            .unwrap();
    let params = anchoring_with(xonly);
    settlement.set_anchoring(&params.clone().into());
    assert_eq!(settlement.refresh_anchors().unwrap(), 2);
    let (records, cursor) = settlement.anchor_records_since(0);
    let heights: Vec<(u64, u64)> = records.iter().map(|r| (r.l2_height, r.l1_height)).collect();
    assert_eq!(heights, vec![(4, 970), (8, 980)]);
    assert_eq!(records[1].l2_block_hash, [4; 32]);
    assert_eq!(records[1].l1_txid, [0x14; 32]);
    assert_eq!(cursor, 2);

    // Nothing new without new blocks; three more blocks mature the anchor of height 16.
    assert_eq!(settlement.refresh_anchors().unwrap(), 0);
    let pages = state.lock().unwrap().chain_pages;
    assert!(pages >= 2, "the first scan pages through the history");
    state.lock().unwrap().tip = 1003;
    assert_eq!(settlement.refresh_anchors().unwrap(), 1);
    assert_eq!(
        state.lock().unwrap().chain_pages,
        pages,
        "stops at the first already-scanned height without paging older history"
    );
    let (more, cursor) = settlement.anchor_records_since(cursor);
    assert_eq!(more.len(), 1);
    assert_eq!((more[0].l2_height, more[0].l1_height), (16, 997));
    assert_eq!(cursor, 3);

    // Setting the same keys again keeps the progress (no rescan, no duplicates).
    settlement.set_anchoring(&params.clone().into());
    assert_eq!(settlement.refresh_anchors().unwrap(), 0);
    drop(rt);
}

/// Esplora JSON of a confirmed (or mempool) transaction spending `spends` with outputs `outs`.
fn esplora_tx_outs(
    txid: u8,
    spends: &bitcoin::Script,
    outs: &[bitcoin::ScriptBuf],
    confirmed_at: Option<u32>,
) -> serde_json::Value {
    let mut tx = esplora_tx(txid, spends, spends, confirmed_at);
    tx["vout"] = outs
        .iter()
        .map(|s| serde_json::json!({ "value": 330u64, "scriptpubkey": hex::encode(s.as_bytes()) }))
        .collect();
    tx
}

fn recovery_op_return(new_keys: u8, revoke_from_l1: u32) -> bitcoin::ScriptBuf {
    let payload = encode_recovery_payload(CHAIN, new_keys, revoke_from_l1);
    bitcoin::script::Builder::new()
        .push_opcode(bitcoin::opcodes::all::OP_RETURN)
        .push_slice(payload)
        .into_script()
}

fn regtest_address(script: &bitcoin::Script) -> String {
    Address::from_script(script, bitcoin::Network::Regtest)
        .unwrap()
        .to_string()
}

#[test]
fn esplora_follows_the_recovery_chain_and_signs_with_the_key_in_force() {
    let kp = |b: u8| TaprootKeypair::from_bytes(&[b; 32]).unwrap();
    let xonly = |b: u8| kp(b).x_only_public_key().unwrap().serialize();
    let policy = |b: u8| SignerPolicy::new(vec![xonly(b)], 1);
    let out_key = |b: u8| policy(b).output_key().unwrap();
    let (a, b, c) = (0x0a, 0x0b, 0x0c);
    // Genesis: A plus two more signers, 2 of 3.
    let (a2, a3) = (0x1a, 0x2a);
    let genesis_signers = SignerPolicy::new(vec![xonly(a), xonly(a2), xonly(a3)], 2);
    let quorum = |base: u8| RecoveryParams {
        keys: vec![xonly(base), xonly(base + 1), xonly(base + 2)],
        threshold: 2,
        max_revoke_l1_blocks: 144,
    };
    let params = AnchoringParams {
        signers: Some(genesis_signers.clone()),
        max_gap_blocks: 16,
        recovery: Some(quorum(0x20)),
    };
    let r0 = quorum(0x20).output_key().unwrap();
    let r1 = quorum(0x30).output_key().unwrap();
    let r2 = quorum(0x40).output_key().unwrap();
    let (r0_spk, r1_spk) = (p2tr_script(&r0), p2tr_script(&r1));
    let spk = |k: u8| {
        if k == a {
            genesis_signers.script_pubkey().unwrap()
        } else {
            p2tr_script(&out_key(k))
        }
    };
    let op = |h: u64, hash: u8| build_anchor_op_return(&commitment(h, hash)).unwrap();

    let other = TaprootKeypair::generate()
        .unwrap()
        .p2tr_script_pubkey()
        .unwrap();
    let history = HashMap::from([
        (
            regtest_address(&r0_spk),
            (
                vec![],
                vec![
                    // Mature recovery A -> B (tip 1000: mature means <= 994).
                    esplora_tx_outs(
                        0x30,
                        &r0_spk,
                        &[spk(b), r1_spk.clone(), recovery_op_return(1, 0)],
                        Some(960),
                    ),
                    // Pays the recovery address with a QRK1 payload but does not spend it.
                    esplora_tx_outs(
                        0x31,
                        &other,
                        &[spk(c), r0_spk.clone(), recovery_op_return(1, 0)],
                        Some(950),
                    ),
                ],
            ),
        ),
        (
            regtest_address(&r1_spk),
            (
                vec![],
                // One confirmation: the Bridge switches to C, the index does not yet.
                vec![esplora_tx_outs(
                    0x32,
                    &r1_spk,
                    &[spk(c), p2tr_script(&r2), recovery_op_return(1, 0)],
                    Some(999),
                )],
            ),
        ),
        (
            regtest_address(&spk(a)),
            (
                vec![],
                vec![
                    esplora_tx(0x41, &spk(a), &op(8, 2), Some(970)), // after the recovery
                    esplora_tx(0x40, &spk(a), &op(4, 1), Some(940)),
                ],
            ),
        ),
        (
            regtest_address(&spk(b)),
            (
                vec![],
                vec![esplora_tx(0x50, &spk(b), &op(12, 3), Some(980))],
            ),
        ),
        (
            regtest_address(&spk(0x0d)),
            (
                vec![],
                vec![esplora_tx(0x60, &spk(0x0d), &op(16, 4), Some(975))],
            ),
        ),
    ]);
    let state: Shared = Arc::new(Mutex::new(MockState {
        tip: 1000,
        history,
        chain_pages: 0,
    }));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let url = rt.block_on(async {
        let app = Router::new()
            .route("/blocks/tip/height", get(tip))
            .route("/address/{addr}/txs", get(addr_txs))
            .route("/address/{addr}/txs/chain/{last}", get(addr_txs_chain))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        url
    });

    // The policies B and C come from recoveries: on Bitcoin they are only output keys, so the
    // Bridge is told about them (`--l1-anchor-policy`).
    let settlement_with = |keys: &[u8]| {
        let mut cfg = EsploraConfig::new(url.clone(), BitcoinNetwork::Regtest, CHAIN);
        cfg.anchor_keypairs = keys.iter().map(|k| kp(*k)).collect();
        cfg.anchor_policies = vec![policy(b), policy(c)];
        let s = BitcoinEsploraSettlement::new(cfg).unwrap();
        s.set_anchoring(&params.clone().into());
        s
    };
    // The policy that signs and the local keys asked to sign (sorted).
    let signing = |s: &BitcoinEsploraSettlement| {
        s.signing_plan().map(|plan| {
            let mut keys = plan.local_keys.clone();
            keys.sort_unstable();
            (plan.policy, keys)
        })
    };
    let one = |k: u8| (policy(k), vec![xonly(k)]);

    let settlement = settlement_with(&[a, a2, a3, b, c]);
    assert!(!settlement.anchor_scan_ready());
    let (p, signers) = signing(&settlement).unwrap();
    assert_eq!(p, genesis_signers);
    assert_eq!(
        signers.len(),
        3,
        "every held key of the policy is asked to sign"
    );
    assert!(signers.iter().all(|k| genesis_signers.keys.contains(k)));
    // The witness takes a random threshold of the valid signatures (PROTOCOL.md §5.5): over many draws
    // every key takes part.
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let drawn = blockchain::adapters::anchor_signer::random_subset(signers.clone(), 2);
        assert_eq!(drawn.len(), 2, "exactly the threshold signs");
        seen.extend(drawn);
    }
    assert_eq!(seen.len(), 3, "each of the three signers is drawn");
    let short = settlement_with(&[a, b, c]);
    let err = signing(&short).unwrap_err().to_string();
    assert!(err.contains("holds 1 of its keys"), "{err}");
    // Anchors of every key ever authorized are logged; the epochs decide which count.
    assert_eq!(settlement.refresh_anchors().unwrap(), 3);
    assert!(settlement.anchor_scan_ready());

    let (recoveries, cursor) = settlement.recovery_records_since(0);
    assert_eq!(
        cursor, 1,
        "only the mature recovery that spends the recovery script"
    );
    assert_eq!(recoveries[0].l1_txid, [0x30; 32]);
    assert_eq!(recoveries[0].new_anchor_keys, vec![out_key(b)]);
    assert_eq!(recoveries[0].next_recovery_key, r1);
    assert_eq!(recoveries[0].revoke_from_l1, 0);

    let epochs = KeyEpochs::from_genesis(&params)
        .unwrap()
        .with_recoveries(&recoveries);
    let mut index = AnchorIndex::with_epochs(BTreeMap::new(), epochs);
    for rec in settlement.anchor_records_since(0).0 {
        index.insert(rec);
    }
    let counted: Vec<(u64, u64)> = index
        .anchors()
        .map(|r| (r.l2_height, r.l1_height))
        .collect();
    assert_eq!(counted, vec![(4, 940), (12, 980)]);

    // The Bridge signs with C as soon as its recovery is mined; without C it cannot anchor.
    assert_eq!(signing(&settlement).unwrap(), one(c));
    let without_c = settlement_with(&[a, b]);
    without_c.refresh_anchors().unwrap();
    assert!(signing(&without_c).is_err());

    // Five more blocks mature the second recovery: the index follows.
    state.lock().unwrap().tip = 1005;
    settlement.refresh_anchors().unwrap();
    let (more, _) = settlement.recovery_records_since(cursor);
    assert_eq!(more.len(), 1);
    assert_eq!(more[0].new_anchor_keys, vec![out_key(c)]);
    assert_eq!(more[0].next_recovery_key, r2);

    // R7b: a release amendment (recovery quorum lost) voids the recovery mined at 960,
    // installs D from 971 with a new quorum: D's anchors are scanned and the Bridge signs
    // with D.
    let d = 0x0d;
    let rules = AnchoringRules::new(
        params.clone(),
        vec![AnchoringAmendment {
            from_l1_height: 970,
            revoke_from_l1: 950,
            signers: vec![policy(d)],
            recovery: quorum(0x50),
            reason: "recovery quorum lost".into(),
        }],
    );
    let mut cfg = EsploraConfig::new(url.clone(), BitcoinNetwork::Regtest, CHAIN);
    cfg.anchor_keypairs = [a, b, c, d].iter().map(|k| kp(*k)).collect();
    let amended = BitcoinEsploraSettlement::new(cfg).unwrap();
    amended.set_anchoring(&rules);
    amended.refresh_anchors().unwrap();
    assert_eq!(
        signing(&amended).unwrap(),
        one(d),
        "the amendment names D's policy: no configuration needed"
    );
    let epochs = rules
        .key_epochs()
        .unwrap()
        .with_recoveries(&amended.recovery_records_since(0).0);
    assert!(
        epochs.applied().is_empty(),
        "the recovery at 960 is void; the one at 999 spends a script never in force"
    );
    let mut index = AnchorIndex::with_epochs(BTreeMap::new(), epochs);
    for rec in amended.anchor_records_since(0).0 {
        index.insert(rec);
    }
    let counted: Vec<(u64, u64)> = index
        .anchors()
        .map(|r| (r.l2_height, r.l1_height))
        .collect();
    assert_eq!(counted, vec![(4, 940), (16, 975)], "A at 970 is revoked");
    drop(rt);
}

// --- Node rules ------------------------------------------------------------------------

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let id = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qtreexo_anchor_{name}_{}_{id}.redb",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        Self(path)
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct Net {
    committee: CommitteeConfig,
    voters: Vec<(u16, MlDsaSecretSeed)>,
}

fn net() -> Net {
    let seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().unwrap().0)
        .collect();
    let committee = CommitteeConfig::bft(seeds.iter().map(|s| s.public_key()).collect()).unwrap();
    let voters = seeds
        .iter()
        .take(3)
        .cloned()
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();
    Net { committee, voters }
}

/// `blocks` blocks produced by a Bridge; `reward_to` tells two histories apart (the forger
/// signs with the same, now retired, quorum).
async fn chain(
    n: &Net,
    db: &TempDb,
    blocks: u64,
    reward_to: Option<[u8; 32]>,
) -> Vec<BlockPackage> {
    let mut cfg = NodeConfig::bridge(&db.0);
    cfg.committee = Some(n.committee.clone());
    let node = spawn_node_actor(cfg).unwrap();
    let mut out = Vec::new();
    for _ in 0..blocks {
        out.push(
            node.produce_block(reward_to, vec![], n.voters.clone(), [0; 32], 100)
                .await
                .unwrap(),
        );
    }
    node.shutdown().await;
    out
}

fn anchor(pkg: &BlockPackage, l1_height: u64) -> AnchorRecord {
    AnchorRecord {
        l2_height: pkg.block.header.height,
        l2_block_hash: pkg.block.hash(),
        l1_height,
        l1_txid: [pkg.block.header.height as u8; 32],
        signer: [0xaa; 32],
    }
}

fn validator(
    n: &Net,
    db: &TempDb,
    l1: Arc<StaticL1Settlement>,
    checkpoints: BTreeMap<u64, [u8; 32]>,
) -> NodeHandle {
    let mut cfg = NodeConfig::validator(&db.0);
    cfg.committee = Some(n.committee.clone());
    cfg.l1_settlement = l1;
    cfg.checkpoints = checkpoints;
    spawn_node_actor(cfg).unwrap()
}

fn is_conflict(r: &Result<(), NodeError>, at: u64) -> bool {
    matches!(r, Err(NodeError::Domain(DomainError::AnchorConflict { height, .. })) if *height == at)
}

#[tokio::test]
async fn fresh_node_refuses_a_forged_history_and_rewinds_to_the_anchored_one() {
    let n = net();
    let (hdb, fdb, vdb) = (
        TempDb::new("honest"),
        TempDb::new("forger"),
        TempDb::new("fresh"),
    );
    let honest = chain(&n, &hdb, 8, None).await;
    let forged = chain(&n, &fdb, 8, Some([9; 32])).await;
    assert_ne!(honest[0].block.hash(), forged[0].block.hash());

    let l1 = Arc::new(StaticL1Settlement::new(1000));
    l1.register_anchor(anchor(&honest[3], 900));
    l1.register_anchor(anchor(&honest[7], 910));
    let node = validator(&n, &vdb, l1.clone(), BTreeMap::new());

    // A sync peer serves the forged history: unanchored heights pass, height 4 is refused.
    for pkg in &forged[..3] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &node.apply_remote_block(forged[3].clone()).await,
        4
    ));
    assert_eq!(node.status().await.unwrap().height, 3);

    // The anchored block without its quorum does not make the node rewind.
    let mut unsigned = honest[3].clone();
    unsigned.block.committee_votes.clear();
    assert_eq!(unsigned.block.hash(), honest[3].block.hash());
    let r = node.apply_remote_block(unsigned).await;
    assert!(
        !matches!(r, Err(NodeError::AnchoredForkRewound { .. })) && r.is_err(),
        "{r:?}"
    );
    assert_eq!(node.status().await.unwrap().height, 3);

    // The real anchored block from an honest peer: the unanchored suffix is rolled back.
    match node.apply_remote_block(honest[3].clone()).await {
        Err(NodeError::AnchoredForkRewound { height, rewound_to }) => {
            assert_eq!((height, rewound_to), (4, 0));
        }
        other => panic!("expected a rewind, got {other:?}"),
    }
    assert_eq!(node.status().await.unwrap().height, 0);
    for pkg in &honest {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    let status = node.status().await.unwrap();
    assert_eq!(status.height, 8);
    assert_eq!(status.anchored_height, Some(8));
    assert!(status.anchor_conflict.is_none());

    // The index is persisted: after a restart without any L1 view it still refuses.
    node.shutdown().await;
    let node = validator(
        &n,
        &vdb,
        Arc::new(StaticL1Settlement::new(1000)),
        BTreeMap::new(),
    );
    assert_eq!(node.status().await.unwrap().anchored_height, Some(8));
    node.rollback_tip().await.unwrap();
    assert!(is_conflict(
        &node.apply_remote_block(forged[7].clone()).await,
        8
    ));
    node.shutdown().await;
}

#[tokio::test]
async fn late_anchor_conflict_alerts_and_stops_serving_without_reverting() {
    let n = net();
    let (hdb, fdb, vdb) = (
        TempDb::new("live"),
        TempDb::new("alt"),
        TempDb::new("follower"),
    );
    let honest = chain(&n, &hdb, 6, None).await;
    let forged = chain(&n, &fdb, 4, Some([9; 32])).await;

    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let node = validator(&n, &vdb, l1.clone(), BTreeMap::new());
    for pkg in &honest[..5] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    // A matching anchor is silent.
    l1.register_anchor(anchor(&honest[1], 900));
    assert!(node.status().await.unwrap().anchor_conflict.is_none());

    // A (leaked-key) anchor for height 4 commits to another block.
    l1.register_anchor(anchor(&forged[3], 901));
    let status = node.status().await.unwrap();
    let conflict = status.anchor_conflict.expect("conflict state");
    assert_eq!(conflict.height, 4);
    assert_eq!(conflict.anchored, hex::encode(forged[3].block.hash()));
    assert_eq!(conflict.actual, hex::encode(honest[3].block.hash()));
    assert!(conflict.source.starts_with("l1:901:"));
    assert_eq!(status.height, 5, "no automatic revert");

    // Sync is served only below the conflict; the node keeps following the chain.
    let served = node.get_blocks_from(1, 64).await.unwrap();
    assert_eq!(served.len(), 3);
    node.apply_remote_block(honest[5].clone()).await.unwrap();
    assert_eq!(node.status().await.unwrap().height, 6);
    node.shutdown().await;
}

#[tokio::test]
async fn checkpoints_refuse_blocks_and_take_precedence_over_anchors() {
    let n = net();
    let (hdb, fdb, vdb) = (
        TempDb::new("cp_h"),
        TempDb::new("cp_f"),
        TempDb::new("cp_v"),
    );
    let honest = chain(&n, &hdb, 2, None).await;
    let forged = chain(&n, &fdb, 2, Some([9; 32])).await;

    // A leaked anchor key anchors the forged block 2; the operator's checkpoint overrides it.
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    l1.register_anchor(anchor(&forged[1], 900));
    let node = validator(&n, &vdb, l1, BTreeMap::from([(2, honest[1].block.hash())]));
    node.apply_remote_block(forged[0].clone()).await.unwrap();
    assert!(is_conflict(
        &node.apply_remote_block(forged[1].clone()).await,
        2
    ));
    node.rollback_tip().await.unwrap();
    node.apply_remote_block(honest[0].clone()).await.unwrap();
    node.apply_remote_block(honest[1].clone()).await.unwrap();
    assert!(node.status().await.unwrap().anchor_conflict.is_none());
    node.shutdown().await;
}

// --- D16: validators of an anchored network need Bitcoin or a checkpoint ----------------

#[test]
fn validator_of_an_anchored_network_refuses_to_start_without_bitcoin_or_checkpoint() {
    use blockchain::adapters::genesis_file::genesis_to_json;
    use blockchain::domain::anchor::AnchoringParams;
    use blockchain::domain::genesis::Genesis;
    use blockchain::domain::model::CommitteeMember;
    use std::process::{Command, Stdio};

    let (seed, pk) = MlDsaSecretSeed::generate().unwrap();
    let genesis = Genesis {
        chain_id: CHAIN,
        btc_network: "regtest".into(),
        timestamp: 1_766_000_000,
        committee: vec![CommitteeMember {
            ml_dsa_pk: pk,
            p2p_peer_id: libp2p::identity::Keypair::generate_ed25519()
                .public()
                .to_peer_id()
                .to_bytes(),
        }],
        vaults: Vec::new(),
        rotation: Default::default(),
        vault_rotation: Default::default(),
        anchoring: AnchoringParams {
            signers: Some(SignerPolicy::new(
                vec![
                    TaprootKeypair::generate()
                        .unwrap()
                        .x_only_public_key()
                        .unwrap()
                        .serialize(),
                ],
                1,
            )),
            max_gap_blocks: 16,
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
        },
    };
    let dir = std::env::temp_dir().join(format!("qtreexo_r6_cli_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let genesis_path = dir.join("genesis.json");
    std::fs::write(&genesis_path, genesis_to_json(&genesis).unwrap()).unwrap();

    let start = |extra: &[&str], db: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_blockchain"));
        cmd.args(["start", "--mode", "validator", "--genesis"])
            .arg(&genesis_path)
            .args(["--db-path"])
            .arg(dir.join(db))
            .args(["--validator-sk", &hex::encode(seed.as_bytes())])
            // Nothing listens on the discard port: Esplora is unreachable.
            .args([
                "--esplora-url",
                "http://127.0.0.1:9",
                "--l1-poll-secs",
                "60",
                "--l1-startup-timeout-secs",
                "3",
            ])
            .args(extra)
            .env_remove("QTREEXO_ESPLORA_URL")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        cmd.spawn().unwrap()
    };

    let refused = start(&[], "db_refused").wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(
        stderr.contains("does not start without Bitcoin access"),
        "stderr: {stderr}"
    );

    // With a trusted checkpoint it starts (and keeps running until killed).
    let checkpoint = format!("1:{}", "ab".repeat(32));
    let mut running = start(
        &[
            "--checkpoint",
            &checkpoint,
            "--p2p-listen",
            "/ip4/127.0.0.1/tcp/0",
        ],
        "db_checkpoint",
    );
    std::thread::sleep(std::time::Duration::from_secs(4));
    let still_running = running.try_wait().unwrap().is_none();
    let _ = running.kill();
    let out = running.wait_with_output().unwrap();
    assert!(
        still_running,
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
