//! R7a: anchor-key recovery on Bitcoin and the quarantine of anchors above the tip.
//!
//! In-process nodes over a static L1 view: a leaked anchor key anchors a future height, the
//! live network keeps going (quarantine), a node syncing from scratch stops at that height, and
//! a recovery transaction revoking the leaked key unblocks it.

use blockchain::adapters::bitcoin_taproot::TaprootKeypair;
use blockchain::adapters::l1_settlement::StaticL1Settlement;
use blockchain::adapters::node_actor::{NodeConfig, NodeError, NodeHandle, spawn_node_actor};
use blockchain::domain::anchor::{
    AnchorRecord, AnchoringAmendment, AnchoringParams, AnchoringRules, RecoveryParams, SignerPolicy,
};
use blockchain::domain::anchor_recovery::{OutputKey, RecoveryRecord};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::model::{BlockPackage, CommitteeConfig};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb(PathBuf);

impl TempDb {
    fn new(name: &str) -> Self {
        let id = DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qtreexo_recovery_{name}_{}_{id}.redb",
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

fn x_only(seed: u8) -> [u8; 32] {
    TaprootKeypair::from_bytes(&[seed; 32])
        .unwrap()
        .x_only_public_key()
        .unwrap()
        .serialize()
}

/// Output key of anchor key `seed` (what an anchor transaction spends).
fn signer(seed: u8) -> OutputKey {
    SignerPolicy::new(vec![x_only(seed)], 1)
        .output_key()
        .unwrap()
}

const KEY_A: u8 = 0x0a;
const KEY_B: u8 = 0x0b;
const KEY_C: u8 = 0x0c;

struct Net {
    committee: CommitteeConfig,
    voters: Vec<(u16, MlDsaSecretSeed)>,
    anchoring: AnchoringParams,
}

impl Net {
    fn recovery(&self) -> &RecoveryParams {
        self.anchoring.recovery.as_ref().unwrap()
    }
}

/// Anchor key A in the genesis; 2-of-3 recovery quorum.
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
    let anchoring = AnchoringParams {
        signers: Some(SignerPolicy::new(vec![x_only(KEY_A)], 1)),
        max_gap_blocks: 1_000,
        recovery: Some(RecoveryParams {
            keys: vec![x_only(0x21), x_only(0x22), x_only(0x23)],
            threshold: 2,
            max_revoke_l1_blocks: 144,
        }),
    };
    anchoring.validate().unwrap();
    Net {
        committee,
        voters,
        anchoring,
    }
}

/// `blocks` blocks of a Bridge (timestamps are the wall clock, so a follower is live).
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

fn anchor(pkg: &BlockPackage, l1_height: u64, key: u8, txid: u8) -> AnchorRecord {
    AnchorRecord {
        l2_height: pkg.block.header.height,
        l2_block_hash: pkg.block.hash(),
        l1_height,
        l1_txid: [txid; 32],
        signer: signer(key),
    }
}

/// A recovery spending the current recovery script `spent`, installing `new_key`.
fn recovery(
    spent: OutputKey,
    new_key: u8,
    next: OutputKey,
    l1_height: u64,
    revoke_from_l1: u64,
    txid: u8,
) -> RecoveryRecord {
    RecoveryRecord {
        l1_height,
        l1_txid: [txid; 32],
        spent_keys: vec![spent],
        new_anchor_keys: vec![signer(new_key)],
        next_recovery_key: next,
        revoke_from_l1,
    }
}

fn validator(n: &Net, db: &TempDb, l1: Arc<StaticL1Settlement>) -> NodeHandle {
    validator_with_window(n, db, l1, None)
}

fn validator_with_window(
    n: &Net,
    db: &TempDb,
    l1: Arc<StaticL1Settlement>,
    live_window_secs: Option<u64>,
) -> NodeHandle {
    let mut cfg = NodeConfig::validator(&db.0);
    cfg.committee = Some(n.committee.clone());
    cfg.anchoring = n.anchoring.clone().into();
    cfg.l1_settlement = l1;
    if let Some(w) = live_window_secs {
        cfg.anchor_live_window_secs = w;
    }
    spawn_node_actor(cfg).unwrap()
}

/// A node syncing from scratch with the release file of a hard fork: checkpoints plus the
/// anchoring amendments (R7b).
fn validator_with_release(
    n: &Net,
    db: &TempDb,
    l1: Arc<StaticL1Settlement>,
    checkpoints: &[(u64, [u8; 32])],
    amendments: Vec<AnchoringAmendment>,
) -> NodeHandle {
    let mut cfg = NodeConfig::validator(&db.0);
    cfg.committee = Some(n.committee.clone());
    cfg.anchoring = AnchoringRules::new(n.anchoring.clone(), amendments);
    cfg.checkpoints = checkpoints.iter().copied().collect();
    cfg.l1_settlement = l1;
    spawn_node_actor(cfg).unwrap()
}

fn is_conflict(r: &Result<(), NodeError>, at: u64) -> bool {
    matches!(r, Err(NodeError::Domain(DomainError::AnchorConflict { height, .. })) if *height == at)
}

#[tokio::test]
async fn poisoned_future_anchor_is_quarantined_live_and_revoked_by_a_recovery() {
    let n = net();
    let (hdb, fdb, ldb, sdb) = (
        TempDb::new("honest"),
        TempDb::new("forged"),
        TempDb::new("live"),
        TempDb::new("syncing"),
    );
    let honest = chain(&n, &hdb, 7, None).await;
    let forged = chain(&n, &fdb, 6, Some([9; 32])).await;

    let l1 = Arc::new(StaticL1Settlement::new(1000));
    l1.register_anchor(anchor(&honest[1], 990, KEY_A, 1));
    let live = validator(&n, &ldb, l1.clone());
    for pkg in &honest[..3] {
        live.apply_remote_block(pkg.clone()).await.unwrap();
    }
    let status = live.status().await.unwrap();
    assert_eq!(status.height, 3);
    assert!(status.anchor_ahead_of_tip.is_none());

    // The leaked key A anchors a forged block 6, after the node became live (L1 1000).
    l1.set_height(1010);
    l1.register_anchor(anchor(&forged[5], 1005, KEY_A, 0x66));
    let status = live.status().await.unwrap();
    let ahead = status
        .anchor_ahead_of_tip
        .expect("anchor above the tip reported");
    assert_eq!((ahead.l2_height, ahead.l1_height), (6, 1005));
    assert_eq!(
        status.anchored_height,
        Some(2),
        "the quarantined anchor is not counted"
    );
    let anchoring = live.anchoring_status().await.unwrap();
    assert!(anchoring.enforced);
    assert_eq!(anchoring.quarantined.len(), 1);
    assert_eq!(anchoring.anchor_keys, vec![hex::encode(signer(KEY_A))]);

    // The live network keeps going past the poisoned height (the anchor is not enforced);
    // once its block exists the contradiction is surfaced as an alert, without a revert.
    for pkg in &honest[3..5] {
        live.apply_remote_block(pkg.clone()).await.unwrap();
    }
    // The poisoned block itself (valid quorum of the forger) must not make the live node
    // rewind its unanchored suffix onto the forged history.
    let r = live.apply_remote_block(forged[5].clone()).await;
    assert!(
        r.is_err() && !matches!(r, Err(NodeError::AnchoredForkRewound { .. })),
        "{r:?}"
    );
    assert_eq!(live.status().await.unwrap().height, 5);
    live.apply_remote_block(honest[5].clone()).await.unwrap();
    let status = live.status().await.unwrap();
    assert_eq!(status.height, 6);
    assert_eq!(status.anchor_conflict.expect("alert").height, 6);
    assert!(status.anchor_ahead_of_tip.is_none());

    // A node syncing from scratch saw the anchor before it was live: it is enforced.
    let syncing = validator(&n, &sdb, l1.clone());
    for pkg in &honest[..5] {
        syncing.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &syncing.apply_remote_block(honest[5].clone()).await,
        6
    ));
    assert_eq!(syncing.status().await.unwrap().height, 5);

    // The recovery quorum replaces A by B, revoking A's anchors from L1 1004 on.
    let r0 = n.recovery().output_key().unwrap();
    let next = RecoveryParams {
        keys: vec![x_only(0x31), x_only(0x32), x_only(0x33)],
        threshold: 2,
        max_revoke_l1_blocks: 144,
    }
    .output_key()
    .unwrap();
    l1.set_height(1013);
    l1.register_recovery(recovery(r0, KEY_B, next, 1012, 1004, 0x77));

    syncing.apply_remote_block(honest[5].clone()).await.unwrap();
    syncing.apply_remote_block(honest[6].clone()).await.unwrap();
    assert_eq!(syncing.status().await.unwrap().height, 7);

    let status = live.status().await.unwrap();
    assert!(
        status.anchor_conflict.is_none(),
        "{:?}",
        status.anchor_conflict
    );
    let anchoring = live.anchoring_status().await.unwrap();
    assert_eq!(anchoring.anchor_keys, vec![hex::encode(signer(KEY_B))]);
    assert_eq!(anchoring.recovery_key, Some(hex::encode(next)));
    assert_eq!(anchoring.recoveries.len(), 1);
    assert_eq!(anchoring.recoveries[0].revoke_from_l1, Some(1004));

    // From now on only B anchors count: an A anchor is ignored, a B anchor is enforced.
    l1.set_height(1020);
    l1.register_anchor(anchor(&forged[2], 1015, KEY_A, 0x13));
    l1.register_anchor(anchor(&honest[4], 1016, KEY_B, 0x15));
    live.apply_remote_block(honest[6].clone()).await.unwrap();
    let status = live.status().await.unwrap();
    assert!(status.anchor_conflict.is_none());
    assert_eq!(status.anchored_height, Some(5));

    live.shutdown().await;
    syncing.shutdown().await;
}

/// Risk 3 of PROTOCOL.md §7: a validator offline during a poisoning comes back without the
/// quarantine. The live network keeps serving sync past a conflict that rests only on
/// quarantined anchors, and the operator unblocks the validator with `--quarantine-anchor`
/// instead of waiting for the recovery. A real (enforced) contradiction still stops sync.
#[tokio::test]
async fn operator_quarantine_unblocks_a_validator_back_from_downtime() {
    let n = net();
    let (hdb, fdb, ldb, odb, qdb) = (
        TempDb::new("o_honest"),
        TempDb::new("o_forged"),
        TempDb::new("o_live"),
        TempDb::new("o_offline"),
        TempDb::new("o_operator"),
    );
    let honest = chain(&n, &hdb, 8, None).await;
    let forged = chain(&n, &fdb, 8, Some([9; 32])).await;

    let l1 = Arc::new(StaticL1Settlement::new(1000));
    l1.register_anchor(anchor(&honest[1], 990, KEY_A, 1));
    let live = validator(&n, &ldb, l1.clone());
    for pkg in &honest[..3] {
        live.apply_remote_block(pkg.clone()).await.unwrap();
    }
    // Leaked key A poisons heights 5 and 6 after the node became live.
    l1.set_height(1010);
    l1.register_anchor(anchor(&forged[4], 1005, KEY_A, 0x65));
    l1.register_anchor(anchor(&forged[5], 1006, KEY_A, 0x66));
    assert!(live.status().await.unwrap().anchor_ahead_of_tip.is_some());
    for pkg in &honest[3..7] {
        live.apply_remote_block(pkg.clone()).await.unwrap();
    }
    let status = live.status().await.unwrap();
    assert_eq!(status.height, 7);
    assert_eq!(status.anchor_conflict.expect("alert").height, 5);
    // (a) The conflict rests only on quarantined anchors: the whole chain is served.
    assert_eq!(live.get_blocks_from(1, 64).await.unwrap().len(), 7);
    assert_eq!(live.get_blocks_from(6, 64).await.unwrap().len(), 2);
    let quarantined: Vec<String> = live
        .anchoring_status()
        .await
        .unwrap()
        .quarantined
        .iter()
        .map(|q| q.l1_txid.clone())
        .collect();
    assert_eq!(quarantined.len(), 2);

    // Without the operator, the validator back from downtime stops at the poisoned height.
    let offline = validator(&n, &odb, l1.clone());
    for pkg in &honest[..4] {
        offline.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &offline.apply_remote_block(honest[4].clone()).await,
        5
    ));
    offline.shutdown().await;

    // (b) With the txids of the live node's `GET /anchoring` it catches up.
    let mut cfg = NodeConfig::validator(&qdb.0);
    cfg.committee = Some(n.committee.clone());
    cfg.anchoring = n.anchoring.clone().into();
    cfg.l1_settlement = l1.clone();
    cfg.operator_quarantine = vec![[0x65; 32], [0x66; 32]];
    let operator = spawn_node_actor(cfg).unwrap();
    for pkg in live.get_blocks_from(1, 64).await.unwrap() {
        operator.apply_remote_block(pkg).await.unwrap();
    }
    let status = operator.status().await.unwrap();
    assert_eq!(status.height, 7);
    assert_eq!(
        status
            .anchor_conflict
            .expect("same alert as the network")
            .height,
        5
    );
    let anchoring = operator.anchoring_status().await.unwrap();
    let mut mine: Vec<String> = anchoring
        .quarantined
        .iter()
        .map(|q| q.l1_txid.clone())
        .collect();
    mine.sort();
    let mut theirs = quarantined.clone();
    theirs.sort();
    assert_eq!(mine, theirs);
    operator.shutdown().await;

    // The operator quarantine is persisted like the node's own.
    let operator = validator(&n, &qdb, l1.clone());
    assert_eq!(
        operator.anchoring_status().await.unwrap().quarantined.len(),
        2
    );
    operator.shutdown().await;

    // An enforced anchor (mined before the node became live) contradicting height 7 still
    // caps what the live node serves, even with the quarantined conflict below it.
    live.shutdown().await;
    l1.register_anchor(anchor(&forged[6], 999, KEY_A, 0x67));
    let live = validator(&n, &ldb, l1.clone());
    assert_eq!(
        live.status()
            .await
            .unwrap()
            .anchor_conflict
            .expect("alert")
            .height,
        5
    );
    assert_eq!(live.get_blocks_from(1, 64).await.unwrap().len(), 6);
    live.shutdown().await;
}

#[tokio::test]
async fn planned_recovery_switches_keys_at_its_bitcoin_height() {
    let n = net();
    let (hdb, fdb, vdb) = (
        TempDb::new("p_honest"),
        TempDb::new("p_forged"),
        TempDb::new("p_node"),
    );
    let honest = chain(&n, &hdb, 6, None).await;
    let forged = chain(&n, &fdb, 6, Some([9; 32])).await;
    let r0 = n.recovery().output_key().unwrap();

    let l1 = Arc::new(StaticL1Settlement::new(2000));
    // Planned rotation A -> B at L1 1500 (no revocation).
    l1.register_recovery(recovery(r0, KEY_B, r0, 1500, 0, 0x50));
    // Not authorized: B before its epoch, A after it, anything in the recovery block itself.
    l1.register_anchor(anchor(&forged[0], 1400, KEY_B, 0x01));
    l1.register_anchor(anchor(&forged[1], 1600, KEY_A, 0x02));
    l1.register_anchor(anchor(&forged[2], 1500, KEY_A, 0x03));
    l1.register_anchor(anchor(&forged[3], 1500, KEY_B, 0x04));
    // Authorized: A before the recovery, B after it.
    l1.register_anchor(anchor(&honest[4], 1499, KEY_A, 0x05));
    l1.register_anchor(anchor(&honest[5], 1501, KEY_B, 0x06));

    // The honest chain passes: none of the unauthorized (forged) anchors is enforced.
    let node = validator(&n, &vdb, l1.clone());
    for pkg in &honest {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    let status = node.status().await.unwrap();
    assert!(
        status.anchor_conflict.is_none(),
        "{:?}",
        status.anchor_conflict
    );
    assert_eq!(status.anchored_height, Some(6));
    let anchoring = node.anchoring_status().await.unwrap();
    assert_eq!(anchoring.anchor_keys, vec![hex::encode(signer(KEY_B))]);
    assert_eq!(anchoring.recoveries.len(), 1);
    assert_eq!(anchoring.recoveries[0].revoke_from_l1, None);
    assert!(anchoring.quarantined.is_empty());
    node.shutdown().await;

    // The forged chain runs until the first authorized anchor (A at height 5).
    let db = TempDb::new("p_other");
    let node = validator(&n, &db, l1.clone());
    for pkg in &forged[..4] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &node.apply_remote_block(forged[4].clone()).await,
        5
    ));
    node.shutdown().await;
}

#[tokio::test]
async fn invalid_recoveries_are_ignored() {
    let n = net();
    let (hdb, fdb, vdb) = (
        TempDb::new("i_honest"),
        TempDb::new("i_forged"),
        TempDb::new("i_node"),
    );
    let honest = chain(&n, &hdb, 3, None).await;
    let forged = chain(&n, &fdb, 3, Some([9; 32])).await;
    let r0 = n.recovery().output_key().unwrap();

    let l1 = Arc::new(StaticL1Settlement::new(3000));
    l1.register_anchor(anchor(&honest[1], 2000, KEY_A, 0x02));
    // Spends something other than the recovery script.
    l1.register_recovery(recovery(signer(KEY_A), KEY_C, r0, 2100, 1990, 0x41));
    // Revokes too far back (more than max_revoke_l1_blocks).
    l1.register_recovery(recovery(r0, KEY_C, r0, 2200, 2000, 0x42));
    // Revokes from after its own height.
    l1.register_recovery(recovery(r0, KEY_C, r0, 2300, 2301, 0x43));

    let node = validator(&n, &vdb, l1.clone());
    node.apply_remote_block(forged[0].clone()).await.unwrap();
    assert!(is_conflict(
        &node.apply_remote_block(forged[1].clone()).await,
        2
    ));
    let anchoring = node.anchoring_status().await.unwrap();
    assert!(anchoring.recoveries.is_empty());
    assert_eq!(anchoring.anchor_keys, vec![hex::encode(signer(KEY_A))]);
    assert_eq!(anchoring.recovery_key, Some(hex::encode(r0)));
    assert_eq!(anchoring.max_revoke_l1_blocks, Some(144));
    node.shutdown().await;
}

#[tokio::test]
async fn quarantine_survives_a_restart() {
    let n = net();
    let (hdb, fdb, vdb) = (
        TempDb::new("q_honest"),
        TempDb::new("q_forged"),
        TempDb::new("q_node"),
    );
    let honest = chain(&n, &hdb, 4, None).await;
    let forged = chain(&n, &fdb, 4, Some([9; 32])).await;

    let l1 = Arc::new(StaticL1Settlement::new(500));
    let node = validator(&n, &vdb, l1.clone());
    for pkg in &honest[..2] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    node.status().await.unwrap();
    l1.set_height(505);
    l1.register_anchor(anchor(&forged[3], 503, KEY_A, 0x44));
    assert!(node.status().await.unwrap().anchor_ahead_of_tip.is_some());
    node.shutdown().await;

    // After the restart the anchor predates "live" again, but its quarantine was persisted.
    let node = validator(&n, &vdb, l1.clone());
    let status = node.status().await.unwrap();
    assert_eq!(
        status
            .anchor_ahead_of_tip
            .expect("still reported")
            .l2_height,
        4
    );
    node.apply_remote_block(honest[2].clone()).await.unwrap();
    node.apply_remote_block(honest[3].clone()).await.unwrap();
    assert_eq!(node.status().await.unwrap().height, 4);
    node.shutdown().await;
}

#[tokio::test]
async fn anchor_mined_before_the_node_became_live_is_enforced_even_if_seen_late() {
    let n = net();
    let (hdb, fdb, vdb) = (
        TempDb::new("l_honest"),
        TempDb::new("l_forged"),
        TempDb::new("l_node"),
    );
    let honest = chain(&n, &hdb, 6, None).await;
    let forged = chain(&n, &fdb, 6, Some([9; 32])).await;

    let l1 = Arc::new(StaticL1Settlement::new(1010));
    let node = validator(&n, &vdb, l1.clone());
    for pkg in &honest[..3] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    node.status().await.unwrap();

    // Mined at L1 1005 (before the node became live at 1010), delivered only now: an attacker
    // feeding recent-looking blocks must not turn existing anchors into quarantined ones.
    l1.register_anchor(anchor(&forged[5], 1005, KEY_A, 0x55));
    assert!(node.status().await.unwrap().anchor_ahead_of_tip.is_none());
    for pkg in &honest[3..5] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &node.apply_remote_block(honest[5].clone()).await,
        6
    ));
    node.shutdown().await;
}

/// A node is not live (never quarantines) while its initial anchor scan runs or while its tip
/// is old; an anchor seen then stays enforced.
#[tokio::test]
async fn nodes_that_are_not_live_never_quarantine() {
    let n = net();
    let (hdb, fdb) = (TempDb::new("n_honest"), TempDb::new("n_forged"));
    let honest = chain(&n, &hdb, 6, None).await;
    let forged = chain(&n, &fdb, 6, Some([9; 32])).await;

    // (a) Initial anchor scan still running.
    let db = TempDb::new("n_scan");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    l1.set_anchor_scan_ready(false);
    let node = validator(&n, &db, l1.clone());
    for pkg in &honest[..3] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    l1.set_height(1010);
    l1.register_anchor(anchor(&forged[5], 1005, KEY_A, 0x61));
    assert!(node.status().await.unwrap().anchor_ahead_of_tip.is_none());
    l1.set_anchor_scan_ready(true);
    assert!(node.status().await.unwrap().anchor_ahead_of_tip.is_none());
    for pkg in &honest[3..5] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &node.apply_remote_block(honest[5].clone()).await,
        6
    ));
    node.shutdown().await;

    // (b) Tip older than the live window (a node back from downtime).
    let db = TempDb::new("n_old");
    let l1 = Arc::new(StaticL1Settlement::new(1000));
    let node = validator_with_window(&n, &db, l1.clone(), Some(1));
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    for pkg in &honest[..3] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    node.status().await.unwrap();
    l1.set_height(1010);
    l1.register_anchor(anchor(&forged[5], 1005, KEY_A, 0x62));
    assert!(node.status().await.unwrap().anchor_ahead_of_tip.is_none());
    for pkg in &honest[3..5] {
        node.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &node.apply_remote_block(honest[5].clone()).await,
        6
    ));
    node.shutdown().await;
}

const KEY_D: u8 = 0x0d;

#[tokio::test]
async fn release_amendment_unblocks_a_network_whose_recovery_quorum_is_lost() {
    let n = net();
    let (hdb, fdb, odb, adb) = (
        TempDb::new("a_honest"),
        TempDb::new("a_forged"),
        TempDb::new("a_old_release"),
        TempDb::new("a_amended"),
    );
    let honest = chain(&n, &hdb, 7, None).await;
    let forged = chain(&n, &fdb, 6, Some([9; 32])).await;
    let r0 = n.recovery().output_key().unwrap();

    // Honest anchor of block 2, then the leaked key A anchors a forged block 6. The recovery
    // quorum is lost too: an attacker holding it installs C (revoking nothing useful).
    let l1 = Arc::new(StaticL1Settlement::new(1100));
    l1.register_anchor(anchor(&honest[1], 990, KEY_A, 1));
    l1.register_anchor(anchor(&forged[5], 1005, KEY_A, 0x66));
    l1.register_recovery(recovery(r0, KEY_C, r0, 1008, 0, 0x70));
    l1.register_anchor(anchor(&forged[3], 1009, KEY_C, 0x67));

    // Without the release a node syncing from scratch stays stuck before the poisoned height.
    let old = validator(&n, &odb, l1.clone());
    for pkg in &honest[..3] {
        old.apply_remote_block(pkg.clone()).await.unwrap();
    }
    assert!(is_conflict(
        &old.apply_remote_block(honest[3].clone()).await,
        4
    ));

    // The release: a checkpoint of the honest anchored height plus an amendment revoking
    // everything from L1 1004 (the attacker's recovery at 1008 included) and installing D.
    let new_quorum = RecoveryParams {
        keys: vec![x_only(0x41), x_only(0x42), x_only(0x43)],
        threshold: 2,
        max_revoke_l1_blocks: 144,
    };
    let amendment = AnchoringAmendment {
        from_l1_height: 1010,
        revoke_from_l1: 1004,
        signers: vec![SignerPolicy::new(vec![x_only(KEY_D)], 1)],
        recovery: new_quorum.clone(),
        reason: "recovery quorum compromised".into(),
    };
    let amended = validator_with_release(
        &n,
        &adb,
        l1.clone(),
        &[(2, honest[1].block.hash())],
        vec![amendment.clone()],
    );
    for pkg in &honest {
        amended.apply_remote_block(pkg.clone()).await.unwrap();
    }
    let status = amended.status().await.unwrap();
    assert_eq!(status.height, 7);
    assert!(status.anchor_conflict.is_none());
    assert_eq!(status.anchored_height, Some(2));

    let anchoring = amended.anchoring_status().await.unwrap();
    assert_eq!(anchoring.anchor_keys, vec![hex::encode(signer(KEY_D))]);
    assert_eq!(
        anchoring.recovery_key,
        Some(hex::encode(new_quorum.output_key().unwrap()))
    );
    assert!(
        anchoring.recoveries.is_empty(),
        "the attacker's recovery is void"
    );
    assert_eq!(anchoring.amendments.len(), 1);
    assert_eq!(anchoring.amendments[0].hash, hex::encode(amendment.hash()));
    assert_eq!(anchoring.amendments[0].revoke_from_l1, 1004);

    // From now on only D counts: an A or C anchor is ignored, a D anchor is enforced, and a
    // recovery spending the genesis script is ignored.
    l1.set_height(1120);
    l1.register_anchor(anchor(&forged[4], 1011, KEY_A, 0x71));
    l1.register_anchor(anchor(&forged[2], 1012, KEY_C, 0x72));
    l1.register_recovery(recovery(r0, KEY_C, r0, 1013, 0, 0x73));
    l1.register_anchor(anchor(&honest[5], 1014, KEY_D, 0x74));
    amended.apply_remote_block(honest[6].clone()).await.ok();
    let status = amended.status().await.unwrap();
    assert!(
        status.anchor_conflict.is_none(),
        "{:?}",
        status.anchor_conflict
    );
    assert_eq!(status.anchored_height, Some(6));
    assert!(
        amended
            .anchoring_status()
            .await
            .unwrap()
            .recoveries
            .is_empty()
    );

    old.shutdown().await;
    amended.shutdown().await;
}
