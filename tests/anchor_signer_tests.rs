//! R8b: remote anchor signers (PROTOCOL.md §5.2–§5.6, D34–D37, D40).
//!
//! - the signer's policy: exact anchor shape, bounded fee, bounded frequency (persisted), and
//!   the own node's verdict relayed;
//! - the own node's check: liveness, tip, block hash, roots, chain id, signer set in force and,
//!   for `QTRZ`, the epoch proof and the chain of ZK states a stateless node learns;
//! - the Bridge's round: collect from all, check every signature, grace after the threshold,
//!   random draw, one signer down still anchors, two down do not, a poisoned anchor is refused;
//! - over HTTP: Bearer token, typed refusals, private `/health`;
//! - end to end against a mock Esplora: the broadcast spends the 2-of-3 script with exactly two
//!   signatures, and a `QTRZ` that cannot gather the threshold falls back to `QTRX`.

use axum::extract::{Path as AxumPath, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use bitcoin::hashes::Hash;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};
use blockchain::adapters::anchor_signer::{
    AnchorCheckRequest, AnchorRefusal, AnchorSignRequest, AnchorSigner, AnchorSignerService,
    LocalSigner, RemoteSigner, RoundResult, RoundTiming, SignerLimits, SignerNode, SignerOutcome,
    catch_up_chain, collect_signatures, random_subset, serve_signer, signer_router,
};
use blockchain::adapters::bitcoin_taproot::{
    BitcoinNetwork, L1FundingUtxo, L1OutputMode, TaprootKeypair, build_unsigned_anchor_tx,
};
use blockchain::adapters::l1_settlement::{
    BitcoinEsploraSettlement, EsploraConfig, StaticL1Settlement,
};
use blockchain::adapters::node_actor::{
    NodeConfig, NodeHandle, spawn_node_actor, spawn_zk_prover_worker,
};
use blockchain::adapters::observability::QtreexoMetrics;
use blockchain::adapters::plonky3_prover::Plonky3BlockProver;
use blockchain::adapters::redb_store::RedbStore;
use blockchain::adapters::threshold_spend::{
    finalize_input, leaf_sighash, sign_leaf, verify_input, verify_leaf_signature,
};
use blockchain::domain::anchor::{AnchorRecord, AnchoringParams, RecoveryParams};
use blockchain::domain::anchor_recovery::SignerPolicy;
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::l1::L2AnchorCommitment;
use blockchain::domain::model::CommitteeConfig;
use blockchain::domain::model::DEFAULT_CHAIN_ID;
use blockchain::ports::settlement::{EpochProofSource, L1Settlement, NoEpochProofs};
use blockchain::ports::storage::StateRepository;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CHAIN: u32 = DEFAULT_CHAIN_ID;

fn kp(seed: u8) -> TaprootKeypair {
    TaprootKeypair::from_bytes(&[seed; 32]).unwrap()
}

fn x(seed: u8) -> [u8; 32] {
    kp(seed).x_only_public_key().unwrap().serialize()
}

fn policy() -> SignerPolicy {
    SignerPolicy::new(vec![x(1), x(2), x(3)], 2)
}

fn commitment(height: u64) -> L2AnchorCommitment {
    L2AnchorCommitment {
        chain_id: CHAIN,
        l2_height: height,
        l2_block_hash: [height as u8; 32],
        utreexo_root_hash: [0x11; 32],
        pegout_merkle_root: [0x22; 32],
        zk_anchor: None,
    }
}

fn funding(txid: u8, value: u64) -> L1FundingUtxo {
    L1FundingUtxo {
        txid: Txid::from_byte_array([txid; 32]),
        vout: 0,
        value_sats: value,
        script_pubkey: policy().script_pubkey().unwrap(),
    }
}

/// The honest anchor transaction of `c` spending `f`, and its signing request.
fn anchor(
    c: &L2AnchorCommitment,
    f: &L1FundingUtxo,
    fee: u64,
) -> (bitcoin::Transaction, AnchorSignRequest) {
    let (tx, _) = build_unsigned_anchor_tx(
        L1OutputMode::TaprootP2tr,
        f,
        c,
        fee,
        f.script_pubkey.clone(),
    )
    .unwrap();
    let req = AnchorSignRequest::new(&tx, &[f.to_prevout()], &policy(), c, &[]).unwrap();
    (tx, req)
}

fn with_tx(
    req: &AnchorSignRequest,
    tx: &bitcoin::Transaction,
    prevouts: &[TxOut],
) -> AnchorSignRequest {
    AnchorSignRequest::new(tx, prevouts, &policy(), &req.commitment, &[]).unwrap()
}

/// The signer's own node, with a scripted verdict.
struct FakeNode {
    verdict: Mutex<Result<(), AnchorRefusal>>,
    calls: Mutex<Vec<AnchorCheckRequest>>,
}

impl FakeNode {
    fn ok() -> Arc<Self> {
        Arc::new(Self {
            verdict: Mutex::new(Ok(())),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn set(&self, verdict: Result<(), AnchorRefusal>) {
        *self.verdict.lock().unwrap() = verdict;
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl SignerNode for FakeNode {
    fn check(&self, req: &AnchorCheckRequest) -> Result<(), AnchorRefusal> {
        self.calls.lock().unwrap().push(req.clone());
        self.verdict.lock().unwrap().clone()
    }
}

fn open_limits() -> SignerLimits {
    SignerLimits {
        max_fee_sats: 5_000,
        max_feerate: 50,
        min_resign_secs: 0,
        min_interval_secs: 0,
    }
}

fn service(seed: u8, node: Arc<FakeNode>, limits: SignerLimits) -> AnchorSignerService {
    AnchorSignerService::new(&kp(seed), limits, node, None).unwrap()
}

#[test]
fn the_signer_signs_only_the_exact_anchor_shape() {
    let c = commitment(10);
    let f = funding(0x70, 10_000);
    let (tx, req) = anchor(&c, &f, 1_000);
    let node = FakeNode::ok();
    let s = service(1, node.clone(), open_limits());

    let (key, sig) = s.sign(&req).unwrap();
    assert_eq!(key, x(1));
    let msg = leaf_sighash(&tx, 0, &[f.to_prevout()], &policy()).unwrap();
    assert!(verify_leaf_signature(&msg, &key, &sig));
    let asked = node.calls.lock().unwrap()[0].clone();
    assert_eq!(asked.commitment, c);
    assert_eq!(
        asked.policy_output_key,
        hex::encode(policy().output_key().unwrap())
    );

    let fresh = || service(1, FakeNode::ok(), open_limits());
    let refused = |r: &AnchorSignRequest| fresh().sign(r).unwrap_err();

    // A key outside the requested policy.
    assert_eq!(
        service(9, FakeNode::ok(), open_limits())
            .sign(&req)
            .unwrap_err(),
        AnchorRefusal::KeyNotInPolicy
    );
    // Another request version.
    let mut v = req.clone();
    v.version = 9;
    assert!(matches!(refused(&v), AnchorRefusal::Malformed { .. }));
    // A second input.
    let mut two = tx.clone();
    two.input.push(TxIn {
        previous_output: OutPoint::new(Txid::from_byte_array([0x71; 32]), 0),
        script_sig: ScriptBuf::new(),
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        witness: Witness::new(),
    });
    assert_eq!(
        refused(&with_tx(&req, &two, &[f.to_prevout(), f.to_prevout()])),
        AnchorRefusal::InputCount
    );
    // An input of another script.
    let foreign = TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: kp(9).p2tr_script_pubkey().unwrap(),
    };
    assert_eq!(
        refused(&with_tx(&req, &tx, &[foreign])),
        AnchorRefusal::ForeignInput
    );
    let outputs = |t: &bitcoin::Transaction| with_tx(&req, t, &[f.to_prevout()]);
    // An extra output.
    let mut extra = tx.clone();
    extra.output.push(TxOut {
        value: Amount::from_sat(600),
        script_pubkey: kp(9).p2tr_script_pubkey().unwrap(),
    });
    assert!(matches!(
        refused(&outputs(&extra)),
        AnchorRefusal::UnexpectedOutputs { .. }
    ));
    // Value moved into the commitment output (anyone who learns the leaf can spend it).
    let mut fat = tx.clone();
    fat.output[0].value = Amount::from_sat(5_000);
    fat.output[2].value = Amount::from_sat(fat.output[2].value.to_sat() - 4_454);
    assert!(matches!(
        refused(&outputs(&fat)),
        AnchorRefusal::UnexpectedOutputs { .. }
    ));
    // The transaction anchors another height than the commitment asked about.
    let (other_tx, _) = anchor(&commitment(11), &f, 1_000);
    assert!(matches!(
        refused(&outputs(&other_tx)),
        AnchorRefusal::UnexpectedOutputs { .. }
    ));
    // Change to someone else.
    let mut stolen = tx.clone();
    stolen.output[2].script_pubkey = kp(9).p2tr_script_pubkey().unwrap();
    assert!(matches!(
        refused(&outputs(&stolen)),
        AnchorRefusal::UnexpectedOutputs { .. }
    ));
    // Each half of the input rule alone: two inputs with one prevout, one input with two.
    assert_eq!(
        refused(&with_tx(&req, &two, &[f.to_prevout()])),
        AnchorRefusal::InputCount
    );
    assert_eq!(
        refused(&with_tx(&req, &tx, &[f.to_prevout(), f.to_prevout()])),
        AnchorRefusal::InputCount
    );
    // Each output on its own: the commitment output or the OP_RETURN of another height, and
    // an OP_RETURN that burns value.
    let detail_has = |r: AnchorRefusal, what: &str| matches!(&r, AnchorRefusal::UnexpectedOutputs { detail } if detail.contains(what));
    let mut commit_only = tx.clone();
    commit_only.output[0].script_pubkey = other_tx.output[0].script_pubkey.clone();
    assert!(detail_has(refused(&outputs(&commit_only)), "output 0"));
    let mut op_return_only = tx.clone();
    op_return_only.output[1].script_pubkey = other_tx.output[1].script_pubkey.clone();
    assert!(detail_has(refused(&outputs(&op_return_only)), "output 1"));
    let mut burning = tx.clone();
    burning.output[1].value = Amount::from_sat(500);
    burning.output[2].value = Amount::from_sat(burning.output[2].value.to_sat() - 500);
    assert!(detail_has(refused(&outputs(&burning)), "output 1"));
    // The honest P2MR (BIP-360) anchor of the same commitment is signed too.
    let (p2mr, _) = build_unsigned_anchor_tx(
        L1OutputMode::Bip360P2mr,
        &f,
        &c,
        1_000,
        f.script_pubkey.clone(),
    )
    .unwrap();
    assert_ne!(p2mr.output[0].script_pubkey, tx.output[0].script_pubkey);
    fresh().sign(&outputs(&p2mr)).unwrap();

    // Rule 2: fee and feerate.
    let tight = |max_fee_sats, max_feerate| SignerLimits {
        max_fee_sats,
        max_feerate,
        ..open_limits()
    };
    assert_eq!(
        service(1, FakeNode::ok(), tight(999, 50))
            .sign(&req)
            .unwrap_err(),
        AnchorRefusal::FeeTooHigh {
            fee_sats: 1_000,
            max_sats: 999
        }
    );
    assert!(matches!(
        service(1, FakeNode::ok(), tight(5_000, 2))
            .sign(&req)
            .unwrap_err(),
        AnchorRefusal::FeerateTooHigh { max: 2, .. }
    ));
    // The bounds are inclusive.
    service(1, FakeNode::ok(), tight(1_000, 50))
        .sign(&req)
        .unwrap();
    // The feerate is the one of the signed transaction (m signatures in the witness), rounded
    // up.
    let mut signed = tx.clone();
    let sigs = vec![
        fresh().sign(&req).unwrap(),
        service(2, FakeNode::ok(), open_limits())
            .sign(&req)
            .unwrap(),
    ];
    finalize_input(&mut signed, 0, &[f.to_prevout()], &policy(), &sigs).unwrap();
    let vsize = signed.vsize() as u64;
    assert_ne!(
        1_000 % vsize,
        0,
        "a fractional feerate tells ceil from floor"
    );
    let feerate = 1_000u64.div_ceil(vsize);
    service(1, FakeNode::ok(), tight(5_000, feerate))
        .sign(&req)
        .unwrap();
    assert_eq!(
        service(1, FakeNode::ok(), tight(5_000, feerate - 1))
            .sign(&req)
            .unwrap_err(),
        AnchorRefusal::FeerateTooHigh {
            feerate,
            max: feerate - 1
        }
    );

    // Rules 3–5: the own node's verdict is the signer's.
    let poisoned = FakeNode::ok();
    poisoned.set(Err(AnchorRefusal::BlockHashMismatch));
    assert_eq!(
        service(1, poisoned, open_limits()).sign(&req).unwrap_err(),
        AnchorRefusal::BlockHashMismatch
    );
}

#[test]
fn the_signer_bounds_its_frequency_and_persists_it() {
    let dir = std::env::temp_dir().join(format!("qtreexo-signer-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state: PathBuf = dir.join("signer.state.json");
    let limits = SignerLimits {
        min_resign_secs: 600,
        min_interval_secs: 60,
        ..open_limits()
    };
    let node = FakeNode::ok();
    let open = |node: Arc<FakeNode>| {
        AnchorSignerService::new(&kp(2), limits, node, Some(state.clone())).unwrap()
    };
    let s = open(node.clone());
    let req = |h: u64, input: u8| anchor(&commitment(h), &funding(input, 10_000), 1_000).1;

    s.sign_at(&req(10, 0xa0), 1_000).unwrap();
    assert_eq!(
        s.sign_at(&req(9, 0xa0), 1_001).unwrap_err(),
        AnchorRefusal::HeightBelowLast {
            height: 9,
            last: 10
        }
    );
    // The same height spending the same output conflicts with the first signature (only one
    // confirms): a QTRX fallback or an RBF is signed right away.
    s.sign_at(&req(10, 0xa0), 1_001).unwrap();
    assert_eq!(
        s.sign_at(&req(10, 0xb0), 1_002).unwrap_err(),
        AnchorRefusal::ResignTooSoon {
            height: 10,
            elapsed_secs: 1,
            min_secs: 600
        }
    );
    assert_eq!(
        s.sign_at(&req(20, 0xa0), 1_030).unwrap_err(),
        AnchorRefusal::TooFrequent {
            elapsed_secs: 30,
            min_secs: 60
        }
    );
    let before = node.calls();
    s.sign_at(&req(10, 0xb0), 1_601).unwrap();
    assert_eq!(
        node.calls(),
        before + 1,
        "rule 6 refusals never reach the node"
    );

    // The state survives a restart.
    drop(s);
    let s = open(FakeNode::ok());
    assert_eq!(s.state().last_height, Some(10));
    assert!(matches!(
        s.sign_at(&req(10, 0xc0), 1_602).unwrap_err(),
        AnchorRefusal::ResignTooSoon { .. }
    ));
    s.sign_at(&req(20, 0xc0), 1_700).unwrap();
    // A new height forgets the inputs of the previous one: re-signing height 30 with the
    // output signed for height 20 is not a conflicting transaction.
    s.sign_at(&req(30, 0xd0), 1_800).unwrap();
    assert!(matches!(
        s.sign_at(&req(30, 0xc0), 1_801).unwrap_err(),
        AnchorRefusal::ResignTooSoon { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_catch_up_chain_is_contiguous_and_bounded() {
    let ends = |chain: Vec<blockchain::ports::zk_prover::ZkEpochProof>| {
        chain
            .iter()
            .map(|p| (p.public_inputs.start_height, p.public_inputs.end_height))
            .collect::<Vec<_>>()
    };
    // Only the proofs that continue the chain from `known`, in order.
    assert_eq!(
        ends(catch_up_chain(
            vec![ranged_proof(3, 4), ranged_proof(1, 2), ranged_proof(5, 6)],
            0
        )),
        vec![(1, 2)]
    );
    assert_eq!(
        ends(catch_up_chain(
            vec![ranged_proof(1, 4), ranged_proof(5, 8), ranged_proof(9, 9)],
            4
        )),
        vec![(5, 8), (9, 9)]
    );
    // At most 8 proofs per request; a longer gap advances over several rounds.
    let long: Vec<_> = (1..=12).map(|h| ranged_proof(h, h)).collect();
    let chain = ends(catch_up_chain(long, 0));
    assert_eq!(chain.len(), 8);
    assert_eq!(chain.last(), Some(&(8, 8)));
}

/// An in-process signer service seen as the Bridge sees a remote one.
struct ServiceSigner(Arc<AnchorSignerService>, &'static str);

impl AnchorSigner for ServiceSigner {
    fn label(&self) -> String {
        self.1.into()
    }
    fn request(&self, req: &AnchorSignRequest, _timeout: Duration) -> SignerOutcome {
        match self.0.sign(req) {
            Ok(sig) => SignerOutcome::Signed(sig),
            Err(r) => SignerOutcome::Refused(r),
        }
    }
}

/// Unreachable, slow or lying signers.
enum Bad {
    Down,
    Slow(Duration, u8),
    Liar(u8),
    /// A valid BIP-340 signature of the right sighash, by a key outside the policy.
    Outsider(u8),
}

impl AnchorSigner for Bad {
    fn label(&self) -> String {
        "bad".into()
    }
    fn request(&self, req: &AnchorSignRequest, t: Duration) -> SignerOutcome {
        match self {
            Bad::Down => SignerOutcome::Failed("connection refused".into()),
            Bad::Slow(d, seed) => {
                std::thread::sleep(*d);
                LocalSigner::new(kp(*seed)).unwrap().request(req, t)
            }
            Bad::Liar(seed) => SignerOutcome::Signed((x(*seed), [7u8; 64])),
            Bad::Outsider(seed) => {
                let policy = req.signer_policy().unwrap();
                let msg =
                    leaf_sighash(&req.tx().unwrap(), 0, &req.prevouts().unwrap(), &policy).unwrap();
                let secp = bitcoin::secp256k1::Secp256k1::new();
                let own = SignerPolicy::new(vec![x(*seed)], 1);
                let keypair = kp(*seed).to_secp_keypair(&secp).unwrap();
                SignerOutcome::Signed(sign_leaf(&msg, &own, &keypair).unwrap())
            }
        }
    }
}

#[test]
fn the_bridge_collects_draws_and_needs_the_threshold() {
    let c = commitment(10);
    let f = funding(0x70, 10_000);
    let (tx, req) = anchor(&c, &f, 1_000);
    let prevouts = [f.to_prevout()];
    let msg = leaf_sighash(&tx, 0, &prevouts, &policy()).unwrap();
    let p = policy();
    let timing = RoundTiming {
        timeout: Duration::from_secs(5),
        grace: Duration::from_secs(5),
    };
    let honest = |seed: u8, node: Arc<FakeNode>| -> Arc<dyn AnchorSigner> {
        Arc::new(ServiceSigner(
            Arc::new(service(seed, node, open_limits())),
            "honest",
        ))
    };
    let round = |signers: Vec<Arc<dyn AnchorSigner>>, timing: RoundTiming| {
        let shared = Arc::new(req.clone());
        let reqs: Vec<_> = signers.iter().map(|_| shared.clone()).collect();
        collect_signatures(&signers, &reqs, &msg, &p, timing)
    };
    let finalize = |sigs: Vec<([u8; 32], [u8; 64])>| {
        let mut signed = tx.clone();
        let chosen = random_subset(sigs, 2);
        blockchain::adapters::threshold_spend::finalize_input(
            &mut signed,
            0,
            &prevouts,
            &p,
            &chosen,
        )
        .unwrap();
        verify_input(&signed, 0, &prevouts, &p).unwrap();
        chosen.into_iter().map(|(k, _)| k).collect::<Vec<_>>()
    };

    // All three sign; over many draws each subset appears (D40).
    let all = round(
        vec![
            honest(1, FakeNode::ok()),
            honest(2, FakeNode::ok()),
            honest(3, FakeNode::ok()),
        ],
        timing,
    );
    assert_eq!(all.signatures.len(), 3);
    assert!(all.results.iter().all(|r| r == &Some(RoundResult::Ok)));
    let mut subsets = std::collections::BTreeMap::<Vec<[u8; 32]>, u32>::new();
    for _ in 0..300 {
        let mut keys = finalize(all.signatures.clone());
        keys.sort_unstable();
        *subsets.entry(keys).or_default() += 1;
    }
    assert_eq!(subsets.len(), 3, "every 2-of-3 subset is drawn");
    assert!(
        subsets.values().all(|n| *n > 50),
        "close to uniform: {subsets:?}"
    );

    // One signer down and a liar: the two honest ones still anchor.
    let one_down = round(
        vec![
            honest(1, FakeNode::ok()),
            Arc::new(Bad::Down),
            Arc::new(Bad::Liar(2)),
            honest(3, FakeNode::ok()),
        ],
        timing,
    );
    assert_eq!(one_down.signatures.len(), 2);
    assert_eq!(
        one_down.results[1],
        Some(RoundResult::Unreachable("connection refused".into()))
    );
    assert_eq!(one_down.results[2], Some(RoundResult::Invalid));
    finalize(one_down.signatures);

    // A valid signature by a key outside the policy, and the same key twice, count once.
    let odd = round(
        vec![
            honest(1, FakeNode::ok()),
            Arc::new(Bad::Outsider(9)),
            honest(1, FakeNode::ok()),
        ],
        timing,
    );
    assert_eq!(odd.signatures.len(), 1);
    assert_eq!(odd.results[1], Some(RoundResult::Invalid));
    assert_eq!(
        odd.results
            .iter()
            .filter(|r| **r == Some(RoundResult::Invalid))
            .count(),
        2
    );

    // Two down: below the threshold.
    let two_down = round(
        vec![
            honest(1, FakeNode::ok()),
            Arc::new(Bad::Down),
            Arc::new(Bad::Down),
        ],
        timing,
    );
    assert_eq!(two_down.signatures.len(), 1);

    // A poisoned anchor: every own node disagrees, nobody signs.
    let poisoned = || {
        let n = FakeNode::ok();
        n.set(Err(AnchorRefusal::HeightAboveTip { height: 10, tip: 9 }));
        n
    };
    let refused = round(
        vec![
            honest(1, poisoned()),
            honest(2, poisoned()),
            honest(3, poisoned()),
        ],
        timing,
    );
    assert!(refused.signatures.is_empty());
    assert!(refused.results.iter().all(|r| matches!(
        r,
        Some(RoundResult::Refused(AnchorRefusal::HeightAboveTip { .. }))
    )));

    // A signer slower than the grace after the threshold is left out; one inside it is in.
    let started = Instant::now();
    let graced = round(
        vec![
            honest(1, FakeNode::ok()),
            honest(2, FakeNode::ok()),
            Arc::new(Bad::Slow(Duration::from_secs(4), 3)),
        ],
        RoundTiming {
            timeout: Duration::from_secs(10),
            grace: Duration::from_millis(300),
        },
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the round ends with the grace"
    );
    assert_eq!(graced.signatures.len(), 2);
    assert_eq!(graced.results[2], Some(RoundResult::Timeout));
    let inside = round(
        vec![
            honest(1, FakeNode::ok()),
            honest(2, FakeNode::ok()),
            Arc::new(Bad::Slow(Duration::from_millis(200), 3)),
        ],
        RoundTiming {
            timeout: Duration::from_secs(10),
            grace: Duration::from_secs(3),
        },
    );
    assert_eq!(
        inside.signatures.len(),
        3,
        "a slow signer inside the grace takes part in the draw"
    );
}

async fn spawn_signer(seed: u8, node: Arc<FakeNode>, token: Option<&str>) -> String {
    let svc = Arc::new(service(seed, node, open_limits()));
    let router = signer_router(svc, token, Arc::new(QtreexoMetrics::from_global()), None);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(serve_signer(listener, router, None, std::future::pending()));
    url
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_signers_answer_over_http_with_a_bearer_token() {
    let c = commitment(10);
    let f = funding(0x70, 10_000);
    let (_, req) = anchor(&c, &f, 1_000);
    let node = FakeNode::ok();
    let url = spawn_signer(1, node.clone(), Some("s3cret")).await;
    let ask = |token: Option<&str>| {
        let signer = RemoteSigner::new(&url, token.map(String::from)).unwrap();
        let req = req.clone();
        tokio::task::spawn_blocking(move || signer.request(&req, Duration::from_secs(5)))
    };
    assert!(
        matches!(ask(Some("s3cret")).await.unwrap(), SignerOutcome::Signed((k, _)) if k == x(1))
    );
    assert_eq!(
        ask(None).await.unwrap(),
        SignerOutcome::Failed("HTTP 401".into())
    );
    assert_eq!(
        ask(Some("wrong")).await.unwrap(),
        SignerOutcome::Failed("HTTP 401".into())
    );
    node.set(Err(AnchorRefusal::ZkStateGap { known_height: 64 }));
    assert_eq!(
        ask(Some("s3cret")).await.unwrap(),
        SignerOutcome::Refused(AnchorRefusal::ZkStateGap { known_height: 64 })
    );
    // `/health` answers on loopback (and only there without the token).
    let health = bitreq::get(format!("{url}/health")).send().unwrap();
    assert_eq!(health.status_code, 200);
    assert!(health.as_str().unwrap().contains(&hex::encode(x(1))));
    assert!(RemoteSigner::new("ftp://x", None).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_signer_drill_passes_only_when_every_signer_refuses() {
    let honest = FakeNode::ok();
    honest.set(Err(AnchorRefusal::HeightAboveTip {
        height: 999_999,
        tip: 10,
    }));
    let a = spawn_signer(1, honest.clone(), Some("t1")).await;
    let b = spawn_signer(2, honest.clone(), Some("t2")).await;
    let drill = |urls: Vec<String>, tokens: &[&str]| {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_blockchain"));
        cmd.args(["--chain-id", "0x51545354", "anchoring", "signer-drill"]);
        for u in urls {
            cmd.args(["--signer", &u]);
        }
        for t in tokens {
            cmd.args(["--signer-token", t]);
        }
        cmd.args(["--policy", &policy().to_string(), "--l2-height", "999999"]);
        tokio::task::spawn_blocking(move || cmd.output().unwrap())
    };
    let out = drill(vec![a.clone(), b.clone()], &["t1", "t2"])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert_eq!(stdout.matches("refused: height_above_tip").count(), 2);
    // The poisoned commitment reached each own node with the drill's chain id and height.
    let seen = honest.calls.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|r| r.commitment.chain_id == 0x5154_5354
        && r.commitment.l2_height == 999_999
        && r.commitment.l2_block_hash != [0; 32]));
    // A signer whose policy is broken (its node approves anything) fails the drill.
    let broken = spawn_signer(3, FakeNode::ok(), Some("t3")).await;
    let out = drill(vec![a.clone(), broken.clone()], &["t1", "t3"])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!out.status.success());
    assert!(stdout.contains(&format!("{broken}: SIGNED")), "{stdout}");
    // A drill that no signer answered proves nothing; a token count mismatch is rejected.
    let out = drill(vec![a.clone()], &["nope"]).await.unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("failed: HTTP 401"));
    assert!(
        !drill(vec![a, b], &["t1", "t2", "t3"])
            .await
            .unwrap()
            .status
            .success()
    );
}

// --- The own node's check (rules 3–5) ------------------------------------------------------

fn committee() -> (CommitteeConfig, Vec<(u16, MlDsaSecretSeed)>) {
    let seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().unwrap().0)
        .collect();
    let pks = seeds.iter().map(|s| s.public_key()).collect();
    let voters = seeds
        .into_iter()
        .take(3)
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();
    (CommitteeConfig::bft(pks).unwrap(), voters)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "qtreexo-anchor-signer-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn check(
    node: &NodeHandle,
    c: &L2AnchorCommitment,
    key: [u8; 32],
    proofs: &[blockchain::ports::zk_prover::ZkEpochProof],
) -> Result<(), AnchorRefusal> {
    let proofs_hex = proofs
        .iter()
        .map(|p| hex::encode(postcard::to_allocvec(p).unwrap()))
        .collect();
    node.check_anchor_request(AnchorCheckRequest {
        commitment: c.clone(),
        policy_output_key: hex::encode(key),
        epoch_proofs_hex: proofs_hex,
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_own_node_checks_the_commitment_and_learns_the_zk_state_chain() {
    let dir = TempDir::new("node");
    let (committee, voters) = committee();
    let p = policy();
    let anchoring: blockchain::domain::anchor::AnchoringRules = AnchoringParams {
        signers: Some(p.clone()),
        max_gap_blocks: 4096,
        recovery: Some(RecoveryParams {
            keys: vec![x(7)],
            threshold: 1,
            max_revoke_l1_blocks: 144,
        }),
    }
    .into();

    // The Bridge proves 2-block epochs.
    let mut cfg = NodeConfig::bridge(dir.0.join("bridge.redb"));
    cfg.committee = Some(committee.clone());
    cfg.anchoring = anchoring.clone();
    cfg.zk_prover = Some(Arc::new(Plonky3BlockProver::new()));
    cfg.zk_epoch_blocks = 2;
    let bridge = spawn_node_actor(cfg).unwrap();
    let worker = spawn_zk_prover_worker(bridge.clone());
    let mut pkgs = Vec::new();
    for _ in 0..4 {
        pkgs.push(
            bridge
                .produce_block(Some([5; 32]), vec![], voters.clone(), [0; 32], 100)
                .await
                .unwrap(),
        );
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    let (p12, p34) = loop {
        if let (Some(a), Some(b)) = (
            bridge.get_zk_epoch_proof(1, 2).await.unwrap(),
            bridge.get_zk_epoch_proof(3, 4).await.unwrap(),
        ) {
            break (a, b);
        }
        assert!(Instant::now() < deadline, "epoch proofs");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    // A stateless validator next to the signer.
    let l1 = Arc::new(StaticL1Settlement::new(100));
    let mut cfg = NodeConfig::validator(dir.0.join("validator.redb"));
    cfg.committee = Some(committee);
    cfg.anchoring = anchoring;
    cfg.l1_settlement = l1.clone();
    let validator = spawn_node_actor(cfg).unwrap();
    for pkg in &pkgs {
        validator.apply_remote_block(pkg.clone()).await.unwrap();
    }
    let key = p.output_key().unwrap();

    let qtrx = bridge.build_anchor_commitment(Some(3)).await.unwrap();
    assert!(qtrx.zk_anchor.is_none());
    assert_eq!(check(&validator, &qtrx, key, &[]).await, Ok(()));
    let tamper = |f: &dyn Fn(&mut L2AnchorCommitment)| {
        let mut c = qtrx.clone();
        f(&mut c);
        c
    };
    assert_eq!(
        check(&validator, &tamper(&|c| c.l2_height = 5), key, &[]).await,
        Err(AnchorRefusal::HeightAboveTip { height: 5, tip: 4 })
    );
    assert_eq!(
        check(&validator, &tamper(&|c| c.l2_block_hash[0] ^= 1), key, &[]).await,
        Err(AnchorRefusal::BlockHashMismatch)
    );
    assert_eq!(
        check(
            &validator,
            &tamper(&|c| c.utreexo_root_hash[0] ^= 1),
            key,
            &[]
        )
        .await,
        Err(AnchorRefusal::UtreexoRootMismatch)
    );
    assert_eq!(
        check(
            &validator,
            &tamper(&|c| c.pegout_merkle_root[0] ^= 1),
            key,
            &[]
        )
        .await,
        Err(AnchorRefusal::PegoutRootMismatch)
    );
    assert!(matches!(
        check(&validator, &tamper(&|c| c.chain_id ^= 1), key, &[]).await,
        Err(AnchorRefusal::ChainIdMismatch { .. })
    ));
    let retired = SignerPolicy::new(vec![x(4)], 1).output_key().unwrap();
    assert_eq!(
        check(&validator, &qtrx, retired, &[]).await,
        Err(AnchorRefusal::RetiredSignerSet)
    );
    l1.set_anchor_scan_ready(false);
    assert_eq!(
        check(&validator, &qtrx, key, &[]).await,
        Err(AnchorRefusal::NodeNotLive)
    );
    l1.set_anchor_scan_ready(true);

    // QTRZ: the stateless node needs the chain of ZK states from genesis.
    let qtrz = bridge.build_anchor_commitment(Some(4)).await.unwrap();
    assert!(qtrz.zk_anchor.is_some());
    assert_eq!(
        check(&validator, &qtrz, key, &[]).await,
        Err(AnchorRefusal::EpochProofMissing)
    );
    assert_eq!(
        check(&validator, &qtrz, key, std::slice::from_ref(&p34)).await,
        Err(AnchorRefusal::ZkStateGap { known_height: 0 })
    );
    // A forged new state continues the known chain: only the STARK catches it, and the
    // forged state is not learned.
    let mut forged_new = p34.clone();
    forged_new.public_inputs.new_zk_state.next_leaf_index += 1;
    assert!(matches!(
        check(&validator, &qtrz, key, &[p12.clone(), forged_new]).await,
        Err(AnchorRefusal::ZkProofInvalid { .. })
    ));
    let mut bad_ext = qtrz.clone();
    bad_ext.zk_anchor.as_mut().unwrap().new_next_leaf_index += 1;
    assert_eq!(
        check(&validator, &bad_ext, key, &[p12.clone(), p34.clone()]).await,
        Err(AnchorRefusal::ZkExtensionMismatch)
    );
    // The catch-up above already taught it the chain: the current proof alone now suffices.
    assert_eq!(
        check(&validator, &qtrz, key, std::slice::from_ref(&p34)).await,
        Ok(())
    );
    // A proof whose state does not extend the chain.
    let mut forged = p34.clone();
    forged.public_inputs.prev_zk_state.next_leaf_index += 1;
    assert_eq!(
        check(&validator, &qtrz, key, std::slice::from_ref(&forged)).await,
        Err(AnchorRefusal::ZkStateMismatch)
    );
    // A stateful node knows the chain already.
    assert_eq!(
        check(&bridge, &qtrz, key, std::slice::from_ref(&p34)).await,
        Ok(())
    );
    // A node in anchor conflict (an authorized anchor contradicts its chain) signs nothing.
    l1.register_anchor(AnchorRecord {
        l2_height: 3,
        l2_block_hash: [0xee; 32],
        l1_height: 90,
        l1_txid: [0x33; 32],
        signer: key,
    });
    assert_eq!(
        check(&validator, &qtrx, key, &[]).await,
        Err(AnchorRefusal::AnchorConflict)
    );

    worker.shutdown();
    validator.shutdown().await;
    bridge.shutdown().await;

    // The Bridge's store: epoch proofs by end height, and the latest known ZK state.
    let store = RedbStore::open(dir.0.join("bridge.redb")).unwrap();
    let ending = |after, up_to| {
        store
            .zk_epoch_proofs_ending_in(after, up_to)
            .unwrap()
            .iter()
            .map(|p| p.public_inputs.end_height)
            .collect::<Vec<_>>()
    };
    assert_eq!(ending(0, 4), vec![2, 4]);
    assert_eq!(ending(1, 4), vec![2, 4]);
    assert_eq!(ending(2, 4), vec![4]);
    assert_eq!(ending(2, 3), Vec::<u64>::new());
    assert_eq!(ending(4, 4), Vec::<u64>::new());
    assert_eq!(store.latest_zk_state_root_at_or_below(3).unwrap(), Some(3));
    assert_eq!(store.latest_zk_state_root_at_or_below(99).unwrap(), Some(4));
}

// --- End to end: Bridge + 3 remote signers + mock Esplora ----------------------------------

#[derive(Default)]
struct Esplora {
    utxo: Option<serde_json::Value>,
    broadcast: Vec<String>,
}

type Shared = Arc<Mutex<Esplora>>;

async fn tip() -> String {
    "1000".into()
}

async fn utxos(
    State(s): State<Shared>,
    AxumPath(_a): AxumPath<String>,
) -> Json<Vec<serde_json::Value>> {
    Json(s.lock().unwrap().utxo.iter().cloned().collect())
}

async fn broadcast(State(s): State<Shared>, body: String) -> String {
    let raw = hex::decode(body.trim()).unwrap();
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).unwrap();
    s.lock().unwrap().broadcast.push(body);
    tx.compute_txid().to_string()
}

struct Proofs(Vec<blockchain::ports::zk_prover::ZkEpochProof>);

/// An epoch proof with only its range filled (the Bridge picks chains by range; the fake own
/// node below decides by the number of proofs it receives).
fn ranged_proof(start: u64, end: u64) -> blockchain::ports::zk_prover::ZkEpochProof {
    use blockchain::ports::zk_prover::{ZkAccumulatorState, ZkEpochProof, ZkEpochPublicInputs};
    let state = ZkAccumulatorState {
        root: [0; 8],
        next_leaf_index: 0,
    };
    ZkEpochProof {
        version: 1,
        public_inputs: ZkEpochPublicInputs {
            start_height: start,
            end_height: end,
            first_prev_block_hash: [0; 32],
            last_block_hash: [0; 32],
            last_utreexo_root_hash: [0; 32],
            last_l1_anchor_height: 0,
            prev_zk_state: state,
            new_zk_state: state,
            total_coinbase: 0,
            total_fees: 0,
            total_pegin: 0,
            total_pegout: 0,
            total_tx_in: 0,
            total_tx_out: 0,
            tx_io_commitment: [0; 8],
        },
        trace_rows: 0,
        proving_time_ms: 0,
        proof_bytes: Vec::new(),
    }
}

/// An own node that knows the ZK state chain only up to `known` and learns it from a request
/// carrying the epochs after it.
struct LaggingNode {
    known: Mutex<u64>,
    seen: Mutex<Vec<usize>>,
}

impl SignerNode for LaggingNode {
    fn check(&self, req: &AnchorCheckRequest) -> Result<(), AnchorRefusal> {
        let proofs = blockchain::adapters::anchor_signer::decode_proofs(&req.epoch_proofs_hex)?;
        self.seen.lock().unwrap().push(proofs.len());
        let mut known = self.known.lock().unwrap();
        let first = proofs
            .first()
            .map(|p| p.public_inputs.start_height)
            .unwrap_or(0);
        if first != *known + 1 {
            return Err(AnchorRefusal::ZkStateGap {
                known_height: *known,
            });
        }
        *known = proofs.last().unwrap().public_inputs.end_height;
        Ok(())
    }
}

impl EpochProofSource for Proofs {
    fn epoch_proofs_ending_in(
        &self,
        after: u64,
        up_to: u64,
    ) -> Vec<blockchain::ports::zk_prover::ZkEpochProof> {
        self.0
            .iter()
            .filter(|p| p.public_inputs.end_height > after && p.public_inputs.end_height <= up_to)
            .cloned()
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridge_anchors_with_remote_signers_and_falls_back_to_qtrx() {
    let state: Shared = Arc::new(Mutex::new(Esplora {
        utxo: Some(serde_json::json!({
            "txid": Txid::from_byte_array([0x70; 32]).to_string(),
            "vout": 0,
            "status": { "confirmed": true, "block_height": 900 },
            "value": 10_000u64
        })),
        broadcast: Vec::new(),
    }));
    let app = Router::new()
        .route("/blocks/tip/height", get(tip))
        .route("/address/{a}/utxo", get(utxos))
        .route("/tx", post(broadcast))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let esplora = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let nodes = [FakeNode::ok(), FakeNode::ok(), FakeNode::ok()];
    let mut urls = Vec::new();
    for (i, n) in nodes.iter().enumerate() {
        urls.push(spawn_signer(i as u8 + 1, n.clone(), Some("t")).await);
    }
    // The third signer points at a port nobody listens on once dropped.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let settlement = |signers: &[&String]| {
        let mut cfg = EsploraConfig::new(esplora.clone(), BitcoinNetwork::Regtest, CHAIN);
        cfg.anchor_policies = vec![policy()];
        cfg.remote_signers = signers
            .iter()
            .map(|u| {
                Arc::new(RemoteSigner::new(u, Some("t".into())).unwrap()) as Arc<dyn AnchorSigner>
            })
            .collect();
        cfg.signer_timing = RoundTiming {
            timeout: Duration::from_secs(5),
            grace: Duration::from_millis(500),
        };
        Arc::new(BitcoinEsploraSettlement::new(cfg).unwrap())
    };
    let publish = |s: Arc<BitcoinEsploraSettlement>, c: L2AnchorCommitment, proofs: Proofs| {
        tokio::task::spawn_blocking(move || s.publish_anchor_commitment(&c, &proofs))
    };
    let last_tx = || {
        let hex_tx = state.lock().unwrap().broadcast.last().cloned().unwrap();
        let tx: bitcoin::Transaction =
            bitcoin::consensus::deserialize(&hex::decode(hex_tx).unwrap()).unwrap();
        tx
    };
    let prevout = funding(0x70, 10_000).to_prevout();

    // One signer unreachable: the other two anchor, with exactly two signatures in the witness.
    let rec = publish(
        settlement(&[&urls[0], &urls[1], &dead]),
        commitment(10),
        Proofs(vec![]),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(rec.commitment, commitment(10));
    let tx = last_tx();
    verify_input(&tx, 0, std::slice::from_ref(&prevout), &policy()).unwrap();
    assert_eq!(tx.compute_txid().to_byte_array(), rec.bitcoin_txid);

    // Two unreachable: no anchor, no broadcast.
    let before = state.lock().unwrap().broadcast.len();
    let err = publish(
        settlement(&[&urls[0], &dead, &dead]),
        commitment(11),
        Proofs(vec![]),
    )
    .await
    .unwrap()
    .unwrap_err()
    .to_string();
    assert!(err.contains("1 of 2 anchor signatures"), "{err}");
    assert_eq!(state.lock().unwrap().broadcast.len(), before);

    // A poisoned anchor: every own node refuses, the Bridge cannot anchor it.
    for n in &nodes {
        n.set(Err(AnchorRefusal::BlockHashMismatch));
    }
    let err = publish(
        settlement(&[&urls[0], &urls[1], &urls[2]]),
        commitment(12),
        Proofs(vec![]),
    )
    .await
    .unwrap()
    .unwrap_err()
    .to_string();
    assert!(err.contains("block hash differs"), "{err}");

    // A QTRZ the signers cannot verify (here: the Bridge lost the proof) falls back to QTRX.
    for n in &nodes {
        n.set(Ok(()));
    }
    let mut qtrz = commitment(14);
    qtrz.zk_anchor = Some(blockchain::domain::l1::ZkL1AnchorExtension {
        epoch_start_height: 13,
        prev_zk_utxo_root: [1; 32],
        new_zk_utxo_root: [2; 32],
        new_next_leaf_index: 9,
        zk_proof_hash: [3; 32],
    });
    let rec = publish(
        settlement(&[&urls[0], &urls[1], &urls[2]]),
        qtrz,
        Proofs(vec![]),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(rec.commitment.zk_anchor.is_none(), "anchored as QTRX");
    assert_eq!(rec.commitment.l2_height, 14);
    verify_input(&last_tx(), 0, std::slice::from_ref(&prevout), &policy()).unwrap();

    // With all three signing, the Bridge draws which two go into the witness (D40). The
    // answers arrive in a fixed order (0, 100 and 200 ms): taking the first two would always
    // pick the same pair, while the draw shows every 2-of-3 subset.
    let ordered = {
        let mut cfg = EsploraConfig::new(esplora.clone(), BitcoinNetwork::Regtest, CHAIN);
        cfg.anchor_policies = vec![policy()];
        cfg.remote_signers = [0u64, 100, 200]
            .iter()
            .zip(1u8..)
            .map(|(ms, seed)| {
                Arc::new(Bad::Slow(Duration::from_millis(*ms), seed)) as Arc<dyn AnchorSigner>
            })
            .collect();
        cfg.signer_timing = RoundTiming {
            timeout: Duration::from_secs(5),
            grace: Duration::from_secs(2),
        };
        Arc::new(BitcoinEsploraSettlement::new(cfg).unwrap())
    };
    let mut subsets = std::collections::BTreeSet::new();
    for _ in 0..30 {
        publish(ordered.clone(), commitment(14), Proofs(vec![]))
            .await
            .unwrap()
            .unwrap();
        let tx = last_tx();
        verify_input(&tx, 0, std::slice::from_ref(&prevout), &policy()).unwrap();
        let used: Vec<bool> = tx.input[0]
            .witness
            .iter()
            .take(3)
            .map(|w| !w.is_empty())
            .collect();
        subsets.insert(used);
    }
    assert_eq!(subsets.len(), 3, "{subsets:?}");

    // QTRZ with two signers whose own (stateless) node lags in the ZK state chain: the Bridge
    // sends them the chain from where each one stands, and the anchor stays QTRZ.
    let lagging: Vec<Arc<LaggingNode>> = (0..2)
        .map(|_| {
            Arc::new(LaggingNode {
                known: Mutex::new(4),
                seen: Mutex::new(Vec::new()),
            })
        })
        .collect();
    let mut lag_urls = Vec::new();
    for (i, n) in lagging.iter().enumerate() {
        let svc = Arc::new(
            AnchorSignerService::new(&kp(i as u8 + 1), open_limits(), n.clone(), None).unwrap(),
        );
        let router = signer_router(svc, None, Arc::new(QtreexoMetrics::from_global()), None);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        lag_urls.push(format!("http://{}", l.local_addr().unwrap()));
        tokio::spawn(serve_signer(l, router, None, std::future::pending()));
    }
    let mut qtrz = commitment(16);
    qtrz.zk_anchor = Some(blockchain::domain::l1::ZkL1AnchorExtension {
        epoch_start_height: 15,
        prev_zk_utxo_root: [1; 32],
        new_zk_utxo_root: [2; 32],
        new_next_leaf_index: 9,
        zk_proof_hash: [3; 32],
    });
    let chain = Proofs(vec![
        ranged_proof(1, 4),
        ranged_proof(5, 8),
        ranged_proof(9, 14),
        ranged_proof(15, 16),
    ]);
    let s = {
        let mut cfg = EsploraConfig::new(esplora.clone(), BitcoinNetwork::Regtest, CHAIN);
        cfg.anchor_policies = vec![policy()];
        cfg.remote_signers = lag_urls
            .iter()
            .map(|u| Arc::new(RemoteSigner::new(u, None).unwrap()) as Arc<dyn AnchorSigner>)
            .collect();
        Arc::new(BitcoinEsploraSettlement::new(cfg).unwrap())
    };
    let rec = publish(s, qtrz.clone(), chain).await.unwrap().unwrap();
    assert_eq!(rec.commitment, qtrz, "still QTRZ after the catch-up");
    for n in &lagging {
        assert_eq!(
            *n.seen.lock().unwrap(),
            vec![1, 3],
            "current proof, then 5..=16"
        );
        assert_eq!(*n.known.lock().unwrap(), 16);
    }

    // The same key behind two endpoints: one signs at once, the other only after the
    // catch-up. It counts once, so the witness always gets two distinct keys.
    let mixed = {
        let mut cfg = EsploraConfig::new(esplora.clone(), BitcoinNetwork::Regtest, CHAIN);
        cfg.anchor_policies = vec![policy()];
        cfg.remote_signers = vec![
            Arc::new(RemoteSigner::new(&urls[0], Some("t".into())).unwrap())
                as Arc<dyn AnchorSigner>,
            Arc::new(RemoteSigner::new(&lag_urls[0], None).unwrap()),
            Arc::new(RemoteSigner::new(&lag_urls[1], None).unwrap()),
        ];
        Arc::new(BitcoinEsploraSettlement::new(cfg).unwrap())
    };
    for _ in 0..12 {
        for n in &lagging {
            *n.known.lock().unwrap() = 4;
        }
        let chain = Proofs(vec![
            ranged_proof(1, 4),
            ranged_proof(5, 8),
            ranged_proof(9, 14),
            ranged_proof(15, 16),
        ]);
        let rec = publish(mixed.clone(), qtrz.clone(), chain)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rec.commitment, qtrz);
        verify_input(&last_tx(), 0, std::slice::from_ref(&prevout), &policy()).unwrap();
    }

    // Without any signer the Bridge says which flag is missing.
    let none = {
        let cfg = EsploraConfig::new(esplora.clone(), BitcoinNetwork::Regtest, CHAIN);
        Arc::new(BitcoinEsploraSettlement::new(cfg).unwrap())
    };
    let err = tokio::task::spawn_blocking(move || {
        none.publish_anchor_commitment(&commitment(15), &NoEpochProofs)
    })
    .await
    .unwrap()
    .unwrap_err()
    .to_string();
    assert!(err.contains("--l1-anchor-signer"), "{err}");
}
