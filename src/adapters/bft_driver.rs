use crate::adapters::node_actor::{NodeError, NodeEvent, NodeHandle, NodeMode};
use crate::adapters::observability::{QtreexoMetrics, WireTraceContext};
use crate::adapters::p2p_network::P2pHandle;
use crate::domain::bft::{BftAction, BftEngine, BftMessage, BftStep, EquivocationEvidence};
use crate::domain::crypto::{Hash256, MlDsaSecretSeed};
use crate::domain::model::{BlockPackage, CommitteeConfig, OutPoint};
use libp2p::PeerId;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, watch};
use tokio::time::Instant;
use tracing::Instrument;
use tracing_opentelemetry::OpenTelemetrySpanExt;

const MAX_FUTURE_BFT_HEIGHTS: usize = 2;
const MAX_FUTURE_MSGS_PER_HEIGHT: usize = 64;

#[derive(Clone, Debug)]
pub struct BftDriverConfig {
    /// L2 chain id scoping every BFT digest (`--chain-id`).
    pub chain_id: u32,
    pub committee: CommitteeConfig,
    pub local_validator: Option<(u16, MlDsaSecretSeed)>,
    pub reward_to: Option<Hash256>,
    pub propose_interval_ms: u64,
    pub base_timeout_ms: u64,
    pub max_timeout_ms: u64,
    pub anchor_txid: Hash256,
    pub max_txs_per_block: usize,
    /// Extra time, beyond `propose_interval_ms`, a *stateless* proposer may wait for a
    /// candidate block from a trusted block builder (0 = never ask). The search starts when
    /// the Propose step begins, so builder latency overlaps the propose interval, and it is
    /// always cut off at 3/4 of the step timeout so the proposal can still be voted on.
    /// Stateless validators hold no UTXO set or mempool, so without a builder their blocks
    /// carry neither user transactions nor L1 Peg-Ins.
    pub block_builder_timeout_ms: u64,
    /// PeerIds of the trusted block builders (Bridges). Only these peers are asked for
    /// candidates; empty disables the builder path.
    pub block_builders: Vec<PeerId>,
}

impl BftDriverConfig {
    pub fn new(
        chain_id: u32,
        committee: CommitteeConfig,
        local_validator: Option<(u16, MlDsaSecretSeed)>,
    ) -> Self {
        Self {
            chain_id,
            committee,
            local_validator,
            reward_to: None,
            propose_interval_ms: 500,
            base_timeout_ms: 2_000,
            max_timeout_ms: 15_000,
            anchor_txid: [0u8; 32],
            max_txs_per_block: 1_000,
            block_builder_timeout_ms: 0,
            block_builders: Vec::new(),
        }
    }
}

#[derive(Clone)]
pub struct BftDriverHandle {
    equivocations: Arc<Mutex<Vec<EquivocationEvidence>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl BftDriverHandle {
    pub fn equivocations(&self) -> Vec<EquivocationEvidence> {
        self.equivocations
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Background search for a builder candidate for one `(height, round)`, started when the
/// local Propose step begins. Aborted when dropped (state moved on).
struct BuilderPrefetch {
    height: u64,
    round: u32,
    deadline: Instant,
    task: tokio::task::JoinHandle<Option<BlockPackage>>,
}

impl Drop for BuilderPrefetch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct BuilderRequest {
    builders: Vec<PeerId>,
    reward_to: Option<Hash256>,
    anchor_txid: Hash256,
    max_txs: u32,
}

/// Latest moment a builder candidate is still useful: `propose_interval + builder_timeout`,
/// but never past 3/4 of the step timeout (the proposal must still propagate and collect
/// votes) and never before the regular propose time.
fn builder_deadline(config: &BftDriverConfig, round: u32, step_start: Instant) -> Instant {
    let propose_at = step_start + Duration::from_millis(config.propose_interval_ms);
    let latest = step_start + step_timeout_duration(config, round) * 3 / 4;
    (propose_at + Duration::from_millis(config.block_builder_timeout_ms))
        .min(latest)
        .max(propose_at)
}

fn start_builder_prefetch(
    engine: &BftEngine,
    config: &BftDriverConfig,
    node_handle: &NodeHandle,
    p2p_handle: &P2pHandle,
) -> Option<BuilderPrefetch> {
    if config.block_builder_timeout_ms == 0
        || config.block_builders.is_empty()
        || engine.step() != BftStep::Propose
        || !engine.is_local_proposer()
        || engine.has_proposed_current_round()
        || engine.locked_or_valid_package().is_some()
    {
        return None;
    }
    let deadline = builder_deadline(config, engine.round(), Instant::now());
    let req = BuilderRequest {
        builders: config.block_builders.clone(),
        reward_to: config.reward_to,
        anchor_txid: config.anchor_txid,
        max_txs: u32::try_from(config.max_txs_per_block).unwrap_or(u32::MAX),
    };
    let span = tracing::info_span!(
        "bft.builder_prefetch",
        height = engine.height(),
        round = engine.round()
    );
    let task = tokio::spawn(
        fetch_builder_candidate(node_handle.clone(), p2p_handle.clone(), req, deadline)
            .instrument(span),
    );
    Some(BuilderPrefetch {
        height: engine.height(),
        round: engine.round(),
        deadline,
        task,
    })
}

/// Waits (until its deadline) for the prefetch matching the current `(height, round)`.
async fn take_builder_candidate(
    prefetch: Option<BuilderPrefetch>,
    engine: &BftEngine,
) -> Option<BlockPackage> {
    let mut p = prefetch?;
    if p.height != engine.height() || p.round != engine.round() {
        return None;
    }
    match tokio::time::timeout_at(p.deadline, &mut p.task).await {
        Ok(Ok(found)) => found,
        _ => {
            tracing::debug!("no builder candidate in time; proposing a local block");
            None
        }
    }
}

/// Coinbase policy for a builder-supplied block: the builder must not redirect the
/// proposer's reward. At most one coinbase, paying only `reward_to`; none without it.
/// (The coinbase *amount* is enforced by consensus validation.)
fn coinbase_pays_proposer(pkg: &BlockPackage, reward_to: Option<Hash256>) -> bool {
    let mut coinbases = pkg.block.transactions.iter().filter(|tx| tx.is_coinbase());
    match (coinbases.next(), coinbases.next(), reward_to) {
        (None, _, _) => true,
        (Some(cb), None, Some(r)) => cb.body.outputs.iter().all(|o| o.recipient_pk_hash == r),
        _ => false,
    }
}

/// Total fees paid by the standard transactions of `pkg` (inputs from the authenticated
/// `spent_utxos` plus outputs created earlier in the same block). Only meaningful for a
/// package that already passed full validation.
fn package_fees(pkg: &BlockPackage) -> u64 {
    let mut values: HashMap<OutPoint, u64> = pkg
        .spent_utxos
        .iter()
        .map(|s| (s.outpoint.clone(), s.entry.value))
        .collect();
    let mut fees = 0u64;
    for tx in &pkg.block.transactions {
        // Validated packages always hash; treat a failure as "no further fees".
        let Ok(txid) = tx.txid() else {
            break;
        };
        if !tx.is_coinbase() && !tx.is_pegin() {
            let inputs = tx
                .body
                .inputs
                .iter()
                .map(|op| values.get(op).copied().unwrap_or(0))
                .fold(0u64, u64::saturating_add);
            let outputs = tx
                .body
                .outputs
                .iter()
                .map(|o| o.value)
                .fold(0u64, u64::saturating_add);
            fees = fees.saturating_add(inputs.saturating_sub(outputs));
        }
        for (vout, out) in tx.body.outputs.iter().enumerate() {
            values.insert(
                OutPoint {
                    txid,
                    vout: vout as u32,
                },
                out.value,
            );
        }
    }
    fees
}

/// Delay before the next candidate request: 100 ms during the first 500 ms of the search,
/// 250 ms afterwards, plus 0-49 ms of jitter so proposers do not hit builders in lockstep.
fn builder_retry_delay(elapsed: Duration) -> Duration {
    let base = if elapsed < Duration::from_millis(500) {
        100
    } else {
        250
    };
    let mut b = [0u8; 1];
    let jitter = getrandom::fill(&mut b)
        .map(|_| u64::from(b[0] % 50))
        .unwrap_or(0);
    Duration::from_millis(base + jitter)
}

enum CandidatePick {
    Accepted(Box<BlockPackage>),
    /// No builder had a candidate for our tip yet (e.g. still applying the parent).
    NoneOffered,
    /// Offers arrived but all were refused: asking again this round would get the same.
    AllRejected,
}

/// Repeatedly asks the trusted builders (in parallel, one outstanding request per builder)
/// until a candidate passes every check or `deadline` passes. Builders long-poll for our
/// parent block, so retries are rare; a refused offer ends the search for this round.
async fn fetch_builder_candidate(
    node_handle: NodeHandle,
    p2p_handle: P2pHandle,
    req: BuilderRequest,
    deadline: Instant,
) -> Option<BlockPackage> {
    let status = node_handle.status().await.ok()?;
    // A Bridge builds full blocks itself.
    if status.mode != NodeMode::Validator {
        return None;
    }
    let parent_hash: Hash256 = hex::decode(&status.tip_hash).ok()?.try_into().ok()?;
    let started = Instant::now();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let offers = p2p_handle
            .request_block_candidates(
                &req.builders,
                parent_hash,
                req.reward_to,
                req.anchor_txid,
                req.max_txs,
                deadline - now,
            )
            .await;
        match pick_builder_candidate(&node_handle, offers, parent_hash, status.height, &req).await {
            CandidatePick::Accepted(pkg) => return Some(*pkg),
            CandidatePick::AllRejected => return None,
            CandidatePick::NoneOffered => {}
        }
        let next = Instant::now() + builder_retry_delay(started.elapsed());
        tokio::time::sleep_until(next.min(deadline)).await;
    }
}

/// Best offer (highest fees paid, then most transactions) that extends our tip, pays this
/// proposer, is fully valid and provably mints every Peg-In matured in its L1 window.
/// Ranking by fees, not by transaction count, means a builder cannot win with free spam.
async fn pick_builder_candidate(
    node_handle: &NodeHandle,
    offers: Vec<BlockPackage>,
    parent_hash: Hash256,
    parent_height: u64,
    req: &BuilderRequest,
) -> CandidatePick {
    if offers.is_empty() {
        return CandidatePick::NoneOffered;
    }
    let mut accepted: Vec<(u64, BlockPackage)> = Vec::new();
    for pkg in offers {
        let hdr = &pkg.block.header;
        if hdr.prev_block_hash != parent_hash || hdr.height != parent_height + 1 {
            continue;
        }
        if !coinbase_pays_proposer(&pkg, req.reward_to) {
            tracing::warn!(
                height = hdr.height,
                "rejected builder candidate: coinbase does not pay this proposer"
            );
            continue;
        }
        if let Err(e) = node_handle.validate_candidate_package(pkg.clone()).await {
            tracing::warn!(error = %e, "rejected invalid builder candidate");
            continue;
        }
        // Anti-censorship: Peg-Ins are publicly observable on L1. Checked against the
        // background L1 snapshot (no I/O inside the round); if that view is unavailable the
        // offer cannot be vetted, so fall back to a local block, which keeps the L1 window
        // (and therefore every pending deposit) open.
        match node_handle.missing_matured_pegins(pkg.clone()).await {
            Ok(Some(missing)) if missing.is_empty() => {}
            Ok(Some(missing)) => {
                tracing::warn!(
                    height = pkg.block.header.height,
                    missing = missing.len(),
                    "rejected builder candidate: omits matured L1 Peg-Ins"
                );
                continue;
            }
            Ok(None) | Err(_) => {
                tracing::warn!(
                    height = pkg.block.header.height,
                    "rejected builder candidate: no fresh L1 view to check its Peg-Ins"
                );
                continue;
            }
        }
        accepted.push((package_fees(&pkg), pkg));
    }
    match accepted
        .into_iter()
        .max_by_key(|(fees, pkg)| (*fees, pkg.block.transactions.len()))
    {
        Some((fees, pkg)) => {
            tracing::info!(
                height = pkg.block.header.height,
                tx_count = pkg.block.transactions.len(),
                fees,
                "proposing builder-supplied candidate block"
            );
            CandidatePick::Accepted(Box::new(pkg))
        }
        None => CandidatePick::AllRejected,
    }
}

fn step_timeout_duration(config: &BftDriverConfig, round: u32) -> Duration {
    let shift = round.min(8);
    let ms = config
        .base_timeout_ms
        .saturating_mul(1u64 << shift)
        .min(config.max_timeout_ms.max(config.base_timeout_ms));
    Duration::from_millis(ms)
}

fn compute_propose_deadline(engine: &BftEngine, config: &BftDriverConfig) -> Option<Instant> {
    if engine.step() == BftStep::Propose
        && engine.is_local_proposer()
        && !engine.has_proposed_current_round()
    {
        Some(Instant::now() + Duration::from_millis(config.propose_interval_ms))
    } else {
        None
    }
}

/// Spawns the asynchronous Tendermint-style BFT driver bridging `BftEngine` with `NodeHandle` and `P2pHandle`.
pub async fn spawn_bft_driver(
    config: BftDriverConfig,
    node_handle: NodeHandle,
    p2p_handle: P2pHandle,
) -> Result<BftDriverHandle, NodeError> {
    let status = node_handle.status().await?;
    let mut engine = BftEngine::new(
        config.chain_id,
        config.committee.clone(),
        config.local_validator.clone(),
        status.height + 1,
    );
    // After rotations the chain's committee may differ from the configured (genesis) one.
    sync_engine_committee(&mut engine, &node_handle).await;

    let mut bft_rx = p2p_handle.subscribe_bft();
    let mut node_events = node_handle.subscribe_events();
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let equivocations_store = Arc::new(Mutex::new(Vec::<EquivocationEvidence>::new()));
    let equivocations_loop = equivocations_store.clone();
    let metrics = QtreexoMetrics::from_global();

    tokio::spawn(async move {
        let mut last_state = (engine.height(), engine.round(), engine.step());
        let mut step_deadline = Instant::now() + step_timeout_duration(&config, engine.round());
        let mut propose_deadline = compute_propose_deadline(&engine, &config);
        let mut prefetch = start_builder_prefetch(&engine, &config, &node_handle, &p2p_handle);
        let mut future_msgs: BTreeMap<u64, Vec<(BftMessage, Option<WireTraceContext>)>> =
            BTreeMap::new();
        let mut last_sync_req = Instant::now() - Duration::from_secs(10);

        loop {
            let propose_fut = async {
                match propose_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let timeout_fut = tokio::time::sleep_until(step_deadline);

            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = bft_rx.recv() => {
                    match res {
                        Ok((msg, trace_ctx)) => {
                            let msg_height = match &msg {
                                BftMessage::Proposal(p) => p.height,
                                BftMessage::Vote(v) => v.height,
                                BftMessage::Equivocation(e) => e.height,
                            };
                            if msg_height > engine.height() {
                                // Buffer up to MAX_FUTURE_BFT_HEIGHTS ahead and trigger unicast sync catch-up.
                                if msg_height <= engine.height() + MAX_FUTURE_BFT_HEIGHTS as u64 {
                                    let entry = future_msgs.entry(msg_height).or_default();
                                    if entry.len() < MAX_FUTURE_MSGS_PER_HEIGHT {
                                        entry.push((msg, trace_ctx));
                                    }
                                }
                                if last_sync_req.elapsed() >= Duration::from_millis(250) {
                                    last_sync_req = Instant::now();
                                    let _ = p2p_handle.request_sync(engine.height(), 64).await;
                                }
                            } else if msg_height == engine.height() {
                                process_bft_message(
                                    &mut engine,
                                    msg,
                                    trace_ctx,
                                    false,
                                    &node_handle,
                                    &p2p_handle,
                                    &equivocations_loop,
                                    &metrics,
                                )
                                .await;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                res = node_events.recv() => {
                    match res {
                        Ok(NodeEvent::BlockCommitted { height, .. }) => {
                            if height >= engine.height() {
                                engine.advance_to_height(height);
                                sync_engine_committee(&mut engine, &node_handle).await;
                                future_msgs.retain(|&h, _| h >= engine.height());
                                if let Some(buffered) = future_msgs.remove(&engine.height()) {
                                    for (msg, trace_ctx) in buffered {
                                        process_bft_message(
                                            &mut engine,
                                            msg,
                                            trace_ctx,
                                            true,
                                            &node_handle,
                                            &p2p_handle,
                                            &equivocations_loop,
                                            &metrics,
                                        )
                                        .await;
                                    }
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = propose_fut => {
                    propose_deadline = None;
                    if engine.step() == BftStep::Propose
                        && engine.is_local_proposer()
                        && !engine.has_proposed_current_round()
                    {
                        let prop_span = tracing::info_span!(
                            "bft.propose",
                            height = engine.height(),
                            round = engine.round()
                        );
                        async {
                            let candidate_res = match engine.locked_or_valid_package() {
                                Some(pkg) => Ok(pkg),
                                None => match take_builder_candidate(prefetch.take(), &engine).await {
                                    Some(pkg) => Ok(pkg),
                                    None => {
                                        node_handle
                                            .build_candidate_package(
                                                config.reward_to,
                                                config.anchor_txid,
                                                config.max_txs_per_block,
                                            )
                                            .await
                                    }
                                },
                            };
                            if let Ok(candidate) = candidate_res {
                                let actions = engine.propose_local(candidate);
                                drain_actions(
                                    &mut engine,
                                    actions,
                                    &node_handle,
                                    &p2p_handle,
                                    &equivocations_loop,
                                    &metrics,
                                )
                                .await;
                            }
                        }
                        .instrument(prop_span)
                        .await;
                    }
                }
                _ = timeout_fut => {
                    tracing::warn!(
                        height = engine.height(),
                        round = engine.round(),
                        step = ?engine.step(),
                        "BFT step timeout; advancing round"
                    );
                    metrics.record_bft_round_change("timeout");
                    let actions = engine.on_timeout();
                    drain_actions(
                        &mut engine,
                        actions,
                        &node_handle,
                        &p2p_handle,
                        &equivocations_loop,
                        &metrics,
                    )
                    .await;
                    // Refresh deadline even if state stayed or advanced via timeout.
                    last_state = (engine.height(), engine.round(), engine.step());
                    step_deadline = Instant::now() + step_timeout_duration(&config, engine.round());
                    propose_deadline = compute_propose_deadline(&engine, &config);
                    prefetch = start_builder_prefetch(&engine, &config, &node_handle, &p2p_handle);
                    continue;
                }
            }

            let cur_state = (engine.height(), engine.round(), engine.step());
            if cur_state != last_state {
                last_state = cur_state;
                step_deadline = Instant::now() + step_timeout_duration(&config, engine.round());
                propose_deadline = compute_propose_deadline(&engine, &config);
                prefetch = start_builder_prefetch(&engine, &config, &node_handle, &p2p_handle);
            }
        }
    });

    Ok(BftDriverHandle {
        equivocations: equivocations_store,
        shutdown_tx,
    })
}

/// Voting policy (not consensus): prevote nil on a proposal for which this node has
/// *positive evidence* - from its own fresh L1 snapshot - that it advances the L1 window past
/// a matured Peg-In without minting it. Without a fresh view the proposal is judged on
/// consensus validity alone, so an L1 backend outage cannot halt the chain.
/// Loads the committee of the engine's (new) height from the node and switches to it; the
/// validator index is re-derived, so a joining member starts and a departing one stops voting
/// at the activation height. A node without an enforced committee (tests) keeps its own.
async fn sync_engine_committee(engine: &mut BftEngine, node_handle: &NodeHandle) {
    let Ok(committee) = node_handle.committee_at(engine.height()).await else {
        return;
    };
    if !committee.is_enforced() || committee.committee_hash == engine.committee().committee_hash {
        return;
    }
    let before = engine.local_validator_index();
    engine.set_committee(committee);
    let after = engine.local_validator_index();
    tracing::info!(
        height = engine.height(),
        epoch = engine.committee().epoch().epoch,
        members = engine.committee().members.len(),
        quorum = engine.committee().quorum_threshold,
        local_index_before = ?before,
        local_index = ?after,
        "BFT committee epoch activated"
    );
}

async fn censors_pegins(node_handle: &NodeHandle, package: BlockPackage) -> bool {
    let height = package.block.header.height;
    match node_handle.missing_matured_pegins(package).await {
        Ok(Some(missing)) if !missing.is_empty() => {
            tracing::warn!(
                height,
                missing = missing.len(),
                "prevoting nil: proposal skips matured L1 Peg-Ins"
            );
            true
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn process_bft_message(
    engine: &mut BftEngine,
    msg: BftMessage,
    trace_ctx: Option<WireTraceContext>,
    buffered: bool,
    node_handle: &NodeHandle,
    p2p_handle: &P2pHandle,
    equivocations_store: &Arc<Mutex<Vec<EquivocationEvidence>>>,
    metrics: &QtreexoMetrics,
) {
    let span = tracing::info_span!("bft.handle_message", height = engine.height(), buffered);
    if let Some(ctx) = trace_ctx
        && let Some(remote_cx) = ctx.to_remote_context()
    {
        let _ = span.set_parent(remote_cx);
    }
    async {
        let actions = dispatch_bft_msg(engine, msg, equivocations_store);
        drain_actions(
            engine,
            actions,
            node_handle,
            p2p_handle,
            equivocations_store,
            metrics,
        )
        .await;
    }
    .instrument(span)
    .await;
}

fn dispatch_bft_msg(
    engine: &mut BftEngine,
    msg: BftMessage,
    equivocations_store: &Arc<Mutex<Vec<EquivocationEvidence>>>,
) -> Vec<BftAction> {
    match msg {
        BftMessage::Proposal(p) => engine.on_proposal(*p),
        BftMessage::Vote(v) => engine.on_vote(*v),
        BftMessage::Equivocation(ev) => {
            if ev.verify(engine.committee(), engine.chain_id()).is_ok()
                && let Ok(mut guard) = equivocations_store.lock()
                && !guard.contains(&*ev)
            {
                guard.push(*ev);
            }
            Vec::new()
        }
    }
}

async fn drain_actions(
    engine: &mut BftEngine,
    actions: Vec<BftAction>,
    node_handle: &NodeHandle,
    p2p_handle: &P2pHandle,
    equivocations_store: &Arc<Mutex<Vec<EquivocationEvidence>>>,
    metrics: &QtreexoMetrics,
) {
    let mut queue: VecDeque<BftAction> = actions.into();
    while let Some(action) = queue.pop_front() {
        match action {
            BftAction::Broadcast(msg) => {
                let _ = p2p_handle.publish_bft(&msg).await;
            }
            BftAction::ValidateProposal { round, package } => {
                let bh = package.block.hash();
                let is_valid = match node_handle
                    .validate_candidate_package(package.clone())
                    .await
                {
                    Ok(_) => !censors_pegins(node_handle, package).await,
                    Err(_) => false,
                };
                queue.extend(engine.on_proposal_validated(round, bh, is_valid));
            }
            BftAction::CommitBlock(pkg) => {
                let committed_h = pkg.block.header.height;
                if node_handle.commit_bft_block(pkg).await.is_ok() {
                    metrics.record_bft_commit();
                    engine.advance_to_height(committed_h);
                    sync_engine_committee(engine, node_handle).await;
                    tracing::info!(height = committed_h, "BFT block committed by quorum");
                }
            }
            BftAction::EquivocationDetected(ev) => {
                metrics.record_bft_round_change("equivocation");
                tracing::warn!(
                    validator_index = ev.validator_index,
                    height = ev.height,
                    round = ev.round,
                    "Byzantine BFT equivocation detected"
                );
                if let Ok(mut guard) = equivocations_store.lock()
                    && !guard.contains(&*ev)
                {
                    guard.push(*ev);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::model::{
        Block, BlockHeader, DEFAULT_CHAIN_ID, SpentUtxo, Transaction, TxBody, TxOut, UtxoEntry,
    };

    fn cfg(propose_ms: u64, builder_ms: u64, base_timeout_ms: u64) -> BftDriverConfig {
        let seed = MlDsaSecretSeed::from_bytes(&[1; 32]).unwrap();
        let committee = CommitteeConfig::single_dev(seed.public_key());
        let mut c = BftDriverConfig::new(DEFAULT_CHAIN_ID, committee, None);
        c.propose_interval_ms = propose_ms;
        c.block_builder_timeout_ms = builder_ms;
        c.base_timeout_ms = base_timeout_ms;
        c.max_timeout_ms = 60_000;
        c
    }

    fn tx(inputs: Vec<OutPoint>, outputs: &[u64], coinbase_height: Option<u64>) -> Transaction {
        Transaction {
            body: TxBody {
                version: 1,
                chain_id: DEFAULT_CHAIN_ID,
                inputs,
                outputs: outputs
                    .iter()
                    .map(|v| TxOut::standard(*v, [7; 32]))
                    .collect(),
                coinbase_height,
            },
            witnesses: Vec::new(),
        }
    }

    #[test]
    fn package_fees_counts_prev_and_in_block_inputs() {
        let prev = OutPoint {
            txid: [1; 32],
            vout: 0,
        };
        let coinbase = tx(Vec::new(), &[5_000], Some(1));
        let a = tx(vec![prev.clone()], &[900], None); // spends 1_000 -> fee 100
        let a_out = OutPoint {
            txid: a.txid().unwrap(),
            vout: 0,
        };
        let b = tx(vec![a_out], &[870], None); // spends a's 900 in-block -> fee 30
        let block = Block {
            header: BlockHeader {
                chain_id: DEFAULT_CHAIN_ID,
                committee_hash: [0; 32],
                committee_update_hash: [0; 32],
                vault_update_hash: [0u8; 32],
                height: 1,
                prev_block_hash: [0; 32],
                merkle_root: [0; 32],
                utreexo_root_hash: [0; 32],
                bitcoin_anchor_txid: [0; 32],
                l1_anchor_height: 0,
                timestamp: 0,
            },
            transactions: vec![coinbase, a, b],
            committee_votes: Vec::new(),
            committee_update: None,
            vault_update: None,
        };
        let pkg = BlockPackage {
            block,
            spent_utxos: vec![SpentUtxo {
                outpoint: prev,
                entry: UtxoEntry {
                    value: 1_000,
                    recipient_pk_hash: [7; 32],
                    height: 0,
                },
            }],
            proof_bytes: Vec::new(),
        };
        assert_eq!(package_fees(&pkg), 130);
    }

    #[test]
    fn builder_retry_delay_backs_off_with_bounded_jitter() {
        for _ in 0..50 {
            let early = builder_retry_delay(Duration::from_millis(100)).as_millis();
            let late = builder_retry_delay(Duration::from_millis(900)).as_millis();
            assert!((100..150).contains(&early), "early delay {early}");
            assert!((250..300).contains(&late), "late delay {late}");
        }
    }

    #[test]
    fn builder_deadline_leaves_a_quarter_of_the_step_timeout() {
        let t0 = Instant::now();
        let ms = |d: Instant| (d - t0).as_millis();
        // CLI defaults: 2000 + 800 = 2800 would leave only 200 ms of a 3000 ms step;
        // capped at 3/4 => 2250 ms.
        assert_eq!(ms(builder_deadline(&cfg(2_000, 800, 3_000), 0, t0)), 2_250);
        // Plenty of room: propose interval + builder timeout.
        assert_eq!(ms(builder_deadline(&cfg(500, 800, 3_000), 0, t0)), 1_300);
        // Later rounds double the step timeout, widening the window.
        assert_eq!(ms(builder_deadline(&cfg(2_000, 800, 3_000), 1, t0)), 2_800);
        // Never earlier than the regular propose time.
        assert_eq!(ms(builder_deadline(&cfg(2_900, 800, 3_000), 0, t0)), 2_900);
    }
}
