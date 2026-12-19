use crate::adapters::node_actor::{NodeError, NodeEvent, NodeHandle};
use crate::adapters::observability::{QtreexoMetrics, WireTraceContext};
use crate::adapters::p2p_network::P2pHandle;
use crate::domain::bft::{BftAction, BftEngine, BftMessage, BftStep, EquivocationEvidence};
use crate::domain::crypto::{Hash256, MlDsaSecretSeed};
use crate::domain::model::CommitteeConfig;
use std::collections::{BTreeMap, VecDeque};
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
    pub committee: CommitteeConfig,
    pub local_validator: Option<(u16, MlDsaSecretSeed)>,
    pub reward_to: Option<Hash256>,
    pub propose_interval_ms: u64,
    pub base_timeout_ms: u64,
    pub max_timeout_ms: u64,
    pub anchor_txid: Hash256,
    pub max_txs_per_block: usize,
}

impl BftDriverConfig {
    pub fn new(
        committee: CommitteeConfig,
        local_validator: Option<(u16, MlDsaSecretSeed)>,
    ) -> Self {
        Self {
            committee,
            local_validator,
            reward_to: None,
            propose_interval_ms: 500,
            base_timeout_ms: 2_000,
            max_timeout_ms: 15_000,
            anchor_txid: [0u8; 32],
            max_txs_per_block: 1_000,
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
        config.committee.clone(),
        config.local_validator.clone(),
        status.height + 1,
    );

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
                                None => {
                                    node_handle
                                        .build_candidate_package(
                                            config.reward_to,
                                            config.anchor_txid,
                                            config.max_txs_per_block,
                                        )
                                        .await
                                }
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
                    continue;
                }
            }

            let cur_state = (engine.height(), engine.round(), engine.step());
            if cur_state != last_state {
                last_state = cur_state;
                step_deadline = Instant::now() + step_timeout_duration(&config, engine.round());
                propose_deadline = compute_propose_deadline(&engine, &config);
            }
        }
    });

    Ok(BftDriverHandle {
        equivocations: equivocations_store,
        shutdown_tx,
    })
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
            if ev.verify(engine.committee()).is_ok()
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
                let is_valid = node_handle
                    .validate_candidate_package(package)
                    .await
                    .is_ok();
                queue.extend(engine.on_proposal_validated(round, bh, is_valid));
            }
            BftAction::CommitBlock(pkg) => {
                let committed_h = pkg.block.header.height;
                if node_handle.commit_bft_block(pkg).await.is_ok() {
                    metrics.record_bft_commit();
                    engine.advance_to_height(committed_h);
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
