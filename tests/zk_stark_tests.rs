use bitcoin::Txid;
use bitcoin::hashes::Hash as _;
use blockchain::adapters::bitcoin_taproot::{
    L1FundingUtxo, L1OutputMode, TaprootKeypair, build_and_sign_anchor_tx, verify_p2mr_anchor_tx,
    verify_taproot_anchor_tx,
};
use blockchain::adapters::grpc_api::proto::qtreexo_node_client::QtreexoNodeClient;
use blockchain::adapters::grpc_api::proto::{
    GetBlockZkProofRequest, GetEpochZkProofRequest, ListL1AnchorsRequest,
    VerifyBlockZkProofRequest, VerifyEpochZkProofRequest,
};
use blockchain::adapters::grpc_api::{GrpcState, spawn_grpc_server};
use blockchain::adapters::l1_settlement::StaticL1Settlement;
use blockchain::adapters::threshold_spend::verify_input as verify_threshold_spend;
use blockchain::domain::anchor::SignerPolicy;

fn test_vault() -> blockchain::domain::vault::VaultDescriptor {
    use blockchain::domain::vault::{VaultDescriptor, x_only_public_key};
    VaultDescriptor {
        internal_key: x_only_public_key(&[0x41; 32]).unwrap(),
        recovery_key: x_only_public_key(&[0x42; 32]).unwrap(),
        timelock_blocks: 144,
    }
}
use blockchain::adapters::node_actor::{NodeConfig, spawn_node_actor, spawn_zk_prover_worker};
use blockchain::adapters::observability::{QtreexoMetrics, render_prometheus_metrics};
use blockchain::adapters::plonky3_prover::{
    NUM_EPOCH_ZK_COLS, P2_OUT, Plonky3BlockProver, QtreexoBlockAir, QtreexoEpochStateAir,
    build_epoch_trace_and_public_values, build_witness_trace_and_public_values,
    extract_verified_block_witness, populate_poseidon2_16_cols,
};
use blockchain::adapters::poseidon2_accumulator::{
    Poseidon2UtxoTree, compute_stateless_epoch_io_commitment, encode_utxo_leaf_chunks,
    hash_utxo_leaf_poseidon2,
};
use blockchain::adapters::rest_api::{
    RpcState, ZkAccumulatorResponse, ZkEpochProofResponse, ZkProofResponse, spawn_rpc_server,
};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::l1::ANCHOR_ZK_MAGIC;
use blockchain::domain::model::{
    BitcoinL1Origin, CommitteeConfig, DEFAULT_CHAIN_ID, OutPoint, Transaction, TxOut, UtxoEntry,
    block_subsidy,
};
use blockchain::ports::zk_prover::{
    ZkBlockEvent, ZkBlockProof, ZkBlockPublicInputs, ZkBlockWitness, ZkEpochProof, ZkEpochStep,
    ZkMerkleOpKind, ZkProverError, ZkStateProver,
};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::SdkMeterProvider;
use p3_air::check_all_constraints;
use p3_baby_bear::{BabyBear, Poseidon2BabyBear, default_babybear_poseidon2_16};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::Matrix;
use p3_symmetric::{CryptographicHasher, PaddingFreeSponge, Permutation};
use prometheus::Registry;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static ZK_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = ZK_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_zk_{name}_{pid}_{id}.redb"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn build_bft_committee() -> (CommitteeConfig, Vec<(u16, MlDsaSecretSeed)>) {
    let seeds: Vec<MlDsaSecretSeed> = (0..4)
        .map(|_| MlDsaSecretSeed::generate().expect("validator seed").0)
        .collect();
    let pks: Vec<_> = seeds.iter().map(|s| s.public_key()).collect();
    let committee = CommitteeConfig::bft(pks).expect("bft committee");
    let voters = seeds
        .into_iter()
        .take(3)
        .enumerate()
        .map(|(i, s)| (i as u16, s))
        .collect();
    (committee, voters)
}

fn isolated_prometheus_metrics() -> (Registry, SdkMeterProvider, Arc<QtreexoMetrics>) {
    let registry = Registry::new();
    let prom_exporter = opentelemetry_prometheus::exporter()
        .with_registry(registry.clone())
        .build()
        .expect("build prometheus exporter");
    let meter_provider = SdkMeterProvider::builder()
        .with_reader(prom_exporter)
        .build();
    let meter = meter_provider.meter("qtreexo-zk-test");
    let metrics = Arc::new(QtreexoMetrics::from_meter(&meter));
    (registry, meter_provider, metrics)
}

async fn http_request(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect rpc");
    let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.expect("read resp");

    let (head, body_part) = resp.split_once("\r\n\r\n").expect("valid HTTP response");
    let status_line = head.lines().next().expect("status line");
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");
    (status_code, body_part.to_string())
}

#[tokio::test]
async fn plonky3_block_proof_roundtrip_and_tamper_rejection() {
    let db = TempDb::new("roundtrip");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let l1 = Arc::new(StaticL1Settlement::new(100));
    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    // Dev-mode L1: unregistered deposits are reported as paying the network's vault.
    let vault = test_vault();
    l1.set_default_vault_script(vault.script_pubkey().unwrap());
    cfg.vault = Some(vault);
    cfg.l1_settlement = l1.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    // Block 1: Coinbase to Alice at L1 anchor height 100.
    let pkg1 = handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("produce block 1");
    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_val = pkg1.block.transactions[0].body.outputs[0].value;
    let cb1_entry = UtxoEntry {
        value: cb1_val,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    // Advance L1 height so Peg-In at L1 height 100 has 10 confirmations and matured_at (106) > prev_anchor (100).
    l1.set_height(110);

    let pegin_tx = Transaction::pegin(
        DEFAULT_CHAIN_ID,
        vec![TxOut::pegin(
            50_000,
            bob_hash,
            BitcoinL1Origin {
                l1_txid: [0xAB; 32],
                l1_vout: 0,
                l1_block_height: 100,
            },
        )],
    );

    let dest_kp = TaprootKeypair::generate().expect("taproot dest");
    let dest_spk = dest_kp.p2tr_script_pubkey().expect("p2tr spk").into_bytes();
    let fee = 1_500u64;
    let pegout_val = 10_000u64;
    let change_val = cb1_val - pegout_val - fee;
    let mut spend_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![
            TxOut::standard(change_val, alice_hash),
            TxOut::pegout(pegout_val, dest_spk, false),
        ],
    );
    spend_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign spend tx");
    handle
        .submit_tx(spend_tx)
        .await
        .expect("submit standard+pegout tx");

    // Block 2: Coinbase + PegIn + Standard + PegOut + TxFee.
    let pkg2 = handle
        .produce_block(Some(alice_hash), vec![pegin_tx], voters, [0x11u8; 32], 100)
        .await
        .expect("produce block 2");

    let witness = extract_verified_block_witness(&pkg2).expect("extract witness");
    let prover = Plonky3BlockProver::new();
    let proof = prover.prove_block(&witness).expect("prove block 2");
    prover.verify_block(&proof).expect("verify valid proof");

    assert_eq!(proof.public_inputs.height, 2);
    assert_eq!(proof.public_inputs.total_pegin, 50_000);
    assert_eq!(proof.public_inputs.total_pegout, pegout_val);
    assert_eq!(proof.public_inputs.total_fees, fee);
    assert_eq!(proof.public_inputs.total_tx_in, cb1_val);
    assert_eq!(proof.public_inputs.total_tx_out, cb1_val - fee);
    assert_eq!(proof.public_inputs.total_coinbase, block_subsidy(2) + fee);
    assert!(proof.trace_rows >= 8);
    assert!(!proof.proof_bytes.is_empty());

    // Tampering with proof bytes must fail verification.
    let mut bad_bytes = proof.clone();
    let mid = bad_bytes.proof_bytes.len() / 2;
    bad_bytes.proof_bytes[mid] ^= 0x01;
    assert!(prover.verify_block(&bad_bytes).is_err());

    // Tampering with any public input or proof version must fail verification.
    let mut bad_fees = proof.clone();
    bad_fees.public_inputs.total_fees += 1;
    assert!(prover.verify_block(&bad_fees).is_err());

    let mut bad_utreexo = proof.clone();
    bad_utreexo.public_inputs.utreexo_root_hash[0] ^= 0xFF;
    assert!(prover.verify_block(&bad_utreexo).is_err());

    let mut bad_hash = proof.clone();
    bad_hash.public_inputs.block_hash[0] ^= 0xFF;
    assert!(prover.verify_block(&bad_hash).is_err());

    let mut bad_height = proof.clone();
    bad_height.public_inputs.height += 1;
    assert!(prover.verify_block(&bad_height).is_err());

    let mut bad_subsidy = proof.clone();
    bad_subsidy.public_inputs.block_subsidy += 1;
    assert!(prover.verify_block(&bad_subsidy).is_err());

    let mut bad_delta = proof.clone();
    bad_delta.public_inputs.utxo_delta_commitment[0] =
        (bad_delta.public_inputs.utxo_delta_commitment[0] + 1) % BabyBear::ORDER_U32;
    assert!(prover.verify_block(&bad_delta).is_err());

    let mut bad_version = proof;
    bad_version.version = 99;
    assert!(prover.verify_block(&bad_version).is_err());

    handle.shutdown().await;
}

#[test]
fn plonky3_air_rejects_inflation_and_coinbase_overflow() {
    let subsidy = block_subsidy(1);
    let valid_pis = ZkBlockPublicInputs {
        height: 1,
        l1_anchor_height: 100,
        block_subsidy: subsidy,
        prev_block_hash: [0x01; 32],
        block_hash: [0x02; 32],
        utreexo_root_hash: [0x03; 32],
        merkle_root: [0x04; 32],
        total_coinbase: subsidy + 500,
        total_fees: 500,
        total_pegin: 0,
        total_pegout: 1_500,
        total_tx_in: 10_000,
        total_tx_out: 9_500,
        utxo_delta_commitment: [7; 8],
    };
    let valid_witness = ZkBlockWitness {
        public_inputs: valid_pis.clone(),
        events: vec![
            ZkBlockEvent::Coinbase(subsidy + 500),
            ZkBlockEvent::TxInput(10_000),
            ZkBlockEvent::TxOutput(8_000),
            ZkBlockEvent::PegOut(1_500),
            ZkBlockEvent::TxFee(500),
        ],
        coinbase_slack: 0,
    };

    let prover = Plonky3BlockProver::new();
    let valid_proof = prover
        .prove_block(&valid_witness)
        .expect("prove valid witness");
    prover
        .verify_block(&valid_proof)
        .expect("verify baseline witness");

    let (valid_trace, valid_pvs) =
        build_witness_trace_and_public_values(&valid_witness).expect("build baseline trace");
    let baseline_report = check_all_constraints(&QtreexoBlockAir, &valid_trace, &valid_pvs, None);
    assert!(
        baseline_report.failures.is_empty(),
        "baseline constraints failed: {:?}",
        baseline_report.failures
    );

    // 1. Clean rejection on negative-fee / inflation witness.
    let mut inflation_pis = valid_pis.clone();
    inflation_pis.total_coinbase = subsidy;
    inflation_pis.total_fees = 0;
    inflation_pis.total_pegout = 0;
    inflation_pis.total_tx_in = 1_000;
    inflation_pis.total_tx_out = 2_000;
    let inflation_witness = ZkBlockWitness {
        public_inputs: inflation_pis,
        events: vec![
            ZkBlockEvent::Coinbase(subsidy),
            ZkBlockEvent::TxInput(1_000),
            ZkBlockEvent::TxOutput(2_000),
            ZkBlockEvent::TxFee(0),
        ],
        coinbase_slack: 0,
    };
    assert!(matches!(
        prover.prove_block(&inflation_witness),
        Err(ZkProverError::InvalidWitness(_))
    ));

    // 2. Clean rejection on coinbase > subsidy + fees.
    let mut overflow_pis = valid_pis.clone();
    overflow_pis.total_coinbase = subsidy + 1;
    overflow_pis.total_fees = 0;
    overflow_pis.total_pegout = 0;
    overflow_pis.total_tx_in = 0;
    overflow_pis.total_tx_out = 0;
    let cb_overflow_witness = ZkBlockWitness {
        public_inputs: overflow_pis,
        events: vec![ZkBlockEvent::Coinbase(subsidy + 1)],
        coinbase_slack: 0,
    };
    assert!(matches!(
        prover.prove_block(&cb_overflow_witness),
        Err(ZkProverError::InvalidWitness(_))
    ));

    // 3. Clean rejection on forged block_subsidy != block_subsidy(height).
    let mut forged_sub_pis = valid_pis.clone();
    forged_sub_pis.block_subsidy = subsidy + 1_000_000;
    forged_sub_pis.total_coinbase = subsidy + 1_000_000;
    forged_sub_pis.total_fees = 0;
    forged_sub_pis.total_pegout = 0;
    forged_sub_pis.total_tx_in = 0;
    forged_sub_pis.total_tx_out = 0;
    let forged_sub_witness = ZkBlockWitness {
        public_inputs: forged_sub_pis,
        events: vec![ZkBlockEvent::Coinbase(subsidy + 1_000_000)],
        coinbase_slack: 0,
    };
    assert!(matches!(
        prover.prove_block(&forged_sub_witness),
        Err(ZkProverError::InvalidWitness(_))
    ));
    let mut forged_verify_proof = valid_proof;
    forged_verify_proof.public_inputs.block_subsidy = subsidy + 1_000_000;
    assert!(matches!(
        prover.verify_block(&forged_verify_proof),
        Err(ZkProverError::InvalidWitness(_))
    ));

    // 4. Clean rejection on Coinbase event not at row 0.
    let mut late_cb_pis = valid_pis;
    late_cb_pis.total_coinbase = subsidy;
    late_cb_pis.total_fees = 0;
    late_cb_pis.total_pegin = 1_000;
    late_cb_pis.total_pegout = 0;
    late_cb_pis.total_tx_in = 0;
    late_cb_pis.total_tx_out = 0;
    let late_cb_witness = ZkBlockWitness {
        public_inputs: late_cb_pis,
        events: vec![ZkBlockEvent::PegIn(1_000), ZkBlockEvent::Coinbase(subsidy)],
        coinbase_slack: 0,
    };
    assert!(matches!(
        prover.prove_block(&late_cb_witness),
        Err(ZkProverError::InvalidWitness(_))
    ));

    // 4. Direct AIR polynomial soundness against forged raw traces / public inputs:
    let width = valid_trace.width();
    let num_rows = valid_trace.height();

    // (a) Non-boolean bit injection (catches BabyBear wrap-around attempts).
    let mut non_bool_trace = valid_trace.clone();
    non_bool_trace.values[width] = BabyBear::from_u32(2); // row 1, col 0 (COL_AMT_BITS[0])
    let non_bool_report =
        check_all_constraints(&QtreexoBlockAir, &non_bool_trace, &valid_pvs, None);
    assert!(
        !non_bool_report.failures.is_empty(),
        "AIR failed to reject non-boolean bit"
    );

    // (b) Public input fee limb mismatch against valid trace.
    let mut forged_pvs = valid_pvs.clone();
    forged_pvs[80] += BabyBear::ONE; // PI_TOTAL_FEES low limb
    let pv_report = check_all_constraints(&QtreexoBlockAir, &valid_trace, &forged_pvs, None);
    assert!(
        !pv_report.failures.is_empty(),
        "AIR failed to bind PI_TOTAL_FEES"
    );

    // (c) Forged last-row accumulator limb (ACC_COINBASE = col 208).
    let mut forged_acc_trace = valid_trace;
    forged_acc_trace.values[(num_rows - 1) * width + 208] += BabyBear::ONE;
    let acc_report = check_all_constraints(&QtreexoBlockAir, &forged_acc_trace, &valid_pvs, None);
    assert!(
        !acc_report.failures.is_empty(),
        "AIR failed to reject forged last-row ACC_COINBASE"
    );
}

#[tokio::test]
async fn node_actor_async_zk_proving_rest_grpc_and_rollback() {
    let db = TempDb::new("actor_rest_grpc_rollback");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let (reg, meter_provider, metrics) = isolated_prometheus_metrics();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    cfg.zk_prover = Some(Arc::new(Plonky3BlockProver::new()));
    cfg.metrics = metrics.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");
    let zk_worker = spawn_zk_prover_worker(handle.clone());

    let mut rpc_state = RpcState::new(handle.clone(), None);
    rpc_state.metrics = metrics.clone();
    rpc_state.prometheus_registry = Some(reg.clone());
    let rpc = spawn_rpc_server("127.0.0.1:0".parse().expect("rpc addr"), rpc_state)
        .await
        .expect("spawn rpc");

    let mut grpc_state = GrpcState::new(handle.clone(), None);
    grpc_state.metrics = metrics;
    let grpc = spawn_grpc_server("127.0.0.1:0".parse().expect("grpc addr"), grpc_state)
        .await
        .expect("spawn grpc");

    // Block 1: Coinbase to Alice.
    handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("produce block 1");

    // Submit payment and mine Block 2.
    handle
        .build_and_submit_payment(alice_seed, bob_hash, 20_000, 1_000)
        .await
        .expect("submit payment");
    handle
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 2");

    // Wait for background ZkProverWorker to persist Block 2's Plonky3 proof in redb.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let persisted = loop {
        if let Some(p) = handle.get_zk_proof(2).await.expect("get zk proof") {
            break p;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for async Plonky3 proof generation"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(persisted.public_inputs.height, 2);
    assert_eq!(persisted.public_inputs.total_fees, 1_000);

    // Concurrent calls to prove_block_at_height coalesce through the single-flight gate.
    let (res_a, res_b) = tokio::join!(
        handle.prove_block_at_height(2),
        handle.prove_block_at_height(2)
    );
    assert_eq!(
        res_a.expect("concurrent prove A"),
        res_b.expect("concurrent prove B")
    );

    // REST GET /blocks/2/zk-proof must verify and return 200.
    let (status, body) = http_request(rpc.local_addr, "GET", "/blocks/2/zk-proof").await;
    assert_eq!(
        status, 200,
        "unexpected GET /blocks/2/zk-proof body: {body}"
    );
    let rest_resp: ZkProofResponse = serde_json::from_str(&body).expect("parse ZkProofResponse");
    assert!(rest_resp.verified);
    assert_eq!(rest_resp.height, 2);
    assert!(rest_resp.proof_size_bytes > 0);
    assert_eq!(rest_resp.public_inputs.total_fees, 1_000);

    // REST POST /blocks/1/zk-proof (cached or on-demand) must also succeed.
    let (post_status, post_body) = http_request(rpc.local_addr, "POST", "/blocks/1/zk-proof").await;
    assert_eq!(
        post_status, 200,
        "unexpected POST /blocks/1/zk-proof body: {post_body}"
    );
    let post_resp: ZkProofResponse =
        serde_json::from_str(&post_body).expect("parse POST ZkProofResponse");
    assert!(post_resp.verified);
    assert_eq!(post_resp.height, 1);

    // Missing block on REST POST /blocks/999/zk-proof must return 404.
    let (missing_rest_status, _) =
        http_request(rpc.local_addr, "POST", "/blocks/999/zk-proof").await;
    assert_eq!(missing_rest_status, 404);

    // gRPC GetBlockZkProof + VerifyBlockZkProof + tampered proof rejection.
    let mut grpc_client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");
    let zk_grpc = grpc_client
        .get_block_zk_proof(GetBlockZkProofRequest {
            height: 2,
            generate_if_missing: false,
        })
        .await
        .expect("grpc get_block_zk_proof")
        .into_inner();
    assert_eq!(zk_grpc.height, 2);
    assert_eq!(zk_grpc.total_fees_sats, 1_000);
    assert!(!zk_grpc.proof_bytes.is_empty());

    let verify_ok = grpc_client
        .verify_block_zk_proof(VerifyBlockZkProofRequest {
            proof_bytes: zk_grpc.proof_bytes.clone(),
        })
        .await
        .expect("grpc verify_block_zk_proof ok")
        .into_inner();
    assert!(verify_ok.valid);
    assert_eq!(verify_ok.height, 2);
    assert!(verify_ok.error.is_empty());

    let mut tampered_proof: ZkBlockProof =
        postcard::from_bytes(&zk_grpc.proof_bytes).expect("decode ZkBlockProof");
    let idx = tampered_proof.proof_bytes.len() / 2;
    tampered_proof.proof_bytes[idx] ^= 0x01;
    let tampered_encoded = postcard::to_allocvec(&tampered_proof).expect("encode tampered proof");

    let verify_bad = grpc_client
        .verify_block_zk_proof(VerifyBlockZkProofRequest {
            proof_bytes: tampered_encoded,
        })
        .await
        .expect("grpc verify_block_zk_proof bad")
        .into_inner();
    assert!(!verify_bad.valid);
    assert!(!verify_bad.error.is_empty());

    // Missing block with generate_if_missing=true must return NotFound (aligned with REST 404).
    let missing_grpc = grpc_client
        .get_block_zk_proof(GetBlockZkProofRequest {
            height: 999,
            generate_if_missing: true,
        })
        .await
        .expect_err("missing block should return NotFound");
    assert_eq!(missing_grpc.code(), tonic::Code::NotFound);

    // Prometheus metrics emitted by proving and verification.
    let prom_text = render_prometheus_metrics(&reg).expect("render prometheus metrics");
    assert!(
        prom_text.contains("qtreexo_zk_prove_duration_seconds"),
        "missing prove duration metric"
    );
    assert!(
        prom_text.contains("qtreexo_zk_verify_duration_seconds"),
        "missing verify duration metric"
    );
    assert!(
        prom_text.contains("qtreexo_zk_proof_bytes"),
        "missing proof bytes metric"
    );

    // Atomic rollback at height 2 must delete ZK_PROOFS_TABLE[2].
    handle.rollback_tip().await.expect("rollback tip");
    assert_eq!(
        handle.get_zk_proof(2).await.expect("get after rollback"),
        None
    );
    let (after_status, _) = http_request(rpc.local_addr, "GET", "/blocks/2/zk-proof").await;
    assert_eq!(after_status, 404);

    zk_worker.shutdown();
    grpc.shutdown();
    rpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}

#[test]
fn poseidon2_gadget_parity_and_accumulator_checkpoint_roundtrip() {
    // 1. Exact bit-for-bit parity between in-circuit safe-Rust Poseidon2 gadget and p3-baby-bear permutation.
    let perm = default_babybear_poseidon2_16();
    let sample_in: [BabyBear; 16] =
        core::array::from_fn(|i| BabyBear::from_u32((i as u32 + 1) * 123_457));
    let mut expected = sample_in;
    perm.permute_mut(&mut expected);

    let mut row = [BabyBear::ZERO; NUM_EPOCH_ZK_COLS];
    let out = populate_poseidon2_16_cols(&mut row, &sample_in);
    assert_eq!(out, expected);
    assert_eq!(&row[P2_OUT..P2_OUT + 16], &expected);

    // 2. Exact parity between hash_utxo_leaf_poseidon2 and PaddingFreeSponge<Perm, 16, 8, 8>.
    let op = OutPoint {
        txid: [0x5A; 32],
        vout: 7,
    };
    let entry = UtxoEntry {
        value: 123_456_789,
        recipient_pk_hash: [0xC3; 32],
        height: 42,
    };
    let leaf_digest = hash_utxo_leaf_poseidon2(&op, &entry);
    let chunks = encode_utxo_leaf_chunks(&op, &entry);
    let flat: Vec<BabyBear> = chunks
        .iter()
        .flat_map(|c| c.iter().map(|&v| BabyBear::from_u32(v)))
        .collect();
    let sponge = PaddingFreeSponge::<Poseidon2BabyBear<16>, 16, 8, 8>::new(perm);
    let sponge_digest = sponge.hash_slice(&flat).map(|v| v.as_canonical_u32());
    assert_eq!(leaf_digest, sponge_digest);

    // 3. Depth-32 Poseidon2UtxoTree insertion, tombstoning, anti-double-spend & zstd checkpoint roundtrip.
    let mut tree = Poseidon2UtxoTree::new();
    let root0 = tree.root();
    let w1 = tree
        .insert_utxo(ZkMerkleOpKind::CoinbaseCreate, op.clone(), entry.clone())
        .expect("insert coinbase");
    assert_eq!(w1.pos, 0);
    assert_eq!(w1.old_root, root0);
    assert_ne!(w1.new_root, root0);
    assert_eq!(tree.next_leaf_index(), 1);
    assert_eq!(tree.live_utxo_count(), 1);

    // Duplicate outpoint insertion must fail.
    assert!(
        tree.insert_utxo(ZkMerkleOpKind::TxOutputCreate, op.clone(), entry.clone())
            .is_err()
    );

    let op2 = OutPoint {
        txid: [0x7B; 32],
        vout: 1,
    };
    let entry2 = UtxoEntry {
        value: 999_000,
        recipient_pk_hash: [0x11; 32],
        height: 43,
    };
    tree.insert_utxo(ZkMerkleOpKind::PegInCreate, op2.clone(), entry2.clone())
        .expect("insert pegin");

    // Checkpoint serialization roundtrip before spending.
    let cp_bytes = tree.to_compressed_bytes().expect("compress checkpoint");
    let mut raw_cp = zstd::bulk::decompress(&cp_bytes, 1024 * 1024).expect("decompress cp");
    raw_cp.push(0xAA);
    let trailing_cp = zstd::bulk::compress(&raw_cp, 3).expect("recompress trailing cp");
    assert!(
        Poseidon2UtxoTree::from_compressed_bytes(&trailing_cp).is_err(),
        "checkpoint loader must reject trailing postcard bytes"
    );
    let mut restored =
        Poseidon2UtxoTree::from_compressed_bytes(&cp_bytes).expect("restore checkpoint");
    assert_eq!(restored.state(), tree.state());
    assert_eq!(restored.live_utxo_count(), 2);

    // Spending replaces leaf 0 with SPENT_TOMBSTONE; double-spending fails cleanly.
    let spend_w = restored
        .spend_utxo(&op, &entry)
        .expect("spend live utxo on restored tree");
    assert_eq!(spend_w.pos, 0);
    assert_eq!(restored.live_utxo_count(), 1);
    assert!(restored.spend_utxo(&op, &entry).is_err());
    // Wrong value on spend of op2 must also fail.
    let mut wrong_entry2 = entry2;
    wrong_entry2.value += 1;
    assert!(restored.spend_utxo(&op2, &wrong_entry2).is_err());
}

#[tokio::test]
async fn plonky3_epoch_merkle_air_soundness_rejects_fake_utxo_value_and_double_spend() {
    let db = TempDb::new("epoch_soundness");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let l1 = Arc::new(StaticL1Settlement::new(100));
    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    // Dev-mode L1: unregistered deposits are reported as paying the network's vault.
    let vault = test_vault();
    l1.set_default_vault_script(vault.script_pubkey().unwrap());
    cfg.vault = Some(vault);
    cfg.l1_settlement = l1.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    // Block 1: Coinbase to Alice.
    let pkg1 = handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("produce block 1");
    let cb1_txid = pkg1.block.transactions[0].txid().expect("cb1 txid");
    let cb1_val = pkg1.block.transactions[0].body.outputs[0].value;
    let cb1_entry = UtxoEntry {
        value: cb1_val,
        recipient_pk_hash: alice_hash,
        height: 1,
    };

    // Block 2: Peg-In + standard transfer + Peg-Out + fee.
    l1.set_height(110);
    let pegin_tx = Transaction::pegin(
        DEFAULT_CHAIN_ID,
        vec![TxOut::pegin(
            40_000,
            bob_hash,
            BitcoinL1Origin {
                l1_txid: [0xCD; 32],
                l1_vout: 0,
                l1_block_height: 100,
            },
        )],
    );
    let dest_kp = TaprootKeypair::generate().expect("taproot dest");
    let dest_spk = dest_kp.p2tr_script_pubkey().expect("p2tr spk").into_bytes();
    let fee = 2_000u64;
    let pegout_val = 15_000u64;
    let mut spend_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![
            TxOut::standard(cb1_val - pegout_val - fee, bob_hash),
            TxOut::pegout(pegout_val, dest_spk, false),
        ],
    );
    spend_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign spend tx");
    handle.submit_tx(spend_tx).await.expect("submit spend tx");

    let pkg2 = handle
        .produce_block(Some(alice_hash), vec![pegin_tx], voters, [0x22; 32], 100)
        .await
        .expect("produce block 2");

    let packages = vec![pkg1, pkg2];
    let stateless_io =
        compute_stateless_epoch_io_commitment(&packages).expect("stateless io commitment");

    // Stateless Watchtower checks: tampered transactions (merkle_root mismatch) or extra
    // unconsumed spent_utxos in BlockPackage must be rejected immediately.
    let mut bad_merkle_pkgs = packages.clone();
    bad_merkle_pkgs[1].block.transactions[0].body.outputs[0].value += 1;
    assert!(compute_stateless_epoch_io_commitment(&bad_merkle_pkgs).is_err());

    let mut extra_spent_pkgs = packages.clone();
    extra_spent_pkgs[0]
        .spent_utxos
        .push(blockchain::domain::model::SpentUtxo {
            outpoint: OutPoint {
                txid: [0xEE; 32],
                vout: 7,
            },
            entry: cb1_entry.clone(),
        });
    assert!(compute_stateless_epoch_io_commitment(&extra_spent_pkgs).is_err());

    let mut tree = Poseidon2UtxoTree::new();
    let witness = tree
        .extract_epoch_witness(&packages)
        .expect("extract 2-block epoch witness");
    assert_eq!(witness.public_inputs.tx_io_commitment, stateless_io);
    assert_eq!(witness.public_inputs.new_zk_state.next_leaf_index, 4); // cb1, cb2, pegin, bob_out (pegout excluded!)

    let prover = Plonky3BlockProver::new();
    let epoch_proof = prover.prove_epoch(&witness).expect("prove 2-block epoch");
    prover
        .verify_epoch(&epoch_proof)
        .expect("verify valid 2-block epoch proof");

    let (valid_trace, valid_pvs) =
        build_epoch_trace_and_public_values(&witness).expect("build epoch trace");
    let report = check_all_constraints(&QtreexoEpochStateAir, &valid_trace, &valid_pvs, None);
    assert!(
        report.failures.is_empty(),
        "unexpected epoch AIR failures: {:?}",
        report.failures
    );

    // (a) Forging spent UTXO value relative to its Merkle leaf hash must fail cleanly.
    let mut forged_val_witness = witness.clone();
    for step in &mut forged_val_witness.blocks[1].steps {
        if let ZkEpochStep::MerkleUtxo(mw) = step
            && mw.kind == ZkMerkleOpKind::TxInputSpend
        {
            mw.entry.value += 5_000;
        }
    }
    assert!(matches!(
        prover.prove_epoch(&forged_val_witness),
        Err(ZkProverError::InvalidWitness(_))
    ));

    // (b) Tampering with a Merkle sibling in the witness must fail old_root verification.
    let mut forged_sib_witness = witness.clone();
    for step in &mut forged_sib_witness.blocks[1].steps {
        if let ZkEpochStep::MerkleUtxo(mw) = step
            && mw.kind == ZkMerkleOpKind::TxInputSpend
        {
            mw.siblings[0][0] = (mw.siblings[0][0] + 1) % BabyBear::ORDER_U32;
        }
    }
    assert!(matches!(
        prover.prove_epoch(&forged_sib_witness),
        Err(ZkProverError::InvalidWitness(_))
    ));

    // (b2) A standard transaction witness stripped of all outputs (TxInputSpend -> TxFee) must fail.
    let mut zero_out_witness = witness;
    zero_out_witness.blocks[1].steps.retain(|s| {
        !matches!(
            s,
            ZkEpochStep::PegOut { .. }
                | ZkEpochStep::MerkleUtxo(_)
                    if matches!(s, ZkEpochStep::PegOut { .. })
                        || matches!(s, ZkEpochStep::MerkleUtxo(mw) if mw.kind == ZkMerkleOpKind::TxOutputCreate)
        )
    });
    assert!(matches!(
        prover.prove_epoch(&zero_out_witness),
        Err(ZkProverError::InvalidWitness(_))
    ));

    // (c) Direct polynomial soundness: mutating a Poseidon2 permutation output cell violates AIR constraints.
    let mut bad_p2_trace = valid_trace;
    bad_p2_trace.values[P2_OUT] += BabyBear::ONE;
    let p2_report = check_all_constraints(&QtreexoEpochStateAir, &bad_p2_trace, &valid_pvs, None);
    assert!(
        !p2_report.failures.is_empty(),
        "epoch AIR failed to detect corrupted Poseidon2 permutation output"
    );

    // (d) Tampering with new_zk_state.root or tx_io_commitment in ZkEpochProof must fail verify_epoch.
    let mut bad_root_proof = epoch_proof.clone();
    bad_root_proof.public_inputs.new_zk_state.root[0] =
        (bad_root_proof.public_inputs.new_zk_state.root[0] + 1) % BabyBear::ORDER_U32;
    assert!(prover.verify_epoch(&bad_root_proof).is_err());

    let mut bad_io_proof = epoch_proof;
    bad_io_proof.public_inputs.tx_io_commitment[0] =
        (bad_io_proof.public_inputs.tx_io_commitment[0] + 1) % BabyBear::ORDER_U32;
    assert!(prover.verify_epoch(&bad_io_proof).is_err());

    handle.shutdown().await;
}

#[tokio::test]
async fn epoch_proving_worker_rest_grpc_l1_qtrz_anchor_and_rollback() {
    let db = TempDb::new("epoch_worker_qtrz");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let (reg, meter_provider, metrics) = isolated_prometheus_metrics();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    cfg.zk_prover = Some(Arc::new(Plonky3BlockProver::new()));
    cfg.zk_epoch_blocks = 3;
    cfg.metrics = metrics.clone();
    let handle = spawn_node_actor(cfg).expect("spawn bridge");
    let zk_worker = spawn_zk_prover_worker(handle.clone());

    let mut rpc_state = RpcState::new(handle.clone(), None);
    rpc_state.metrics = metrics.clone();
    rpc_state.prometheus_registry = Some(reg.clone());
    let rpc = spawn_rpc_server("127.0.0.1:0".parse().expect("rpc addr"), rpc_state)
        .await
        .expect("spawn rpc");

    let mut grpc_state = GrpcState::new(handle.clone(), None);
    grpc_state.metrics = metrics;
    let grpc = spawn_grpc_server("127.0.0.1:0".parse().expect("grpc addr"), grpc_state)
        .await
        .expect("spawn grpc");

    // Block 1: Coinbase to Alice.
    let pkg1 = handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("produce block 1");

    // Block 2: Payment Alice -> Bob.
    handle
        .build_and_submit_payment(alice_seed.clone(), bob_hash, 30_000, 1_000)
        .await
        .expect("submit payment 1");
    let pkg2 = handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("produce block 2");

    // Block 3 (closes 3-block epoch 1..=3): Peg-Out burn from Alice.
    let dest_kp = TaprootKeypair::generate().expect("dest kp");
    let dest_spk = dest_kp.p2tr_script_pubkey().expect("p2tr spk").into_bytes();
    handle
        .build_and_submit_pegout(alice_seed, dest_spk, 12_000, 500, false)
        .await
        .expect("submit pegout");
    let pkg3 = handle
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 3");

    // Poll until background ZkProverWorker finishes proving Epoch 1..=3.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    let ep_proof = loop {
        if let Some(p) = handle
            .get_zk_epoch_proof(1, 3)
            .await
            .expect("get epoch proof")
        {
            break p;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for background Marco 4B epoch proof"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(ep_proof.public_inputs.start_height, 1);
    assert_eq!(ep_proof.public_inputs.end_height, 3);
    assert_eq!(ep_proof.public_inputs.total_fees, 1_500);
    assert_eq!(ep_proof.public_inputs.total_pegout, 12_000);

    // Stateless Watchtower tx_io_commitment verification over [pkg1, pkg2, pkg3] (0 UTXOs needed!).
    let expected_io = compute_stateless_epoch_io_commitment(&[pkg1, pkg2, pkg3])
        .expect("stateless watchtower io");
    assert_eq!(ep_proof.public_inputs.tx_io_commitment, expected_io);

    // REST GET /zk/accumulator/3 and GET /zk/epochs/1/3/proof
    let (acc_status, acc_body) = http_request(rpc.local_addr, "GET", "/zk/accumulator/3").await;
    assert_eq!(acc_status, 200, "unexpected accumulator body: {acc_body}");
    let acc_resp: ZkAccumulatorResponse =
        serde_json::from_str(&acc_body).expect("parse ZkAccumulatorResponse");
    assert_eq!(acc_resp.height, 3);
    assert_eq!(
        acc_resp.next_leaf_index,
        ep_proof.public_inputs.new_zk_state.next_leaf_index
    );

    let (ep_status, ep_body) = http_request(rpc.local_addr, "GET", "/zk/epochs/1/3/proof").await;
    assert_eq!(ep_status, 200, "unexpected epoch proof body: {ep_body}");
    let ep_rest: ZkEpochProofResponse =
        serde_json::from_str(&ep_body).expect("parse ZkEpochProofResponse");
    assert!(ep_rest.verified);
    assert_eq!(ep_rest.start_height, 1);
    assert_eq!(ep_rest.end_height, 3);

    // gRPC GetEpochZkProof & VerifyEpochZkProof
    let mut grpc_client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");
    let ep_grpc = grpc_client
        .get_epoch_zk_proof(GetEpochZkProofRequest {
            start_height: 1,
            end_height: 3,
            generate_if_missing: false,
        })
        .await
        .expect("grpc get_epoch_zk_proof")
        .into_inner();
    assert_eq!(ep_grpc.start_height, 1);
    assert_eq!(ep_grpc.end_height, 3);
    assert_eq!(ep_grpc.total_fees_sats, 1_500);
    assert_eq!(ep_grpc.total_pegout_sats, 12_000);

    let verify_ep_ok = grpc_client
        .verify_epoch_zk_proof(VerifyEpochZkProofRequest {
            proof_bytes: ep_grpc.proof_bytes.clone(),
        })
        .await
        .expect("grpc verify_epoch_zk_proof")
        .into_inner();
    assert!(verify_ep_ok.valid);

    let mut bad_ep: ZkEpochProof =
        postcard::from_bytes(&ep_grpc.proof_bytes).expect("decode ZkEpochProof");
    let mid = bad_ep.proof_bytes.len() / 2;
    bad_ep.proof_bytes[mid] ^= 0x01;
    let bad_ep_bytes = postcard::to_allocvec(&bad_ep).expect("encode bad ZkEpochProof");
    let verify_ep_bad = grpc_client
        .verify_epoch_zk_proof(VerifyEpochZkProofRequest {
            proof_bytes: bad_ep_bytes,
        })
        .await
        .expect("grpc verify bad epoch")
        .into_inner();
    assert!(!verify_ep_bad.valid);
    assert!(!verify_ep_bad.error.is_empty());

    let mut trailing_ep_bytes = ep_grpc.proof_bytes.clone();
    trailing_ep_bytes.push(0x00);
    let trailing_err = grpc_client
        .verify_epoch_zk_proof(VerifyEpochZkProofRequest {
            proof_bytes: trailing_ep_bytes,
        })
        .await
        .expect_err("gRPC VerifyEpochZkProof must reject trailing bytes");
    assert_eq!(trailing_err.code(), tonic::Code::InvalidArgument);

    // Bitcoin L1 QTRZ Dual Anchor Commitment (224B Tapscript/P2MR + 80B OP_RETURN v2)
    let commitment = handle
        .build_anchor_commitment(Some(3))
        .await
        .expect("build QTRZ L1 anchor commitment");
    let zk_ext = commitment
        .zk_anchor
        .as_ref()
        .expect("zk_anchor extension populated");
    assert_eq!(zk_ext.epoch_start_height, 1);
    assert_eq!(
        zk_ext.new_next_leaf_index,
        ep_proof.public_inputs.new_zk_state.next_leaf_index
    );
    assert_eq!(
        zk_ext.zk_proof_hash,
        ep_proof.commitment_hash().expect("proof hash")
    );

    let tap_payload = commitment.tapscript_payload();
    assert_eq!(tap_payload.len(), 224);
    assert_eq!(&tap_payload[0..4], &ANCHOR_ZK_MAGIC);
    let op_ret = commitment.op_return_payload();
    assert_eq!(&op_ret[0..4], &ANCHOR_ZK_MAGIC);

    // Sign and verify real BIP-341 Taproot P2TR & BIP-360 P2MR Bitcoin L1 anchor transactions with QTRZ!
    let fed_kp = TaprootKeypair::generate().expect("fed kp");
    let signers = SignerPolicy::new(vec![fed_kp.x_only_public_key().unwrap().serialize()], 1);
    let funding = L1FundingUtxo {
        txid: Txid::from_byte_array([0x44; 32]),
        vout: 0,
        value_sats: 25_000,
        script_pubkey: signers.script_pubkey().expect("signers spk"),
    };
    let (p2tr_tx, _) = build_and_sign_anchor_tx(
        L1OutputMode::TaprootP2tr,
        &signers,
        &[&fed_kp],
        &funding,
        &commitment,
        1_000,
    )
    .expect("build QTRZ P2TR tx");
    verify_taproot_anchor_tx(&p2tr_tx, &commitment).expect("verify QTRZ P2TR outputs");
    verify_threshold_spend(&p2tr_tx, 0, &[funding.to_prevout()], &signers)
        .expect("verify QTRZ P2TR script-path signature");

    let (p2mr_tx, _) = build_and_sign_anchor_tx(
        L1OutputMode::Bip360P2mr,
        &signers,
        &[&fed_kp],
        &funding,
        &commitment,
        1_000,
    )
    .expect("build QTRZ P2MR tx");
    verify_p2mr_anchor_tx(&p2mr_tx, &commitment).expect("verify QTRZ BIP-360 P2MR outputs");

    let _ = grpc_client
        .list_l1_anchors(ListL1AnchorsRequest {})
        .await
        .expect("list_l1_anchors");

    // Prometheus metrics for Marco 4B
    let prom_text = render_prometheus_metrics(&reg).expect("render prometheus");
    assert!(prom_text.contains("qtreexo_zk_epoch_prove_duration_seconds"));
    assert!(prom_text.contains("qtreexo_zk_epoch_proof_bytes"));
    assert!(prom_text.contains("qtreexo_zk_accumulator_leaves"));

    // Atomic rollback at height 3 must purge ZK_EPOCH_PROOFS_TABLE[(1..=3)] & ZK_STATE_ROOTS_TABLE[3]!
    handle.rollback_tip().await.expect("rollback block 3");
    assert_eq!(
        handle
            .get_zk_epoch_proof(1, 3)
            .await
            .expect("epoch proof after rollback"),
        None
    );
    assert_eq!(
        handle
            .get_zk_state_root(3)
            .await
            .expect("state root 3 after rollback"),
        None
    );
    let (ep_after_status, _) = http_request(rpc.local_addr, "GET", "/zk/epochs/1/3/proof").await;
    assert_eq!(ep_after_status, 404);

    zk_worker.shutdown();
    grpc.shutdown();
    rpc.shutdown();
    handle.shutdown().await;
    let _ = meter_provider.shutdown();
}
