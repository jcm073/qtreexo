use blockchain::adapters::bitcoin_taproot::TaprootKeypair;
use blockchain::adapters::grpc_api::proto::qtreexo_node_client::QtreexoNodeClient;
use blockchain::adapters::grpc_api::proto::{
    GetBalanceRequest, GetBlockRequest, GetKemPublicKeyRequest, GetMempoolRequest,
    GetPegOutProofRequest, GetStatusRequest, ListL1AnchorsRequest, ListPegOutsRequest,
    PublishL1AnchorRequest, SubmitSealedTransactionRequest, SubmitTransactionRequest,
    SubscribeBlocksRequest, SubscribePegOutsRequest, SubscribeTransactionsRequest,
};
use blockchain::adapters::grpc_api::{GRPC_SEALED_TX_AAD, GrpcState, spawn_grpc_server};
use blockchain::adapters::node_actor::{NodeConfig, spawn_node_actor};
use blockchain::adapters::peer_identity::Libp2pPeerVerifier;
use blockchain::adapters::rest_api::SEALED_TX_AAD;
use blockchain::domain::crypto::{MlDsaSecretSeed, PqKem, PqKemPublicKey, PqKemSecretKey};
use blockchain::domain::l1::PegOutBurnProof;
use blockchain::domain::mast::{MastOp, MastScript, MastTree, MastWitness, MastWitnessArg};
use blockchain::domain::model::{
    Block, BlockPackage, CommitteeConfig, DEFAULT_CHAIN_ID, InputWitness, OutPoint, Transaction,
    TxOut, UtxoEntry,
};
use blockchain::domain::rotation::RotationParams;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::time::timeout;
use tonic::Code;
use tonic::codec::CompressionEncoding;
use tonic::transport::Endpoint;
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_reflection::pb::v1::server_reflection_client::ServerReflectionClient;
use tonic_reflection::pb::v1::server_reflection_request::MessageRequest;
use tonic_reflection::pb::v1::server_reflection_response::MessageResponse;
use tonic_reflection::pb::v1::{ListServiceResponse, ServerReflectionRequest};

static GRPC_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let id = GRPC_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_grpc_{name}_{pid}_{id}.redb"));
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

#[tokio::test]
async fn grpc_unary_core_and_l1_queries() {
    let db = TempDb::new("unary_l1");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee.clone());
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        GrpcState::new(handle.clone(), None),
    )
    .await
    .expect("spawn grpc");

    let mut client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");

    let initial = client
        .get_status(GetStatusRequest {})
        .await
        .expect("initial status")
        .into_inner();
    assert_eq!(initial.mode, "bridge");
    assert_eq!(initial.chain_id, DEFAULT_CHAIN_ID);
    assert_eq!(initial.height, 0);
    assert_eq!(initial.committee_size, 4);
    assert_eq!(initial.committee_quorum, 3);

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

    // Submit a Peg-Out burn transaction into mempool.
    let dest_kp = TaprootKeypair::generate().expect("dest kp");
    let dest_spk = dest_kp.p2tr_script_pubkey().expect("p2tr spk").into_bytes();
    let mut burn_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![
            TxOut::pegout(100_000, dest_spk.clone(), false),
            TxOut::standard(cb1_val - 100_500, alice_hash),
        ],
    );
    burn_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign burn");
    let burn_txid = handle.submit_tx(burn_tx).await.expect("submit burn tx");

    let mempool = client
        .get_mempool(GetMempoolRequest {})
        .await
        .expect("get_mempool")
        .into_inner();
    assert_eq!(mempool.count, 1);
    assert_eq!(mempool.total_fees_sats, 500);
    assert_eq!(mempool.txids, vec![burn_txid.to_vec()]);

    // Block 2: Mine Peg-Out burn.
    handle
        .produce_block(None, vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 2");

    let status = client
        .get_status(GetStatusRequest {})
        .await
        .expect("status after 2 blocks")
        .into_inner();
    assert_eq!(status.height, 2);
    assert_eq!(status.tip_hash.len(), 32);
    assert_eq!(status.mempool_size, 0);

    let blk1 = client
        .get_block(GetBlockRequest {
            height: 1,
            include_utreexo_proof: false,
        })
        .await
        .expect("get_block 1")
        .into_inner();
    assert!(blk1.block_package_bytes.is_empty());
    let decoded_blk1: Block = postcard::from_bytes(&blk1.block_bytes).expect("decode block 1");
    assert_eq!(decoded_blk1.header.height, 1);

    let blk2 = client
        .get_block(GetBlockRequest {
            height: 2,
            include_utreexo_proof: true,
        })
        .await
        .expect("get_block 2")
        .into_inner();
    assert_eq!(blk2.vote_count, 3);
    assert!(!blk2.block_package_bytes.is_empty());
    let decoded_pkg2: BlockPackage =
        postcard::from_bytes(&blk2.block_package_bytes).expect("decode package 2");
    assert_eq!(decoded_pkg2.block.header.height, 2);

    let not_found = client
        .get_block(GetBlockRequest {
            height: 999,
            include_utreexo_proof: false,
        })
        .await
        .expect_err("block 999 should fail");
    assert_eq!(not_found.code(), Code::NotFound);

    let bal = client
        .get_balance(GetBalanceRequest {
            pk_hash: alice_hash.to_vec(),
        })
        .await
        .expect("get_balance")
        .into_inner();
    assert_eq!(bal.confirmed_sats, cb1_val - 100_500);
    assert_eq!(bal.utxos.len(), 1);

    let bad_bal = client
        .get_balance(GetBalanceRequest {
            pk_hash: vec![1, 2, 3],
        })
        .await
        .expect_err("short pk_hash rejected");
    assert_eq!(bad_bal.code(), Code::InvalidArgument);

    let pegouts = client
        .list_peg_outs(ListPegOutsRequest { from_height: 0 })
        .await
        .expect("list_peg_outs")
        .into_inner();
    assert_eq!(pegouts.receipts.len(), 1);
    assert_eq!(pegouts.receipts[0].l2_txid, burn_txid.to_vec());
    assert_eq!(pegouts.receipts[0].amount_sats, 100_000);
    assert_eq!(pegouts.receipts[0].l1_script_pubkey, dest_spk);

    let proof_resp = client
        .get_peg_out_proof(GetPegOutProofRequest {
            l2_txid: burn_txid.to_vec(),
            l2_vout: 0,
            from_epoch: None,
            allow_unanchored: false,
        })
        .await
        .expect("get_peg_out_proof")
        .into_inner();
    assert_eq!(proof_resp.committee_vote_count, 3);
    // No anchor keys on this network: no link, no anchored height.
    assert_eq!(proof_resp.anchored_height, None);
    assert!(proof_resp.anchor_l1_txid.is_empty());
    assert_eq!(proof_resp.committee_epoch, 0);
    assert_eq!(proof_resp.epoch_chain_steps, 0);
    let burn_proof: PegOutBurnProof =
        postcard::from_bytes(&proof_resp.proof_bytes).expect("decode burn proof");
    burn_proof
        .verify(
            &committee,
            &RotationParams::default(),
            DEFAULT_CHAIN_ID,
            &Libp2pPeerVerifier,
        )
        .expect("stateless burn proof verification succeeds");

    let anchors = client
        .list_l1_anchors(ListL1AnchorsRequest {})
        .await
        .expect("list_l1_anchors")
        .into_inner();
    assert!(anchors.anchors.is_empty());

    let anchor_err = client
        .publish_l1_anchor(PublishL1AnchorRequest { height: None })
        .await
        .expect_err("StaticL1Settlement cannot broadcast L1 anchor");
    assert_eq!(anchor_err.code(), Code::Unavailable);

    grpc.shutdown();
    handle.shutdown().await;
}

#[tokio::test]
async fn grpc_pqc_sealed_and_mast_binary_submission() {
    let db = TempDb::new("sealed_mast");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (bob_seed, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    let kem_pair = Arc::new(PqKemSecretKey::generate().expect("kem keygen"));
    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        GrpcState::new(handle.clone(), Some(kem_pair)),
    )
    .await
    .expect("spawn grpc");

    let mut client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");

    // Block 1: Mint coinbase to Alice.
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

    // Fetch ML-KEM-768 public key & gRPC domain AAD.
    let kem_info = client
        .get_kem_public_key(GetKemPublicKeyRequest {})
        .await
        .expect("get_kem_public_key")
        .into_inner();
    assert_eq!(kem_info.algorithm, "ML-KEM-768+BLAKE3-KDF+ChaCha20Poly1305");
    assert_eq!(kem_info.aad, GRPC_SEALED_TX_AAD);
    assert_eq!(kem_info.public_key.len(), 1184);
    let ek = PqKemPublicKey(kem_info.public_key.clone());

    // Build 2-leaf P2MR MAST lock transaction.
    let leaf0 = MastScript::new(vec![MastOp::CheckSig {
        pubkey_hash: alice_hash,
    }]);
    let leaf1 = MastScript::new(vec![MastOp::CheckSig {
        pubkey_hash: bob_hash,
    }]);
    let tree = MastTree::from_leaves(vec![leaf0, leaf1.clone()]).expect("mast tree");
    let mast_commitment = tree.output_commitment();

    let mut lock_tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: cb1_txid,
            vout: 0,
        }],
        vec![
            TxOut::mast(200_000, mast_commitment),
            TxOut::standard(cb1_val - 200_500, alice_hash),
        ],
    );
    lock_tx
        .sign_all_inputs(&[(&alice_seed, &cb1_entry)])
        .expect("sign lock");
    let lock_txid = lock_tx.txid().expect("lock txid");
    let lock_tx_bytes = lock_tx.serialize().expect("serialize lock tx");

    // Cross-protocol REST AAD must be rejected on gRPC.
    let wrong_aad_env = PqKem::seal_envelope(&ek, SEALED_TX_AAD, &lock_tx_bytes).expect("seal");
    let wrong_aad_err = client
        .submit_sealed_transaction(SubmitSealedTransactionRequest {
            envelope_bytes: postcard::to_allocvec(&wrong_aad_env).expect("encode"),
        })
        .await
        .expect_err("wrong protocol AAD rejected");
    assert_eq!(wrong_aad_err.code(), Code::InvalidArgument);

    // Tampered ciphertext must fail authentication.
    let mut tampered_env = PqKem::seal_envelope(&ek, &kem_info.aad, &lock_tx_bytes).expect("seal");
    tampered_env.ciphertext[0] ^= 0xff;
    let tamper_err = client
        .submit_sealed_transaction(SubmitSealedTransactionRequest {
            envelope_bytes: postcard::to_allocvec(&tampered_env).expect("encode"),
        })
        .await
        .expect_err("tampered envelope rejected");
    assert_eq!(tamper_err.code(), Code::InvalidArgument);

    // Valid sealed envelope accepted and added to mempool.
    let valid_env = PqKem::seal_envelope(&ek, &kem_info.aad, &lock_tx_bytes).expect("seal");
    let sealed_resp = client
        .submit_sealed_transaction(SubmitSealedTransactionRequest {
            envelope_bytes: postcard::to_allocvec(&valid_env).expect("encode"),
        })
        .await
        .expect("submit_sealed_transaction")
        .into_inner();
    assert_eq!(sealed_resp.txid, lock_txid.to_vec());

    // Confirm MAST lock tx in block 2.
    handle
        .produce_block(None, vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("produce block 2");

    // Spend MAST UTXO via Leaf 1 and submit directly over binary `submit_transaction`.
    let cb1_leaf1 = tree.proof_for_leaf(1).expect("proof leaf 1");
    let leaf1_hash = leaf1.leaf_hash().expect("leaf1 hash");
    let mut mast_spend = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![OutPoint {
            txid: lock_txid,
            vout: 0,
        }],
        vec![TxOut::standard(199_000, bob_hash)],
    );
    let mast_digest = mast_spend
        .mast_signing_digest(0, 200_000, &mast_commitment, &leaf1_hash)
        .expect("mast digest");
    let bob_sig = bob_seed.sign(&mast_digest);
    mast_spend.witnesses = vec![InputWitness::mast_script(MastWitness {
        leaf_script: leaf1,
        control_block: cb1_leaf1,
        args: vec![MastWitnessArg::Sig {
            public_key: Box::new(bob_pk),
            signature: Box::new(bob_sig),
        }],
    })];
    let mast_spend_txid = mast_spend.txid().expect("mast spend txid");

    let submit_resp = client
        .submit_transaction(SubmitTransactionRequest {
            tx_bytes: mast_spend.serialize().expect("serialize mast spend"),
        })
        .await
        .expect("submit_transaction")
        .into_inner();
    assert_eq!(submit_resp.txid, mast_spend_txid.to_vec());

    // Mine block 3 and verify Bob's balance.
    handle
        .produce_block(None, vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 3");

    let bob_bal = client
        .get_balance(GetBalanceRequest {
            pk_hash: bob_hash.to_vec(),
        })
        .await
        .expect("bob balance")
        .into_inner();
    assert_eq!(bob_bal.confirmed_sats, 199_000);

    grpc.shutdown();
    handle.shutdown().await;
}

#[tokio::test]
async fn grpc_client_and_server_streaming() {
    let db = TempDb::new("streaming");
    let (committee, voters) = build_bft_committee();
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().expect("bob");
    let bob_hash = bob_pk.to_pubkey_hash();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        GrpcState::new(handle.clone(), None),
    )
    .await
    .expect("spawn grpc");

    let mut client = QtreexoNodeClient::connect(format!("http://{}", grpc.local_addr))
        .await
        .expect("connect grpc");

    // Mint 2 independent coinbase UTXOs to Alice (blocks 1 and 2).
    let pkg1 = handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("block 1");
    let pkg2 = handle
        .produce_block(Some(alice_hash), vec![], voters.clone(), [0u8; 32], 100)
        .await
        .expect("block 2");

    let utxo1 = (
        OutPoint {
            txid: pkg1.block.transactions[0].txid().expect("txid1"),
            vout: 0,
        },
        UtxoEntry {
            value: pkg1.block.transactions[0].body.outputs[0].value,
            recipient_pk_hash: alice_hash,
            height: 1,
        },
    );
    let utxo2 = (
        OutPoint {
            txid: pkg2.block.transactions[0].txid().expect("txid2"),
            vout: 0,
        },
        UtxoEntry {
            value: pkg2.block.transactions[0].body.outputs[0].value,
            recipient_pk_hash: alice_hash,
            height: 2,
        },
    );

    // Subscribe to reactive server streams BEFORE submitting transactions or mining.
    let mut block_stream = client
        .subscribe_blocks(SubscribeBlocksRequest {
            include_utreexo_proof: true,
        })
        .await
        .expect("subscribe_blocks")
        .into_inner();
    let mut tx_stream = client
        .subscribe_transactions(SubscribeTransactionsRequest {})
        .await
        .expect("subscribe_transactions")
        .into_inner();
    let mut pegout_stream = client
        .subscribe_peg_outs(SubscribePegOutsRequest {})
        .await
        .expect("subscribe_peg_outs")
        .into_inner();

    // Build tx 1 (standard) and tx 2 (forced-exit Peg-Out burn).
    let mut tx1 = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![utxo1.0.clone()],
        vec![TxOut::standard(utxo1.1.value - 500, bob_hash)],
    );
    tx1.sign_all_inputs(&[(&alice_seed, &utxo1.1)])
        .expect("sign tx1");
    let tx1_id = tx1.txid().expect("tx1 id");
    let tx1_bytes = tx1.serialize().expect("serialize tx1");

    let dest_kp = TaprootKeypair::generate().expect("dest kp");
    let dest_spk = dest_kp.p2tr_script_pubkey().expect("p2tr spk").into_bytes();
    let mut tx2 = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![utxo2.0.clone()],
        vec![
            TxOut::pegout(250_000, dest_spk, true),
            TxOut::standard(utxo2.1.value - 250_500, alice_hash),
        ],
    );
    tx2.sign_all_inputs(&[(&alice_seed, &utxo2.1)])
        .expect("sign tx2");
    let tx2_id = tx2.txid().expect("tx2 id");
    let tx2_bytes = tx2.serialize().expect("serialize tx2");

    // Client-streaming submission with 2 valid + 1 malformed entry.
    let batch_req = tokio_stream::iter(vec![
        SubmitTransactionRequest {
            tx_bytes: tx1_bytes.clone(),
        },
        SubmitTransactionRequest {
            tx_bytes: tx2_bytes,
        },
        SubmitTransactionRequest {
            tx_bytes: b"corrupt-postcard-tx".to_vec(),
        },
    ]);
    let batch_resp = client
        .submit_transaction_stream(batch_req)
        .await
        .expect("submit_transaction_stream")
        .into_inner();
    assert_eq!(batch_resp.accepted, 2);
    assert_eq!(batch_resp.rejected, 1);
    assert_eq!(batch_resp.results.len(), 3);
    assert!(batch_resp.results[0].accepted);
    assert!(batch_resp.results[1].accepted);
    assert!(!batch_resp.results[2].accepted);

    // Receive pushed transaction events reactively (no polling).
    let ev1 = timeout(Duration::from_secs(5), tx_stream.message())
        .await
        .expect("tx1 timeout")
        .expect("tx1 status")
        .expect("tx1 event");
    let ev2 = timeout(Duration::from_secs(5), tx_stream.message())
        .await
        .expect("tx2 timeout")
        .expect("tx2 status")
        .expect("tx2 event");
    assert_eq!(ev1.txid, tx1_id.to_vec());
    assert_eq!(ev1.tx_bytes, tx1_bytes);
    assert_eq!(ev2.txid, tx2_id.to_vec());

    // Mine block 3 containing both transactions.
    handle
        .produce_block(None, vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 3");

    let blk_ev = timeout(Duration::from_secs(5), block_stream.message())
        .await
        .expect("block timeout")
        .expect("block status")
        .expect("block event");
    assert_eq!(blk_ev.height, 3);
    assert_eq!(blk_ev.tx_count, 2);
    let decoded_pkg: BlockPackage =
        postcard::from_bytes(&blk_ev.block_package_bytes).expect("decode streamed pkg");
    assert_eq!(decoded_pkg.block.header.height, 3);

    let pegout_ev = timeout(Duration::from_secs(5), pegout_stream.message())
        .await
        .expect("pegout timeout")
        .expect("pegout status")
        .expect("pegout event");
    assert_eq!(pegout_ev.l2_txid, tx2_id.to_vec());
    assert_eq!(pegout_ev.l2_block_height, 3);
    assert_eq!(pegout_ev.amount_sats, 250_000);
    assert!(pegout_ev.forced_exit);

    grpc.shutdown();
    handle.shutdown().await;
}

#[tokio::test]
async fn grpc_health_reflection_and_zstd_compression() {
    let db = TempDb::new("health_refl_zstd");
    let (committee, voters) = build_bft_committee();
    let (_, alice_pk) = MlDsaSecretSeed::generate().expect("alice");
    let alice_hash = alice_pk.to_pubkey_hash();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(committee);
    let handle = spawn_node_actor(cfg).expect("spawn bridge");

    handle
        .produce_block(Some(alice_hash), vec![], voters, [0u8; 32], 100)
        .await
        .expect("produce block 1");

    let grpc = spawn_grpc_server(
        "127.0.0.1:0".parse().expect("addr"),
        GrpcState::new(handle.clone(), None),
    )
    .await
    .expect("spawn grpc");

    let channel = Endpoint::from_shared(format!("http://{}", grpc.local_addr))
        .expect("valid endpoint")
        .connect()
        .await
        .expect("connect channel");

    // 1. Standard Kubernetes gRPC Health check (`grpc.health.v1.Health`)
    let mut health = HealthClient::new(channel.clone());
    let server_health = health
        .check(HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("server health")
        .into_inner();
    assert_eq!(server_health.status, ServingStatus::Serving as i32);

    let node_health = health
        .check(HealthCheckRequest {
            service: "qtreexo.v1.QtreexoNode".to_string(),
        })
        .await
        .expect("QtreexoNode health")
        .into_inner();
    assert_eq!(node_health.status, ServingStatus::Serving as i32);

    // 2. gRPC Server Reflection (`grpcurl` / Postman discovery)
    let mut reflection = ServerReflectionClient::new(channel.clone());
    let req_stream = tokio_stream::iter(vec![ServerReflectionRequest {
        host: String::new(),
        message_request: Some(MessageRequest::ListServices(String::new())),
    }]);
    let mut refl_stream = reflection
        .server_reflection_info(req_stream)
        .await
        .expect("reflection call")
        .into_inner();
    let refl_msg = refl_stream
        .message()
        .await
        .expect("reflection status")
        .expect("reflection payload");
    let services = match refl_msg.message_response {
        Some(MessageResponse::ListServicesResponse(ListServiceResponse { service })) => {
            service.into_iter().map(|s| s.name).collect::<Vec<_>>()
        }
        other => panic!("unexpected reflection response: {other:?}"),
    };
    assert!(services.contains(&"qtreexo.v1.QtreexoNode".to_string()));
    assert!(services.contains(&"grpc.health.v1.Health".to_string()));

    // 3. End-to-end Zstd compression (`send_compressed` + `accept_compressed`)
    let mut zstd_client = QtreexoNodeClient::new(channel)
        .send_compressed(CompressionEncoding::Zstd)
        .accept_compressed(CompressionEncoding::Zstd);

    let status = zstd_client
        .get_status(GetStatusRequest {})
        .await
        .expect("zstd get_status")
        .into_inner();
    assert_eq!(status.height, 1);

    let blk = zstd_client
        .get_block(GetBlockRequest {
            height: 1,
            include_utreexo_proof: true,
        })
        .await
        .expect("zstd get_block")
        .into_inner();
    assert_eq!(blk.height, 1);
    assert!(!blk.block_package_bytes.is_empty());

    grpc.shutdown();
    handle.shutdown().await;
}
