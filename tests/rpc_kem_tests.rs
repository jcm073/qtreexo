use blockchain::adapters::keystore::{
    EncryptedKeystore, KEYSTORE_VERSION, KeystoreError, MIN_ARGON2_M_COST_KIB, MIN_ARGON2_T_COST,
};
use blockchain::adapters::mempool::MempoolSummary;
use blockchain::adapters::node_actor::{BalanceInfo, NodeConfig, NodeStatus, spawn_node_actor};
use blockchain::adapters::rest_api::{
    BlockResponse, KemPubkeyResponse, RpcState, SEALED_TX_AAD, SubmitSealedTxRequest,
    SubmitTxRequest, SubmitTxResponse, spawn_rpc_server,
};
use blockchain::domain::crypto::{MlDsaSecretSeed, PqKem, PqKemPublicKey, PqKemSecretKey};
use blockchain::domain::error::DomainError;
use blockchain::domain::model::{
    CommitteeConfig, DEFAULT_CHAIN_ID, INITIAL_BLOCK_SUBSIDY, OutPoint, Transaction, TxOut,
};
use proptest::prelude::*;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

static RPC_DB_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(name: &str, ext: &str) -> Self {
        let id = RPC_DB_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("blockchain_rpc_{name}_{pid}_{id}.{ext}"));
        let _ = std::fs::remove_file(&path);
        Self { path }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect rpc");
    let req = match body {
        Some(json) => format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    };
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

#[test]
fn ml_kem_768_and_chacha20poly1305_sealed_envelope_security() {
    let (dk, ek) = PqKemSecretKey::generate().expect("kem keygen");
    let (other_dk, _) = PqKemSecretKey::generate().expect("other kem keygen");
    assert_eq!(format!("{dk:?}"), "PqKemSecretKey([REDACTED])");

    let aad = b"blockchain/test/aad/v1";
    let plaintext = b"confidential post-quantum bitcoin L2 transaction payload";

    let envelope = PqKem::seal_envelope(&ek, aad, plaintext).expect("seal");
    let opened = PqKem::open_envelope(&dk, aad, &envelope).expect("open");
    assert_eq!(opened, plaintext);

    assert_eq!(
        PqKem::open_envelope(&other_dk, aad, &envelope),
        Err(DomainError::DecryptionFailed)
    );
    assert_eq!(
        PqKem::open_envelope(&dk, b"wrong-aad", &envelope),
        Err(DomainError::DecryptionFailed)
    );

    let mut tampered_ct = envelope.clone();
    tampered_ct.ciphertext[0] ^= 0xff;
    assert_eq!(
        PqKem::open_envelope(&dk, aad, &tampered_ct),
        Err(DomainError::DecryptionFailed)
    );

    let mut tampered_nonce = envelope.clone();
    tampered_nonce.nonce[0] ^= 0x01;
    assert_eq!(
        PqKem::open_envelope(&dk, aad, &tampered_nonce),
        Err(DomainError::DecryptionFailed)
    );

    let mut tampered_kem = envelope.clone();
    tampered_kem.kem_ciphertext[0] ^= 0x80;
    assert_eq!(
        PqKem::open_envelope(&dk, aad, &tampered_kem),
        Err(DomainError::DecryptionFailed)
    );
}

#[test]
fn argon2id_chacha20poly1305_keystore_security_and_aad_downgrade_protection() {
    let ks_file = TempFile::new("wallet", "key");
    let (dsa_seed, _) = MlDsaSecretSeed::generate().unwrap();
    let (kem_seed, _) = PqKemSecretKey::generate().unwrap();

    // Production Argon2id flow at the lowest accepted cost (19 MiB, t = 2) for test speed.
    let ks = EncryptedKeystore::seal_with_params(
        &dsa_seed,
        Some(&kem_seed),
        "super-strong-passphrase",
        MIN_ARGON2_M_COST_KIB,
        MIN_ARGON2_T_COST,
        1,
    )
    .unwrap();
    assert_eq!(ks.version, KEYSTORE_VERSION);
    assert_eq!(
        ks.address_hex,
        hex::encode(dsa_seed.public_key().to_pubkey_hash())
    );
    ks.save_to_file(&ks_file.path).unwrap();
    // Overwriting an existing keystore goes through the same atomic temp-file + rename path.
    ks.save_to_file(&ks_file.path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ks_file.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "keystore must be owner-only");
    }

    // Plaintext seed hex must NEVER appear in the saved file
    let raw_file = std::fs::read_to_string(&ks_file.path).unwrap();
    assert!(!raw_file.contains(&hex::encode(dsa_seed.as_bytes())));
    assert!(!raw_file.contains(&hex::encode(kem_seed.as_bytes())));

    // Reload and decrypt
    let loaded = EncryptedKeystore::load_from_file(&ks_file.path).unwrap();
    let (opened_dsa, opened_kem) = loaded.open("super-strong-passphrase").unwrap();
    assert_eq!(opened_dsa.as_bytes(), dsa_seed.as_bytes());
    assert_eq!(opened_kem.unwrap().as_bytes(), kem_seed.as_bytes());

    // Wrong password fails authentication
    assert!(matches!(
        loaded.open("wrong-password"),
        Err(KeystoreError::Decrypt)
    ));

    let pwd = "super-strong-passphrase";

    // Parameter tampering inside the accepted range fails because params are bound in AAD.
    let mut tampered = loaded.clone();
    tampered.m_cost_kib = MIN_ARGON2_M_COST_KIB + 1024;
    assert!(matches!(tampered.open(pwd), Err(KeystoreError::Decrypt)));

    // Out-of-range parameters are rejected before running the KDF (no huge allocation).
    let mut tampered = loaded.clone();
    tampered.m_cost_kib = u32::MAX;
    assert!(matches!(
        tampered.open(pwd),
        Err(KeystoreError::KdfParamsOutOfRange { .. })
    ));
    let mut tampered = loaded.clone();
    tampered.m_cost_kib = 2048;
    assert!(matches!(
        tampered.open(pwd),
        Err(KeystoreError::KdfParamsOutOfRange { .. })
    ));

    // Swapping the displayed address for an attacker's one is detected.
    let mut tampered = loaded.clone();
    tampered.address_hex = hex::encode([0xAA; 32]);
    assert!(matches!(tampered.open(pwd), Err(KeystoreError::Decrypt)));

    // has_kem, KDF name and version are authenticated / validated as well.
    let mut tampered = loaded.clone();
    tampered.has_kem = false;
    assert!(matches!(tampered.open(pwd), Err(KeystoreError::Decrypt)));
    let mut tampered = loaded.clone();
    tampered.kdf = "scrypt".to_string();
    assert!(matches!(
        tampered.open(pwd),
        Err(KeystoreError::UnsupportedKdf(_))
    ));
    let mut tampered = loaded;
    tampered.version = 1;
    assert!(matches!(
        tampered.open(pwd),
        Err(KeystoreError::UnsupportedVersion(1))
    ));

    // Weak parameters cannot be used to create a keystore either.
    assert!(matches!(
        EncryptedKeystore::seal_with_params(&dsa_seed, None, pwd, 4096, 2, 1),
        Err(KeystoreError::KdfParamsOutOfRange { .. })
    ));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn prop_ml_kem_envelope_roundtrip_arbitrary_payload(
        seed in any::<[u8; 64]>(),
        aad in prop::collection::vec(any::<u8>(), 0..64),
        plaintext in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let dk = PqKemSecretKey::from_bytes(&seed).expect("seed");
        let ek = dk.public_key();
        let env = PqKem::seal_envelope(&ek, &aad, &plaintext).expect("seal");
        let opened = PqKem::open_envelope(&dk, &aad, &env).expect("open");
        prop_assert_eq!(opened, plaintext);
    }
}

#[tokio::test]
async fn axum_rpc_endpoints_and_sealed_tx_submission() {
    let db = TempFile::new("axum", "redb");
    let seq = MlDsaSecretSeed::from_bytes(&[55u8; 32]).unwrap();
    let alice = MlDsaSecretSeed::from_bytes(&[1u8; 32]).unwrap();
    let bob = MlDsaSecretSeed::from_bytes(&[2u8; 32]).unwrap();

    let alice_h = alice.public_key().to_pubkey_hash();
    let bob_h = bob.public_key().to_pubkey_hash();

    let mut cfg = NodeConfig::bridge(&db.path);
    cfg.committee = Some(CommitteeConfig::single_dev(seq.public_key()));
    let handle = spawn_node_actor(cfg).unwrap();

    let pkg1 = handle
        .produce_block(
            Some(alice_h),
            vec![],
            vec![(0, seq.clone())],
            [0u8; 32],
            100,
        )
        .await
        .unwrap();
    let alice_op = OutPoint {
        txid: pkg1.block.transactions[0].txid().unwrap(),
        vout: 0,
    };

    let kem_pair = PqKemSecretKey::generate().unwrap();
    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        RpcState::new(handle.clone(), Some(Arc::new(kem_pair))),
    )
    .await
    .unwrap();
    let addr = rpc.local_addr;

    // 1. GET /health
    let (code, body) = http_request(addr, "GET", "/health", None).await;
    assert_eq!(code, 200);
    let status: NodeStatus = serde_json::from_str(&body).unwrap();
    assert_eq!(status.height, 1);
    assert_eq!(status.committee_quorum, 1);

    // 2. GET /blocks/1 and /blocks/999
    let (code, body) = http_request(addr, "GET", "/blocks/1", None).await;
    assert_eq!(code, 200);
    let blk: BlockResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(blk.block.header.height, 1);
    assert_eq!(blk.hash, hex::encode(pkg1.block.hash()));

    let (code, _) = http_request(addr, "GET", "/blocks/999", None).await;
    assert_eq!(code, 404);

    // 3. GET /address/{alice}/balance
    let alice_addr = hex::encode(alice_h);
    let (code, body) =
        http_request(addr, "GET", &format!("/address/{alice_addr}/balance"), None).await;
    assert_eq!(code, 200);
    let bal: BalanceInfo = serde_json::from_str(&body).unwrap();
    assert_eq!(bal.confirmed, INITIAL_BLOCK_SUBSIDY);
    let alice_entry = bal.utxos[0].entry.clone();

    // 4. GET /kem/pubkey
    let (code, body) = http_request(addr, "GET", "/kem/pubkey", None).await;
    assert_eq!(code, 200);
    let kem_resp: KemPubkeyResponse = serde_json::from_str(&body).unwrap();
    let server_ek = PqKemPublicKey(hex::decode(&kem_resp.public_key_hex).unwrap());

    // 5. POST /tx/sealed
    let mut tx = Transaction::unsigned(
        DEFAULT_CHAIN_ID,
        vec![alice_op],
        vec![
            TxOut::standard(75_000, bob_h),
            TxOut::standard(INITIAL_BLOCK_SUBSIDY - 76_000, alice_h),
        ],
    );
    tx.sign_all_inputs(&[(&alice, &alice_entry)]).unwrap();
    let expected_txid = hex::encode(tx.txid().unwrap());

    let tx_bytes = tx.serialize().unwrap();
    let envelope = PqKem::seal_envelope(&server_ek, SEALED_TX_AAD, &tx_bytes).unwrap();
    let env_hex = hex::encode(postcard::to_allocvec(&envelope).unwrap());
    let req_json = serde_json::to_string(&SubmitSealedTxRequest {
        envelope_hex: env_hex,
    })
    .unwrap();

    let (code, body) = http_request(addr, "POST", "/tx/sealed", Some(&req_json)).await;
    assert_eq!(code, 200, "sealed tx response: {body}");
    let tx_resp: SubmitTxResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(tx_resp.txid, expected_txid);

    // 6. GET /mempool
    let (code, body) = http_request(addr, "GET", "/mempool", None).await;
    assert_eq!(code, 200);
    let mp: MempoolSummary = serde_json::from_str(&body).unwrap();
    assert_eq!(mp.count, 1);
    assert_eq!(mp.total_fees, 1_000);

    // 7. POST /tx duplicate rejected (400)
    let dup_json = serde_json::to_string(&SubmitTxRequest {
        tx_hex: hex::encode(&tx_bytes),
    })
    .unwrap();
    let (code, _) = http_request(addr, "POST", "/tx", Some(&dup_json)).await;
    assert_eq!(code, 400);

    // 8. Mine Block 2 -> Bob's balance updates via RPC
    handle
        .produce_block(Some(alice_h), vec![], vec![(0, seq)], [0u8; 32], 100)
        .await
        .unwrap();
    let bob_addr = hex::encode(bob_h);
    let (code, body) =
        http_request(addr, "GET", &format!("/address/{bob_addr}/balance"), None).await;
    assert_eq!(code, 200);
    let bob_bal: BalanceInfo = serde_json::from_str(&body).unwrap();
    assert_eq!(bob_bal.confirmed, 75_000);

    rpc.shutdown();
    handle.shutdown().await;
}
