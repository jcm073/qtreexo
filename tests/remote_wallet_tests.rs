//! Remote spends (`qtreexo send|peg-out --rpc-url`): coins from a Bridge's REST API, local coin
//! selection and ML-DSA signing (`domain::wallet`), submission by `POST /tx`.

use blockchain::adapters::bitcoin_taproot::{BitcoinNetwork, TaprootKeypair};
use blockchain::adapters::node_actor::{NodeConfig, spawn_node_actor};
use blockchain::adapters::rest_api::{RpcState, spawn_rpc_server};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::model::{
    DEFAULT_CHAIN_ID, InputWitness, OutPoint, TxOut, UtxoEntry, block_subsidy,
};
use blockchain::domain::wallet::{build_signed_transfer, select_coins};
use std::path::PathBuf;
use std::process::{Command, Output};

fn coin(n: u8, value: u64, owner: [u8; 32]) -> (OutPoint, UtxoEntry) {
    (
        OutPoint {
            txid: [n; 32],
            vout: 0,
        },
        UtxoEntry {
            value,
            recipient_pk_hash: owner,
            height: 1,
        },
    )
}

#[test]
fn coin_selection_covers_the_amount_in_order() {
    let owner = [1u8; 32];
    let coins = vec![
        coin(1, 300, owner),
        coin(2, 500, owner),
        coin(3, 900, owner),
    ];
    let sel = select_coins(coins.clone(), 700).unwrap();
    assert_eq!(sel.inputs.len(), 2);
    assert_eq!(sel.total_in, 800);
    assert_eq!(select_coins(coins.clone(), 300).unwrap().inputs.len(), 1);
    assert!(matches!(
        select_coins(coins, 1_701),
        Err(DomainError::InsufficientBalance {
            available: 1_700,
            needed: 1_701
        })
    ));
}

#[test]
fn transfer_pays_outputs_fee_and_change_and_skips_foreign_coins() {
    let seed = MlDsaSecretSeed::from_bytes(&[3; 32]).unwrap();
    let me = seed.public_key().to_pubkey_hash();
    let coins = vec![
        coin(1, 50_000, [9; 32]), // someone else's: never selected
        coin(2, 30_000, me),
        coin(3, 30_000, me),
    ];
    let outputs = vec![TxOut::pegout(40_000, vec![0x51, 0x20, 0xaa], false)];
    let tx = build_signed_transfer(DEFAULT_CHAIN_ID, &seed, coins, outputs, 500).unwrap();
    assert_eq!(tx.body.chain_id, DEFAULT_CHAIN_ID);
    assert_eq!(
        tx.body.inputs.iter().map(|i| i.txid[0]).collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(tx.body.outputs.len(), 2);
    assert_eq!(tx.body.outputs[1].value, 60_000 - 40_000 - 500, "change");
    assert_eq!(tx.body.outputs[1].recipient_pk_hash, me);

    // Exact amount: no change output.
    let exact = build_signed_transfer(
        DEFAULT_CHAIN_ID,
        &seed,
        vec![coin(2, 1_100, me)],
        vec![TxOut::standard(1_000, [7; 32])],
        100,
    )
    .unwrap();
    assert_eq!(exact.body.outputs.len(), 1);

    // Only foreign coins: nothing to spend.
    assert!(matches!(
        build_signed_transfer(
            DEFAULT_CHAIN_ID,
            &seed,
            vec![coin(1, 50_000, [9; 32])],
            vec![TxOut::standard(1_000, [7; 32])],
            100,
        ),
        Err(DomainError::InsufficientBalance { available: 0, .. })
    ));
}

#[test]
fn misreported_utxo_value_only_invalidates_the_signature() {
    // A node that under-reports a coin (to turn the difference into fee) gets a signature over
    // the wrong value, which validators reject against the real UTXO.
    let seed = MlDsaSecretSeed::from_bytes(&[4; 32]).unwrap();
    let me = seed.public_key().to_pubkey_hash();
    let lied = coin(5, 10_000, me);
    let tx = build_signed_transfer(
        DEFAULT_CHAIN_ID,
        &seed,
        vec![lied],
        vec![TxOut::standard(9_000, [7; 32])],
        100,
    )
    .unwrap();
    let InputWitness::SingleKey {
        public_key,
        signature,
    } = &tx.witnesses[0]
    else {
        panic!("single-key witness expected");
    };
    let signed = tx.signing_digest(0, 10_000, &me).unwrap();
    public_key.verify(&signed, signature).unwrap();
    let real = tx.signing_digest(0, 1_000_000, &me).unwrap();
    assert!(public_key.verify(&real, signature).is_err());
}

struct TempDb(PathBuf);

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_blockchain"))
        .args(args)
        .env_remove("QTREEXO_API_TOKEN")
        .env_remove("QTREEXO_CHAIN_ID")
        .env_remove("QTREEXO_WALLET_PASSWORD")
        .env_remove("QTREEXO_VALIDATOR_PASSWORD")
        .output()
        .unwrap()
}

fn last_word(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout.split_whitespace().last().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_spends_through_a_bridge_rest_api() {
    let db = TempDb(
        std::env::temp_dir().join(format!("qtreexo_remote_wallet_{}.redb", std::process::id())),
    );
    let _ = std::fs::remove_file(&db.0);
    let node = spawn_node_actor(NodeConfig::bridge(&db.0)).unwrap();
    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        RpcState::new(node.clone(), None),
    )
    .await
    .unwrap();
    let url = format!("http://{}", rpc.local_addr);

    let alice = MlDsaSecretSeed::from_bytes(&[21; 32]).unwrap();
    let alice_sk = hex::encode([21u8; 32]);
    let alice_hash = alice.public_key().to_pubkey_hash();
    node.produce_block(Some(alice_hash), vec![], vec![], [0u8; 32], 100)
        .await
        .unwrap();
    let funded = block_subsidy(1);
    assert_eq!(
        node.get_balance(alice_hash).await.unwrap().confirmed,
        funded
    );

    let dest = TaprootKeypair::generate()
        .unwrap()
        .p2tr_address(BitcoinNetwork::Regtest)
        .unwrap()
        .to_string();
    let url_c = url.clone();
    let sk_c = alice_sk.clone();
    let dest_c = dest.clone();
    let out = tokio::task::spawn_blocking(move || {
        cli(&[
            "peg-out",
            "--rpc-url",
            &url_c,
            "--sk",
            &sk_c,
            "--btc-address",
            &dest_c,
            "--btc-network",
            "regtest",
            "--amount",
            "10000",
            "--fee",
            "200",
        ])
    })
    .await
    .unwrap();
    let burn_txid = last_word(&out);

    // The coin is now spent in the mempool: a second spend before the block is refused.
    let (url_c, sk_c, dest_c) = (url.clone(), alice_sk.clone(), dest.clone());
    let again = tokio::task::spawn_blocking(move || {
        cli(&[
            "peg-out",
            "--rpc-url",
            &url_c,
            "--sk",
            &sk_c,
            "--btc-address",
            &dest_c,
            "--btc-network",
            "regtest",
            "--amount",
            "10000",
        ])
    })
    .await
    .unwrap();
    // Alice's only coin is spent by the pending burn: the client refuses locally and says why.
    assert!(
        !again.status.success(),
        "no free coin left until the next block"
    );
    let err = String::from_utf8_lossy(&again.stderr);
    assert!(
        err.contains("0 sats spendable now")
            && err.contains(&format!("{funded} sats locked by mempool transactions"))
            && err.contains(&format!("{} sats incoming", funded - 10_200)),
        "{err}"
    );
    let pending = node.get_balance(alice_hash).await.unwrap();
    assert_eq!(pending.confirmed, funded);
    assert_eq!(pending.spendable, 0);
    assert_eq!(
        pending.pending_incoming,
        funded - 10_200,
        "change in the mempool"
    );
    assert!(pending.utxos[0].spent_in_mempool);

    // `balance --rpc-url` shows the same view.
    let (url_c, alice_hex) = (url.clone(), hex::encode(alice_hash));
    let shown = tokio::task::spawn_blocking(move || {
        cli(&["balance", "--rpc-url", &url_c, "--address", &alice_hex])
    })
    .await
    .unwrap();
    let text = String::from_utf8_lossy(&shown.stdout);
    assert!(shown.status.success(), "{text}");
    assert!(
        text.contains("Spendable now:    0 sats") && text.contains("[spent in mempool]"),
        "{text}"
    );

    node.produce_block(None, vec![], vec![], [0u8; 32], 100)
        .await
        .unwrap();
    let receipts = node.list_pegouts(0).await.unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(hex::encode(receipts[0].l2_txid), burn_txid);
    assert_eq!(receipts[0].amount_sats, 10_000);
    assert_eq!(
        node.get_balance(alice_hash).await.unwrap().confirmed,
        funded - 10_000 - 200,
        "change returned to the sender"
    );

    // Payment with the change, then the proof of the burn through the same API.
    let bob = hex::encode([0xb0u8; 32]);
    let (url_c, sk_c) = (url.clone(), alice_sk.clone());
    let out = tokio::task::spawn_blocking(move || {
        cli(&[
            "send",
            "--rpc-url",
            &url_c,
            "--sk",
            &sk_c,
            "--to",
            &bob,
            "--amount",
            "5000",
            "--fee",
            "100",
        ])
    })
    .await
    .unwrap();
    last_word(&out);
    node.produce_block(None, vec![], vec![], [0u8; 32], 100)
        .await
        .unwrap();
    assert_eq!(node.get_balance([0xb0; 32]).await.unwrap().confirmed, 5_000);

    // Wrong network: the node's chain id wins over a mismatching --chain-id.
    let (url_c, sk_c) = (url.clone(), alice_sk.clone());
    let wrong = tokio::task::spawn_blocking(move || {
        cli(&[
            "--chain-id",
            "0x01020304",
            "send",
            "--rpc-url",
            &url_c,
            "--sk",
            &sk_c,
            "--to",
            &hex::encode([0xb0u8; 32]),
            "--amount",
            "1000",
        ])
    })
    .await
    .unwrap();
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("does not match the node's chain id"));

    // Not enough funds: clear error naming the address.
    let (url_c, sk_c) = (url.clone(), alice_sk.clone());
    let broke = tokio::task::spawn_blocking(move || {
        cli(&[
            "send",
            "--rpc-url",
            &url_c,
            "--sk",
            &sk_c,
            "--to",
            &hex::encode([0xb0u8; 32]),
            "--amount",
            &(funded * 2).to_string(),
        ])
    })
    .await
    .unwrap();
    assert!(!broke.status.success());
    assert!(String::from_utf8_lossy(&broke.stderr).contains("insufficient spendable balance"));

    // --mine-now needs a local database.
    let conflict = cli(&[
        "send",
        "--rpc-url",
        &url,
        "--sk",
        &alice_sk,
        "--to",
        &hex::encode([0xb0u8; 32]),
        "--amount",
        "1000",
        "--mine-now",
    ]);
    assert!(!conflict.status.success());

    rpc.shutdown();
    node.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consecutive_remote_spends_use_coins_not_locked_by_the_mempool() {
    let db = TempDb(std::env::temp_dir().join(format!(
        "qtreexo_remote_wallet_multi_{}.redb",
        std::process::id()
    )));
    let _ = std::fs::remove_file(&db.0);
    let node = spawn_node_actor(NodeConfig::bridge(&db.0)).unwrap();
    let rpc = spawn_rpc_server(
        "127.0.0.1:0".parse().unwrap(),
        RpcState::new(node.clone(), None),
    )
    .await
    .unwrap();
    let url = format!("http://{}", rpc.local_addr);

    // Three coins for Carol (one coinbase per block).
    let carol_sk = hex::encode([33u8; 32]);
    let carol = MlDsaSecretSeed::from_bytes(&[33; 32]).unwrap();
    let carol_hash = carol.public_key().to_pubkey_hash();
    for _ in 0..3 {
        node.produce_block(Some(carol_hash), vec![], vec![], [0u8; 32], 100)
            .await
            .unwrap();
    }
    let before = node.get_balance(carol_hash).await.unwrap();
    assert_eq!(before.utxos.len(), 3);
    let coin_value = before.utxos[0].entry.value;

    // Three payments before any block: each one picks a coin the previous ones left free.
    let dave = [0xd0u8; 32];
    for i in 0..3 {
        let (url_c, sk_c) = (url.clone(), carol_sk.clone());
        let out = tokio::task::spawn_blocking(move || {
            cli(&[
                "send",
                "--rpc-url",
                &url_c,
                "--sk",
                &sk_c,
                "--to",
                &hex::encode(dave),
                "--amount",
                "1000",
                "--fee",
                "100",
            ])
        })
        .await
        .unwrap();
        last_word(&out);
        let b = node.get_balance(carol_hash).await.unwrap();
        assert_eq!(b.confirmed, before.confirmed);
        assert_eq!(b.spendable, before.confirmed - (i + 1) * coin_value);
        assert_eq!(b.pending_incoming, (i + 1) * (coin_value - 1_100));
    }
    assert_eq!(
        node.get_balance(dave).await.unwrap().pending_incoming,
        3_000
    );

    node.produce_block(None, vec![], vec![], [0u8; 32], 100)
        .await
        .unwrap();
    let after = node.get_balance(carol_hash).await.unwrap();
    assert_eq!(after.confirmed, before.confirmed - 3 * 1_100);
    assert_eq!(after.spendable, after.confirmed);
    assert_eq!(after.pending_incoming, 0);
    let dave_bal = node.get_balance(dave).await.unwrap();
    assert_eq!((dave_bal.confirmed, dave_bal.pending_incoming), (3_000, 0));

    rpc.shutdown();
    node.shutdown().await;
}
