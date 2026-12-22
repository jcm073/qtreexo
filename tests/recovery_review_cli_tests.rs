//! R7b: custodians review a recovery package before signing it (`anchoring recover show` and
//! `anchoring recover sign --expect-new-anchor-signers`).

use bitcoin::Txid;
use bitcoin::hashes::Hash;
use blockchain::adapters::anchor_recovery_tx::{
    RecoveryPackage, RecoveryPlan, build_recovery_package,
};
use blockchain::adapters::bitcoin_taproot::{L1FundingUtxo, TaprootKeypair};
use blockchain::adapters::genesis_file::genesis_to_json;
use blockchain::domain::anchor::{AnchoringParams, RecoveryParams, SignerPolicy};
use blockchain::domain::anchor_recovery::p2tr_script;
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::genesis::Genesis;
use blockchain::domain::model::CommitteeMember;
use std::path::{Path, PathBuf};
use std::process::Output;

const CHAIN: u32 = 0x5154_5355;

fn x_only(seed: u8) -> [u8; 32] {
    TaprootKeypair::from_bytes(&[seed; 32])
        .unwrap()
        .x_only_public_key()
        .unwrap()
        .serialize()
}

fn quorum() -> RecoveryParams {
    RecoveryParams {
        keys: vec![x_only(0x21), x_only(0x22)],
        threshold: 1,
        max_revoke_l1_blocks: 144,
    }
}

fn genesis() -> Genesis {
    Genesis {
        chain_id: CHAIN,
        btc_network: "regtest".into(),
        timestamp: 1_766_000_000,
        committee: (0..4)
            .map(|_| CommitteeMember {
                ml_dsa_pk: MlDsaSecretSeed::generate().unwrap().0.public_key(),
                p2p_peer_id: libp2p::identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
                    .to_bytes(),
            })
            .collect(),
        vaults: Vec::new(),
        rotation: Default::default(),
        vault_rotation: Default::default(),
        anchoring: AnchoringParams {
            signers: Some(SignerPolicy::new(vec![x_only(0x0a)], 1)),
            max_gap_blocks: 64,
            recovery: Some(quorum()),
        },
    }
}

/// The 2-of-3 anchor signers the recovery installs.
fn new_signers() -> SignerPolicy {
    SignerPolicy::new(vec![x_only(0x0d), x_only(0x0e), x_only(0x0f)], 2)
}

fn package(spending: &RecoveryParams, new_signers: &SignerPolicy) -> RecoveryPackage {
    build_recovery_package(&RecoveryPlan {
        chain_id: CHAIN,
        btc_network: "regtest".into(),
        current: spending,
        utxo: L1FundingUtxo {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
            value_sats: 50_000,
            script_pubkey: p2tr_script(&spending.output_key().unwrap()),
        },
        new_anchor_signers: std::slice::from_ref(new_signers),
        anchor_output_sats: 10_000,
        next_keys: &spending.keys,
        next_threshold: spending.threshold,
        revoke_from_l1: 777,
        fee_sats: 1_500,
    })
    .unwrap()
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("qtreexo_review_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, text).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cli(args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_blockchain"))
        .args(args)
        .env_remove("QTREEXO_RECOVERY_SK")
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn custodians_review_the_package_and_refuse_swapped_anchor_signers() {
    let dir = Dir::new("pkg");
    let g = dir.write("genesis.json", &genesis_to_json(&genesis()).unwrap());
    let pkg = package(&quorum(), &new_signers());
    let p = dir.write("rec.json", &serde_json::to_string_pretty(&pkg).unwrap());

    let out = cli(&[
        "anchoring",
        "recover",
        "show",
        "--package",
        path(&p),
        "--genesis",
        path(&g),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    let shown = text(&out);
    assert!(shown.contains(&hex::encode(x_only(0x0d))), "{shown}");
    assert!(shown.contains("anchor signers 2 of 3"), "{shown}");
    assert!(shown.contains("bcrt1p"), "{shown}");
    assert!(shown.contains("Bitcoin height 777"), "{shown}");
    assert!(shown.contains("fee           1500 sats"), "{shown}");
    assert!(shown.contains("the genesis recovery quorum"), "{shown}");

    // A package whose stated policy disagrees with its transaction is refused.
    let mut tampered = pkg.clone();
    tampered.new_anchor_signers[0].threshold = 1;
    let t = dir.write("tampered.json", &serde_json::to_string(&tampered).unwrap());
    let out = cli(&[
        "anchoring",
        "recover",
        "show",
        "--package",
        path(&t),
        "--genesis",
        path(&g),
    ]);
    assert!(!out.status.success(), "{}", text(&out));

    // A package spending a quorum this network does not know is refused...
    let stranger = RecoveryParams {
        keys: vec![x_only(0x31)],
        threshold: 1,
        max_revoke_l1_blocks: 144,
    };
    let s = dir.write(
        "stranger.json",
        &serde_json::to_string(&package(&stranger, &new_signers())).unwrap(),
    );
    let out = cli(&[
        "anchoring",
        "recover",
        "show",
        "--package",
        path(&s),
        "--genesis",
        path(&g),
    ]);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("do not sign"), "{}", text(&out));
    // ...unless the custodian names it (installed by an earlier recovery).
    let key = hex::encode(x_only(0x31));
    let out = cli(&[
        "anchoring",
        "recover",
        "show",
        "--package",
        path(&s),
        "--genesis",
        path(&g),
        "--recovery-key",
        &key,
        "--recovery-threshold",
        "1",
    ]);
    assert!(out.status.success(), "{}", text(&out));

    // `sign --expect-new-anchor-signers` refuses a package installing another key, another
    // key order (another script) or another threshold.
    let sk = hex::encode([0x21u8; 32]);
    let p_keys = new_signers().keys;
    let swapped_key = SignerPolicy::new(vec![p_keys[0], p_keys[1], x_only(0x10)], 2);
    let swapped_order = SignerPolicy::new(vec![p_keys[1], p_keys[0], p_keys[2]], 2);
    let weaker = SignerPolicy::new(p_keys.clone(), 1);
    for other in [swapped_key, swapped_order, weaker] {
        let out = cli(&[
            "anchoring",
            "recover",
            "sign",
            "--package",
            path(&p),
            "--recovery-sk",
            &sk,
            "--expect-new-anchor-signers",
            &other.to_string(),
        ]);
        assert!(!out.status.success(), "{other}: {}", text(&out));
        assert!(text(&out).contains("REFUSED"), "{}", text(&out));
    }
    let unchanged: RecoveryPackage =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert!(unchanged.signatures.is_empty());

    let expected = new_signers().to_string();
    let out = cli(&[
        "anchoring",
        "recover",
        "sign",
        "--package",
        path(&p),
        "--recovery-sk",
        &sk,
        "--expect-new-anchor-signers",
        &expected,
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("spends"),
        "the review is printed before signing"
    );
    let signed: RecoveryPackage =
        serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(signed.signatures.len(), 1);
}

#[test]
fn anchoring_address_prints_the_policy_p2tr_address() {
    let policy = new_signers();
    let expected =
        bitcoin::Address::from_script(&policy.script_pubkey().unwrap(), bitcoin::Network::Regtest)
            .unwrap()
            .to_string();
    let o = cli(&[
        "anchoring",
        "address",
        "--policy",
        &policy.to_string(),
        "--btc-network",
        "regtest",
    ]);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), expected);

    // The threshold is part of the script: 1-of-3 pays a different address.
    let weaker = SignerPolicy::new(policy.keys.clone(), 1);
    let o = cli(&[
        "anchoring",
        "address",
        "--policy",
        &weaker.to_string(),
        "--btc-network",
        "regtest",
    ]);
    assert!(o.status.success(), "{}", text(&o));
    assert_ne!(String::from_utf8_lossy(&o.stdout).trim(), expected);

    let o = cli(&[
        "anchoring",
        "address",
        "--policy",
        &format!(
            "4:{}",
            policy
                .keys
                .iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .join(",")
        ),
    ]);
    assert!(!o.status.success());
    assert!(text(&o).contains("threshold"), "{}", text(&o));
}
