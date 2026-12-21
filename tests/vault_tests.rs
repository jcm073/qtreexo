//! R5: Peg-In vaults registered on-chain (COMMITTEE_ROTATION.md §10).

use blockchain::adapters::bitcoin_taproot::{BitcoinNetwork, TaprootVault, vault_address};
use blockchain::adapters::vault_file::{VaultProposal, VaultUpdateJson};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::error::DomainError;
use blockchain::domain::model::{CommitteeConfig, CommitteeEpoch, CommitteeMember};
use blockchain::domain::vault::{
    VaultDescriptor, VaultKeyRole, VaultRotationParams, VaultSchedule, VaultUpdate,
    VaultUpdateKind, sign_bip340, validate_included_vault_update,
    verify_vault_update_authorization, x_only_public_key,
};
use libp2p::identity::Keypair;

const CHAIN: u32 = 0x5154_0005;
const PARAMS: VaultRotationParams = VaultRotationParams {
    grace_l1_blocks: 144,
    emergency_delay_l1_blocks: 1_008,
};

/// Vault keys from fixed secrets (`n` selects the vault).
struct VaultKeys {
    internal_sk: [u8; 32],
    recovery_sk: [u8; 32],
}

impl VaultKeys {
    fn new(n: u8) -> Self {
        Self {
            internal_sk: [n; 32],
            recovery_sk: [n.wrapping_add(100); 32],
        }
    }

    fn descriptor(&self) -> VaultDescriptor {
        VaultDescriptor {
            internal_key: x_only_public_key(&self.internal_sk).unwrap(),
            recovery_key: x_only_public_key(&self.recovery_sk).unwrap(),
            timelock_blocks: 144,
        }
    }
}

fn committee(seeds: &[MlDsaSecretSeed]) -> CommitteeConfig {
    let members = seeds
        .iter()
        .map(|s| CommitteeMember {
            ml_dsa_pk: s.public_key(),
            p2p_peer_id: Keypair::generate_ed25519().public().to_peer_id().to_bytes(),
        })
        .collect();
    CommitteeConfig::from_epoch(CHAIN, CommitteeEpoch::new(0, 1, members).unwrap()).unwrap()
}

fn seeds() -> Vec<MlDsaSecretSeed> {
    (1..=4)
        .map(|i| MlDsaSecretSeed::from_bytes(&[i; 32]).unwrap())
        .collect()
}

fn add_pops(u: &mut VaultUpdate, keys: &VaultKeys) {
    add_pops_on(CHAIN, u, keys);
}

fn add_pops_on(chain: u32, u: &mut VaultUpdate, keys: &VaultKeys) {
    let d = |role| VaultUpdate::possession_digest(chain, &u.new_vault, role);
    u.new_internal_pop = sign_bip340(&keys.internal_sk, &d(VaultKeyRole::Internal)).unwrap();
    u.new_recovery_pop = sign_bip340(&keys.recovery_sk, &d(VaultKeyRole::Recovery)).unwrap();
}

fn consent(u: &mut VaultUpdate, vaults: &VaultSchedule, current: &VaultKeys) {
    let digest = u.consent_digest(CHAIN, &current.descriptor(), &vaults.state_hash(CHAIN));
    u.current_vault_sig = Some(sign_bip340(&current.internal_sk, &digest).unwrap());
}

fn approve(
    u: &mut VaultUpdate,
    c: &CommitteeConfig,
    vaults: &VaultSchedule,
    by: &[MlDsaSecretSeed],
) {
    for s in by {
        u.approve(CHAIN, c, &vaults.state_hash(CHAIN), s).unwrap();
    }
}

fn unsigned(kind: VaultUpdateKind, new: &VaultKeys) -> VaultUpdate {
    VaultUpdate {
        kind,
        new_vault: new.descriptor(),
        valid_until_height: 1_000,
        approvals: Vec::new(),
        current_vault_sig: None,
        new_internal_pop: Vec::new(),
        new_recovery_pop: Vec::new(),
    }
}

/// Network with vault 1 from the genesis, its committee, and a fully signed normal update to
/// vault 2.
fn normal_setup() -> (
    Vec<MlDsaSecretSeed>,
    CommitteeConfig,
    VaultSchedule,
    VaultUpdate,
) {
    let s = seeds();
    let c = committee(&s);
    let vaults = VaultSchedule::from_genesis(Some(VaultKeys::new(1).descriptor())).unwrap();
    let mut u = unsigned(VaultUpdateKind::Normal, &VaultKeys::new(2));
    add_pops(&mut u, &VaultKeys::new(2));
    consent(&mut u, &vaults, &VaultKeys::new(1));
    approve(&mut u, &c, &vaults, &s[..3]);
    (s, c, vaults, u)
}

fn script(n: u8) -> Vec<u8> {
    VaultKeys::new(n).descriptor().script_pubkey().unwrap()
}

#[test]
fn descriptor_derives_the_taproot_vault_and_rejects_bad_keys() {
    let d = VaultKeys::new(1).descriptor();
    let vault = TaprootVault::from_descriptor(&d).unwrap();
    assert_eq!(
        d.script_pubkey().unwrap(),
        vault.script_pubkey().into_bytes()
    );
    assert_eq!(
        vault_address(&d, BitcoinNetwork::Regtest).unwrap(),
        vault.address(BitcoinNetwork::Regtest).to_string()
    );
    assert_ne!(d.id(CHAIN), d.id(CHAIN + 1), "vault ids are chain-scoped");

    let mut same = d;
    same.recovery_key = same.internal_key;
    assert!(same.validate().is_err(), "equal keys");
    let mut short = d;
    short.timelock_blocks = 143;
    assert!(short.validate().is_err(), "timelock below 144");
    let mut off_curve = d;
    off_curve.internal_key = [0xff; 32];
    assert!(off_curve.validate().is_err(), "not a curve point");
}

#[test]
fn rotation_params_are_bounded() {
    assert!(VaultRotationParams::default().validate().is_ok());
    let p = |g, e| VaultRotationParams {
        grace_l1_blocks: g,
        emergency_delay_l1_blocks: e,
    };
    assert!(p(6, 6).validate().is_ok());
    assert!(p(5, 1_008).validate().is_err());
    assert!(p(4_033, 5_000).validate().is_err());
    assert!(
        p(144, 143).validate().is_err(),
        "emergency shorter than grace"
    );
    assert!(p(144, 52_561).validate().is_err());
}

#[test]
fn normal_replacement_opens_the_new_vault_and_drains_the_old_one() {
    let (_, c, mut vaults, u) = normal_setup();
    verify_vault_update_authorization(&u, &vaults, &c, CHAIN).unwrap();
    // Included at L2 height 50, whose header anchors L1 height 1_000.
    let epoch = validate_included_vault_update(&u, &vaults, &c, &PARAMS, CHAIN, 50, 1_000).unwrap();
    assert_eq!(
        (epoch.seq, epoch.start_l1, epoch.predecessor_close_l1),
        (1, 1_001, 1_145)
    );
    vaults.push(epoch).unwrap();

    let (old, new) = (script(1), script(2));
    assert!(
        vaults.accepts(&old, 1_144),
        "old vault inside the grace window"
    );
    assert!(
        !vaults.accepts(&old, 1_145),
        "old vault after the grace window"
    );
    assert!(!vaults.accepts(&new, 1_000), "new vault before the update");
    assert!(vaults.accepts(&new, 1_001));
    assert!(vaults.accepts(&new, 9_999_999));
    assert!(
        vaults.accepts(&old, 10),
        "deposits made long before stay valid"
    );

    assert!(vaults.is_busy(1_144));
    assert!(!vaults.is_busy(1_145));
    assert_eq!(vaults.deposit_vault_at(1_001).unwrap().script_pubkey, new);
    // The old vault stays watched until its last deposits can mature.
    assert_eq!(
        vaults.watched_scripts(1_150),
        vec![old.clone(), new.clone()]
    );
    assert_eq!(vaults.watched_scripts(1_151), vec![new]);

    // Rollback of the inclusion block undoes the replacement.
    assert!(vaults.rollback_inclusion(50));
    assert!(vaults.accepts(&old, 5_000));
}

#[test]
fn emergency_replacement_is_delayed_and_closes_the_old_vault() {
    let s = seeds();
    let c = committee(&s);
    let mut vaults = VaultSchedule::from_genesis(Some(VaultKeys::new(1).descriptor())).unwrap();
    let mut u = unsigned(VaultUpdateKind::Emergency, &VaultKeys::new(2));
    add_pops(&mut u, &VaultKeys::new(2));
    approve(&mut u, &c, &vaults, &s[..3]);
    let epoch = validate_included_vault_update(&u, &vaults, &c, &PARAMS, CHAIN, 50, 1_000).unwrap();
    assert_eq!((epoch.start_l1, epoch.predecessor_close_l1), (2_009, 1_145));
    vaults.push(epoch).unwrap();

    // Gap [1_145, 2_009): no vault accepts deposits.
    for h in [1_145, 1_500, 2_008] {
        assert!(!vaults.accepts(&script(1), h) && !vaults.accepts(&script(2), h));
        assert!(vaults.deposit_vault_at(h).is_none());
    }
    assert!(vaults.accepts(&script(2), 2_009));
    assert!(vaults.is_busy(2_008) && !vaults.is_busy(2_009));

    // The emergency path carries no consent of the current key.
    let mut with_sig = u.clone();
    consent(
        &mut with_sig,
        &VaultSchedule::from_genesis(Some(VaultKeys::new(1).descriptor())).unwrap(),
        &VaultKeys::new(1),
    );
    let fresh = VaultSchedule::from_genesis(Some(VaultKeys::new(1).descriptor())).unwrap();
    assert!(matches!(
        verify_vault_update_authorization(&with_sig, &fresh, &c, CHAIN),
        Err(DomainError::InvalidVaultUpdate(_))
    ));
}

#[test]
fn normal_path_needs_the_current_vault_key() {
    let (s, c, vaults, u) = normal_setup();
    let mut missing = u.clone();
    missing.current_vault_sig = None;
    assert!(verify_vault_update_authorization(&missing, &vaults, &c, CHAIN).is_err());

    // Signed by another key (e.g. the NEW internal key) instead of the current one.
    let mut wrong = unsigned(VaultUpdateKind::Normal, &VaultKeys::new(2));
    add_pops(&mut wrong, &VaultKeys::new(2));
    consent(&mut wrong, &vaults, &VaultKeys::new(2));
    approve(&mut wrong, &c, &vaults, &s[..3]);
    assert!(verify_vault_update_authorization(&wrong, &vaults, &c, CHAIN).is_err());

    // Consent covers the body: changing the new vault after signing breaks it.
    let mut swapped = u;
    swapped.new_vault = VaultKeys::new(3).descriptor();
    add_pops(&mut swapped, &VaultKeys::new(3));
    assert!(verify_vault_update_authorization(&swapped, &vaults, &c, CHAIN).is_err());
}

#[test]
fn possession_proofs_are_required_and_bound_to_their_role() {
    let (_, c, vaults, u) = normal_setup();
    let mut no_pop = u.clone();
    no_pop.new_recovery_pop.clear();
    assert!(verify_vault_update_authorization(&no_pop, &vaults, &c, CHAIN).is_err());

    let mut swapped = u.clone();
    std::mem::swap(&mut swapped.new_internal_pop, &mut swapped.new_recovery_pop);
    assert!(verify_vault_update_authorization(&swapped, &vaults, &c, CHAIN).is_err());

    // A proof for the internal role, re-signed by the recovery key for the internal digest,
    // does not count as the recovery proof.
    let mut cross = u;
    let d = VaultUpdate::possession_digest(CHAIN, &cross.new_vault, VaultKeyRole::Internal);
    cross.new_recovery_pop = sign_bip340(&VaultKeys::new(2).recovery_sk, &d).unwrap();
    assert!(verify_vault_update_authorization(&cross, &vaults, &c, CHAIN).is_err());
}

#[test]
fn approvals_must_be_exactly_the_quorum_of_the_committee_in_force() {
    let (s, c, vaults, u) = normal_setup();
    let mut short = u.clone();
    short.approvals.pop();
    assert!(matches!(
        verify_vault_update_authorization(&short, &vaults, &c, CHAIN),
        Err(DomainError::InsufficientQuorum { .. })
    ));
    let mut extra = u.clone();
    extra
        .approve(CHAIN, &c, &vaults.state_hash(CHAIN), &s[3])
        .unwrap();
    assert!(verify_vault_update_authorization(&extra, &vaults, &c, CHAIN).is_err());
    let mut unordered = u.clone();
    unordered.approvals.swap(0, 1);
    assert!(verify_vault_update_authorization(&unordered, &vaults, &c, CHAIN).is_err());

    // Approvals from another committee are invalid here.
    let other = committee(&s);
    assert!(verify_vault_update_authorization(&u, &vaults, &other, CHAIN).is_err());
    // And from another network.
    assert!(verify_vault_update_authorization(&u, &vaults, &c, CHAIN + 1).is_err());
    // No vault change without an enforced BFT committee, even with "all" (zero) approvals.
    let mut unapproved = u.clone();
    unapproved.approvals.clear();
    assert!(matches!(
        verify_vault_update_authorization(
            &unapproved,
            &vaults,
            &CommitteeConfig::open_test(),
            CHAIN
        ),
        Err(DomainError::InvalidVaultUpdate(_))
    ));
    assert!(
        verify_vault_update_authorization(&u, &vaults, &CommitteeConfig::open_test(), CHAIN)
            .is_err()
    );
}

#[test]
fn updates_are_bound_to_the_vault_state_they_replace() {
    let (s, c, mut vaults, u) = normal_setup();
    let epoch = validate_included_vault_update(&u, &vaults, &c, &PARAMS, CHAIN, 50, 1_000).unwrap();
    vaults.push(epoch).unwrap();
    // Replaying the same update (or any update signed for the previous state) fails.
    assert!(verify_vault_update_authorization(&u, &vaults, &c, CHAIN).is_err());

    // A third vault signed for the new state is valid once the old vault stopped draining.
    let mut next = unsigned(VaultUpdateKind::Normal, &VaultKeys::new(3));
    add_pops(&mut next, &VaultKeys::new(3));
    consent(&mut next, &vaults, &VaultKeys::new(2));
    approve(&mut next, &c, &vaults, &s[..3]);
    assert!(
        matches!(
            validate_included_vault_update(&next, &vaults, &c, &PARAMS, CHAIN, 60, 1_144),
            Err(DomainError::InvalidVaultUpdate(_))
        ),
        "still draining"
    );
    let e3 = validate_included_vault_update(&next, &vaults, &c, &PARAMS, CHAIN, 60, 1_145).unwrap();
    assert_eq!(e3.seq, 2);
    vaults.push(e3).unwrap();
    // Vault 2 closes at 1_146 + 144; vault 1 stays closed.
    assert!(vaults.accepts(&script(2), 1_289) && !vaults.accepts(&script(2), 1_290));
    assert!(!vaults.accepts(&script(1), 1_200));

    // Re-registering a vault the network already used is refused.
    let mut reuse = unsigned(VaultUpdateKind::Emergency, &VaultKeys::new(1));
    add_pops(&mut reuse, &VaultKeys::new(1));
    approve(&mut reuse, &c, &vaults, &s[..3]);
    assert!(verify_vault_update_authorization(&reuse, &vaults, &c, CHAIN).is_err());
}

#[test]
fn inclusion_rules_expiry_and_first_vault() {
    let (_, c, vaults, u) = normal_setup();
    assert!(validate_included_vault_update(&u, &vaults, &c, &PARAMS, CHAIN, 1_001, 1_000).is_err());

    // First vault of a network created without one: normal path, no consent.
    let s = seeds();
    let empty = VaultSchedule::default();
    let mut first = unsigned(VaultUpdateKind::Normal, &VaultKeys::new(7));
    add_pops(&mut first, &VaultKeys::new(7));
    approve(&mut first, &c, &empty, &s[..3]);
    let e = validate_included_vault_update(&first, &empty, &c, &PARAMS, CHAIN, 5, 200).unwrap();
    assert_eq!((e.seq, e.start_l1), (0, 201));
    let mut with_first = empty.clone();
    with_first.push(e).unwrap();
    assert!(!with_first.accepts(&script(7), 200) && with_first.accepts(&script(7), 201));
    assert!(!with_first.is_busy(201));

    let mut emergency_first = unsigned(VaultUpdateKind::Emergency, &VaultKeys::new(7));
    add_pops(&mut emergency_first, &VaultKeys::new(7));
    approve(&mut emergency_first, &c, &empty, &s[..3]);
    assert!(verify_vault_update_authorization(&emergency_first, &empty, &c, CHAIN).is_err());
}

#[test]
fn a_network_without_vaults_accepts_no_pegin() {
    let none = VaultSchedule::from_genesis(None).unwrap();
    assert!(!none.accepts(&script(1), 100));
    assert!(none.watched_scripts(0).is_empty());
    assert!(none.deposit_vault_at(100).is_none());
}

#[test]
fn proposal_file_round_trips() {
    let (_, c, vaults, u) = normal_setup();
    let p = VaultProposal {
        chain_id: CHAIN,
        btc_network: BitcoinNetwork::Regtest,
        committee: c,
        vault_state_hash: vaults.state_hash(CHAIN),
        current_vault: Some(VaultKeys::new(1).descriptor()),
        update: u.clone(),
    };
    let json = serde_json::to_string(&VaultUpdateJson::encode(&p).unwrap()).unwrap();
    let back: VaultUpdateJson = serde_json::from_str(&json).unwrap();
    let decoded = back.decode().unwrap();
    assert_eq!(decoded.update, u);
    assert_eq!(decoded.vault_state_hash, p.vault_state_hash);
    assert_eq!(decoded.current_vault, p.current_vault);
    assert_eq!(decoded.committee.committee_hash, p.committee.committee_hash);
}

// ---------------------------------------------------------------------------------------
// Node level: a Bridge includes a vault replacement and mints Peg-Ins by the new schedule.
// ---------------------------------------------------------------------------------------

mod node {
    use super::*;
    use blockchain::adapters::l1_settlement::StaticL1Settlement;
    use blockchain::adapters::node_actor::{NodeConfig, NodeError, spawn_node_actor};
    use blockchain::domain::model::{BitcoinL1Origin, DEFAULT_CHAIN_ID, Transaction, TxOut};
    use blockchain::ports::settlement::ObservedL1PegIn;
    use std::sync::Arc;

    struct TempDb(std::path::PathBuf);
    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn deposit(tag: u8, vault: u8, l1_height: u64) -> ObservedL1PegIn {
        ObservedL1PegIn {
            origin: BitcoinL1Origin {
                l1_txid: [tag; 32],
                l1_vout: 0,
                l1_block_height: l1_height,
            },
            amount_sats: 10_000 + u64::from(tag),
            recipient_pk_hash: [tag; 32],
            vault_script: script(vault),
        }
    }

    fn minted(pkg: &blockchain::domain::model::BlockPackage) -> Vec<u8> {
        let mut tags: Vec<u8> = pkg
            .block
            .transactions
            .iter()
            .filter(|t| t.is_pegin())
            .flat_map(|t| t.body.outputs.iter())
            .filter_map(|o| o.origin_l1.as_ref().map(|x| x.l1_txid[0]))
            .collect();
        tags.sort();
        tags
    }

    #[tokio::test]
    async fn bridge_includes_a_vault_replacement_and_mints_by_the_new_schedule() {
        let s = seeds();
        let committee = CommitteeConfig::bft(s.iter().map(|x| x.public_key()).collect()).unwrap();
        let voters: Vec<(u16, MlDsaSecretSeed)> = s
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, x)| (i as u16, x.clone()))
            .collect();
        let db = TempDb(
            std::env::temp_dir().join(format!("qtreexo_vault_node_{}.redb", std::process::id())),
        );
        let l1 = Arc::new(StaticL1Settlement::new(100));
        let mut cfg = NodeConfig::bridge(&db.0);
        cfg.committee = Some(committee);
        cfg.vault = Some(VaultKeys::new(1).descriptor());
        cfg.vault_rotation = VaultRotationParams {
            grace_l1_blocks: 10,
            emergency_delay_l1_blocks: 10,
        };
        cfg.l1_settlement = l1.clone();
        let node = spawn_node_actor(cfg).unwrap();
        node.produce_block(None, vec![], voters.clone(), [0; 32], 100)
            .await
            .unwrap();

        // Normal replacement 1 -> 2, signed for the node's vault state and committee.
        let build = |snap: &blockchain::adapters::node_actor::VaultsSnapshot,
                     c: &CommitteeConfig| {
            let mut u = unsigned(VaultUpdateKind::Normal, &VaultKeys::new(2));
            u.valid_until_height = 100;
            add_pops_on(DEFAULT_CHAIN_ID, &mut u, &VaultKeys::new(2));
            let digest = u.consent_digest(
                DEFAULT_CHAIN_ID,
                &VaultKeys::new(1).descriptor(),
                &snap.state_hash,
            );
            u.current_vault_sig =
                Some(sign_bip340(&VaultKeys::new(1).internal_sk, &digest).unwrap());
            for x in &s[..3] {
                u.approve(DEFAULT_CHAIN_ID, c, &snap.state_hash, x).unwrap();
            }
            u
        };
        let snap = node.vaults().await.unwrap();
        let c = node.committee_at(2).await.unwrap();
        let update = build(&snap, &c);
        assert!(node.submit_vault_update(update.clone()).await.unwrap());
        assert!(
            !node.submit_vault_update(update.clone()).await.unwrap(),
            "already pooled"
        );

        // Block 2 includes it; its L1 anchor is 100: new vault from 101, old one until 111.
        let pkg2 = node
            .produce_block(None, vec![], voters.clone(), [0; 32], 100)
            .await
            .unwrap();
        assert!(pkg2.block.vault_update.is_some());
        let snap = node.vaults().await.unwrap();
        assert_eq!(snap.windows.len(), 2);
        assert_eq!(snap.windows[1].epoch.start_l1, 101);
        assert_eq!(snap.windows[0].end_l1, Some(111));
        assert!(snap.pending_update.is_none(), "pool pruned after inclusion");

        // Rollback undoes it (and the store forgets the epoch).
        node.rollback_tip().await.unwrap();
        assert_eq!(node.vaults().await.unwrap().windows.len(), 1);
        let snap = node.vaults().await.unwrap();
        assert!(node.submit_vault_update(build(&snap, &c)).await.unwrap());
        node.produce_block(None, vec![], voters.clone(), [0; 32], 100)
            .await
            .unwrap();
        assert_eq!(node.vaults().await.unwrap().windows.len(), 2);

        // Deposits: old vault inside the window (1), new vault (2), old vault too late (3),
        // new vault before the update (4).
        for d in [
            deposit(1, 1, 105),
            deposit(2, 2, 101),
            deposit(3, 1, 111),
            deposit(4, 2, 99),
        ] {
            l1.register_pegin(d);
        }
        l1.set_height(120);

        // A block minting the late deposit is invalid.
        let late = deposit(3, 1, 111);
        let tx = Transaction::pegin(
            DEFAULT_CHAIN_ID,
            vec![TxOut::pegin(
                late.amount_sats,
                late.recipient_pk_hash,
                late.origin,
            )],
        );
        let err = node
            .produce_block(None, vec![tx], voters.clone(), [0; 32], 100)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                NodeError::Domain(DomainError::PegInVaultNotAccepted { l1_height: 111 })
            ),
            "{err:?}"
        );

        // The Bridge mints exactly the accepted ones.
        let pkg = node
            .produce_block(None, vec![], voters.clone(), [0; 32], 100)
            .await
            .unwrap();
        assert_eq!(minted(&pkg), vec![1, 2]);
        let snap = node.vaults().await.unwrap();
        assert_eq!(snap.l1_anchor_height, 120);
        assert!(!snap.busy, "window over at L1 120");
        node.shutdown().await;
    }
}
