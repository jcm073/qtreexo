use blockchain::domain::crypto::{Hash256, MlDsaPublicKey, MlDsaSecretSeed, MlDsaSignature};
use blockchain::domain::model::{
    Block, BlockHeader, ChainTip, CommitteeConfig, DEFAULT_CHAIN_ID, OutPoint, SpentUtxo,
    Transaction, TxOut, UtxoEntry, compute_merkle_root, compute_stump_hash, hash_utxo,
};
use blockchain::domain::state::StumpValidator;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rayon::prelude::*;
use rustreexo::mem_forest::MemForest;
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use std::hint::black_box;
use std::time::Duration;

fn bench_error(msg: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(msg.to_string())
}

fn build_signature_batch(
    count: usize,
) -> Result<Vec<(MlDsaPublicKey, Hash256, MlDsaSignature)>, std::io::Error> {
    let mut items = Vec::with_capacity(count);
    for i in 0..count {
        let (seed, pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let sig = seed.sign(&digest);
        // Sanity: measure the success path, not an early-rejection path.
        pk.verify(&digest, &sig).map_err(bench_error)?;
        items.push((pk, digest, sig));
    }
    Ok(items)
}

struct BlockBenchFixture {
    prev_stump: Stump,
    prev_tip: ChainTip,
    committee: CommitteeConfig,
    block: Block,
    spent_utxos: Vec<SpentUtxo>,
    proof: Proof<BitcoinNodeHash>,
}

fn build_stateless_block_fixture(
    tx_count: usize,
    committee_size: usize,
) -> Result<BlockBenchFixture, std::io::Error> {
    let mut seeds = Vec::with_capacity(committee_size);
    let mut pks = Vec::with_capacity(committee_size);
    for _ in 0..committee_size {
        let (seed, pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
        seeds.push(seed);
        pks.push(pk);
    }
    let committee = CommitteeConfig::bft(pks).map_err(bench_error)?;
    let quorum = committee.quorum_threshold;

    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
    let bob_hash = bob_pk.to_pubkey_hash();

    let mut forest = MemForest::<BitcoinNodeHash>::new();
    let mut add_hashes = Vec::with_capacity(tx_count);
    let mut utxos = Vec::with_capacity(tx_count);

    for i in 0..tx_count {
        let mut txid = [0u8; 32];
        txid[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let outpoint = OutPoint { txid, vout: 0 };
        let entry = UtxoEntry {
            value: 100_000,
            recipient_pk_hash: alice_hash,
            height: 1,
        };
        add_hashes.push(hash_utxo(&outpoint, &entry));
        utxos.push((outpoint, entry));
    }

    forest.modify(&add_hashes, &[]).map_err(bench_error)?;
    let stump = Stump::new()
        .modify(&add_hashes, &[], &Proof::default())
        .map_err(bench_error)?;

    let prev_tip = ChainTip {
        height: 1,
        tip_hash: [0x11; 32],
        tip_timestamp: 1_700_000_000,
        l1_anchor_height: 100,
    };

    let mut transactions = Vec::with_capacity(tx_count + 1);
    let total_fees = (tx_count as u64) * 1_000;
    let coinbase = Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        2,
        vec![TxOut::standard(
            blockchain::domain::model::block_subsidy(2) + total_fees,
            alice_hash,
        )],
    );
    transactions.push(coinbase);

    let mut spent_utxos = Vec::with_capacity(tx_count);
    let mut spend_hashes = Vec::with_capacity(tx_count);
    for (outpoint, entry) in &utxos {
        let mut tx = Transaction::unsigned(
            DEFAULT_CHAIN_ID,
            vec![outpoint.clone()],
            vec![TxOut::standard(entry.value - 1_000, bob_hash)],
        );
        tx.sign_all_inputs(&[(&alice_seed, entry)])
            .map_err(bench_error)?;
        transactions.push(tx);
        spent_utxos.push(SpentUtxo {
            outpoint: outpoint.clone(),
            entry: entry.clone(),
        });
        spend_hashes.push(hash_utxo(outpoint, entry));
    }

    let proof = forest.prove(&spend_hashes).map_err(bench_error)?;
    let mut new_adds = Vec::with_capacity(transactions.len());
    for tx in &transactions {
        let txid = tx.txid().map_err(bench_error)?;
        for (vout, out) in tx.body.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                vout: vout as u32,
            };
            let entry = UtxoEntry {
                value: out.value,
                recipient_pk_hash: out.recipient_pk_hash,
                height: 2,
            };
            new_adds.push(hash_utxo(&op, &entry));
        }
    }
    let next_stump = stump
        .modify(&new_adds, &spend_hashes, &proof)
        .map_err(bench_error)?;

    let merkle_root = compute_merkle_root(&transactions).map_err(bench_error)?;
    let utreexo_root_hash = compute_stump_hash(&next_stump).map_err(bench_error)?;
    let mut block = Block {
        header: BlockHeader {
            chain_id: DEFAULT_CHAIN_ID,
            committee_hash: committee.committee_hash,
            committee_update_hash: [0; 32],
            vault_update_hash: [0u8; 32],
            height: 2,
            prev_block_hash: prev_tip.tip_hash,
            merkle_root,
            utreexo_root_hash,
            bitcoin_anchor_txid: [0x22; 32],
            l1_anchor_height: 100,
            timestamp: 1_700_000_060,
        },
        transactions,
        committee_votes: Vec::new(),
        committee_update: None,
        vault_update: None,
    };

    for (idx, seed) in seeds.iter().take(quorum).enumerate() {
        block.add_validator_vote(idx as u16, seed);
    }

    // Sanity: the fixture must be a block the validator actually accepts,
    // otherwise criterion would time the (fast) rejection path.
    StumpValidator::verify_committee_quorum(&committee, &block).map_err(bench_error)?;
    StumpValidator::validate_block_stateless(
        &stump,
        &prev_tip,
        &committee,
        DEFAULT_CHAIN_ID,
        100,
        &block,
        &spent_utxos,
        &proof,
    )
    .map_err(bench_error)?;

    Ok(BlockBenchFixture {
        prev_stump: stump,
        prev_tip,
        committee,
        block,
        spent_utxos,
        proof,
    })
}

fn bench_mldsa65_seq_vs_par(c: &mut Criterion) {
    let mut group = c.benchmark_group("mldsa65_verify_batch");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(8));

    for &count in &[10usize, 50, 200] {
        let batch = match build_signature_batch(count) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[bench] fixture setup failed: {e}");
                return;
            }
        };
        group.throughput(Throughput::Elements(count as u64));

        group.bench_with_input(BenchmarkId::new("sequential", count), &batch, |b, items| {
            b.iter(|| {
                let res: Result<(), _> = items
                    .iter()
                    .try_for_each(|(pk, digest, sig)| pk.verify(digest, sig));
                let _ = black_box(res);
            });
        });

        group.bench_with_input(
            BenchmarkId::new("parallel_rayon", count),
            &batch,
            |b, items| {
                b.iter(|| {
                    let res: Result<(), _> = items
                        .par_iter()
                        .try_for_each(|(pk, digest, sig)| pk.verify(digest, sig));
                    let _ = black_box(res);
                });
            },
        );
    }

    group.finish();
}

fn bench_stump_validate_block(c: &mut Criterion) {
    let mut group = c.benchmark_group("stump_validate_block_stateless");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(8));

    for &tx_count in &[10usize, 50, 100] {
        let fx = match build_stateless_block_fixture(tx_count, 4) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[bench] fixture setup failed: {e}");
                return;
            }
        };
        group.throughput(Throughput::Elements(tx_count as u64));
        group.bench_with_input(BenchmarkId::from_parameter(tx_count), &fx, |b, fx| {
            b.iter(|| {
                let res = StumpValidator::validate_block_stateless(
                    &fx.prev_stump,
                    &fx.prev_tip,
                    &fx.committee,
                    DEFAULT_CHAIN_ID,
                    100,
                    &fx.block,
                    &fx.spent_utxos,
                    &fx.proof,
                );
                let _ = black_box(res);
            });
        });
    }

    group.finish();
}

fn bench_committee_quorum(c: &mut Criterion) {
    let mut group = c.benchmark_group("committee_quorum_verify");
    group.sample_size(30);

    for &committee_size in &[4usize, 7, 16] {
        let fx = match build_stateless_block_fixture(1, committee_size) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[bench] fixture setup failed: {e}");
                return;
            }
        };
        group.throughput(Throughput::Elements(fx.block.committee_votes.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(committee_size), &fx, |b, fx| {
            b.iter(|| {
                let res = StumpValidator::verify_committee_quorum(&fx.committee, &fx.block);
                let _ = black_box(res);
            });
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_mldsa65_seq_vs_par,
    bench_stump_validate_block,
    bench_committee_quorum
);
criterion_main!(benches);
