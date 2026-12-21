use blockchain::adapters::plonky3_prover::{Plonky3BlockProver, extract_verified_block_witness};
use blockchain::adapters::poseidon2_accumulator::Poseidon2UtxoTree;
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{
    Block, BlockHeader, BlockPackage, DEFAULT_CHAIN_ID, OutPoint, SpentUtxo, Transaction, TxOut,
    UtxoEntry, block_subsidy, compute_merkle_root,
};
use blockchain::ports::zk_prover::{
    ZkBlockProof, ZkBlockWitness, ZkEpochProof, ZkEpochWitness, ZkStateProver,
};
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use std::time::Duration;

fn bench_error(msg: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(msg.to_string())
}

struct ZkBenchFixture {
    prover: Plonky3BlockProver,
    tree_before_spend: Poseidon2UtxoTree,
    spend_pkg: BlockPackage,
    witness: ZkBlockWitness,
    block_proof: ZkBlockProof,
    epoch_witness: ZkEpochWitness,
    epoch_proof: ZkEpochProof,
}

fn build_zk_fixture(epoch_len: usize) -> Result<ZkBenchFixture, std::io::Error> {
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
    let bob_hash = bob_pk.to_pubkey_hash();

    let mut tree = Poseidon2UtxoTree::new();
    let mut prev_hash = [0u8; 32];
    let mut prev_utxos: Vec<(OutPoint, UtxoEntry)> = Vec::new();
    let mut pkgs = Vec::with_capacity(epoch_len);

    let mut snapshot_tree = tree.clone();
    let mut last_pkg = None;

    for h in 1..=epoch_len as u64 {
        let mut transactions = Vec::new();
        let mut spent_utxos = Vec::new();

        if let Some((op, entry)) = prev_utxos.pop() {
            let mut spend_tx = Transaction::unsigned(
                DEFAULT_CHAIN_ID,
                vec![op.clone()],
                vec![TxOut::standard(entry.value - 1_000, bob_hash)],
            );
            spend_tx
                .sign_all_inputs(&[(&alice_seed, &entry)])
                .map_err(bench_error)?;
            transactions.push(Transaction::coinbase(
                DEFAULT_CHAIN_ID,
                h,
                vec![TxOut::standard(block_subsidy(h) + 1_000, alice_hash)],
            ));
            transactions.push(spend_tx);
            spent_utxos.push(SpentUtxo {
                outpoint: op,
                entry,
            });
        } else {
            transactions.push(Transaction::coinbase(
                DEFAULT_CHAIN_ID,
                h,
                vec![TxOut::standard(block_subsidy(h), alice_hash)],
            ));
        }

        let merkle_root = compute_merkle_root(&transactions).map_err(bench_error)?;
        let pkg = BlockPackage {
            block: Block {
                header: BlockHeader {
                    chain_id: DEFAULT_CHAIN_ID,
                    committee_hash: [0; 32],
                    committee_update_hash: [0; 32],
                    vault_update_hash: [0u8; 32],
                    height: h,
                    prev_block_hash: prev_hash,
                    merkle_root,
                    utreexo_root_hash: [h as u8; 32],
                    bitcoin_anchor_txid: [0x55; 32],
                    l1_anchor_height: 100,
                    timestamp: 1_700_000_000 + h * 60,
                },
                transactions,
                committee_votes: Vec::new(),
                committee_update: None,
                vault_update: None,
            },
            spent_utxos,
            proof_bytes: Vec::new(),
        };

        let cb_txid = pkg.block.transactions[0].txid().map_err(bench_error)?;
        let cb_entry = UtxoEntry {
            value: pkg.block.transactions[0].body.outputs[0].value,
            recipient_pk_hash: alice_hash,
            height: h,
        };
        prev_utxos.push((
            OutPoint {
                txid: cb_txid,
                vout: 0,
            },
            cb_entry,
        ));
        prev_hash = pkg.block.header.hash();

        if h == epoch_len as u64 {
            snapshot_tree = tree.clone();
            last_pkg = Some(pkg.clone());
        } else {
            tree.apply_block_fast(&pkg).map_err(bench_error)?;
        }

        pkgs.push(pkg);
    }

    let mut fresh_tree = Poseidon2UtxoTree::new();
    let epoch_witness = fresh_tree
        .extract_epoch_witness(&pkgs)
        .map_err(bench_error)?;

    let spend_pkg = last_pkg.ok_or_else(|| bench_error("missing final pkg"))?;
    let witness = extract_verified_block_witness(&spend_pkg).map_err(bench_error)?;
    let prover = Plonky3BlockProver::new();
    let block_proof = prover.prove_block(&witness).map_err(bench_error)?;
    let epoch_proof = prover.prove_epoch(&epoch_witness).map_err(bench_error)?;

    // Sanity: every timed operation must take its success path.
    snapshot_tree
        .clone()
        .apply_block_fast(&spend_pkg)
        .map_err(bench_error)?;
    prover.verify_block(&block_proof).map_err(bench_error)?;
    prover.verify_epoch(&epoch_proof).map_err(bench_error)?;

    Ok(ZkBenchFixture {
        prover,
        tree_before_spend: snapshot_tree,
        spend_pkg,
        witness,
        block_proof,
        epoch_witness,
        epoch_proof,
    })
}

fn bench_zk_stark(c: &mut Criterion) {
    let fx = match build_zk_fixture(4) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("[bench] fixture setup failed: {e}");
            return;
        }
    };

    let mut fast_group = c.benchmark_group("poseidon2_accumulator");
    fast_group.sample_size(30);
    fast_group.throughput(Throughput::Elements(1));
    fast_group.bench_function("apply_block_fast", |b| {
        b.iter_batched(
            || fx.tree_before_spend.clone(),
            |mut tree| {
                let res = tree.apply_block_fast(black_box(&fx.spend_pkg));
                let _ = black_box((res, tree));
            },
            BatchSize::SmallInput,
        );
    });
    fast_group.finish();

    let mut stark_group = c.benchmark_group("plonky3_zk_stark");
    stark_group.sample_size(10);
    stark_group.measurement_time(Duration::from_secs(12));

    stark_group.throughput(Throughput::Elements(1));
    stark_group.bench_function("prove_block", |b| {
        b.iter(|| {
            let res = fx.prover.prove_block(black_box(&fx.witness));
            let _ = black_box(res);
        });
    });
    stark_group.bench_function("verify_block", |b| {
        b.iter(|| {
            let res = fx.prover.verify_block(black_box(&fx.block_proof));
            let _ = black_box(res);
        });
    });

    stark_group.throughput(Throughput::Elements(fx.epoch_witness.blocks.len() as u64));
    stark_group.bench_function("prove_epoch_4blocks", |b| {
        b.iter(|| {
            let res = fx.prover.prove_epoch(black_box(&fx.epoch_witness));
            let _ = black_box(res);
        });
    });
    stark_group.bench_function("verify_epoch_4blocks", |b| {
        b.iter(|| {
            let res = fx.prover.verify_epoch(black_box(&fx.epoch_proof));
            let _ = black_box(res);
        });
    });

    stark_group.finish();
}

criterion_group!(benches, bench_zk_stark);
criterion_main!(benches);
