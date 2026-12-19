use blockchain::domain::model::{OutPoint, UtxoEntry, hash_utxo};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use rustreexo::mem_forest::MemForest;
use rustreexo::node_hash::BitcoinNodeHash;
use rustreexo::proof::Proof;
use rustreexo::stump::Stump;
use std::hint::black_box;
use std::time::Duration;

fn bench_error(msg: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(msg.to_string())
}

struct UtreexoFixture {
    forest: MemForest<BitcoinNodeHash>,
    stump: Stump,
    targets: Vec<BitcoinNodeHash>,
    proof: Proof<BitcoinNodeHash>,
}

fn build_utreexo_fixture(
    forest_size: usize,
    batch_size: usize,
) -> Result<UtreexoFixture, std::io::Error> {
    let mut forest = MemForest::<BitcoinNodeHash>::new();

    let mut all_hashes = Vec::with_capacity(forest_size);
    for i in 0..forest_size {
        let mut txid = [0u8; 32];
        txid[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let op = OutPoint { txid, vout: 0 };
        let entry = UtxoEntry {
            value: 50_000,
            recipient_pk_hash: [0x42; 32],
            height: (i as u64 / 64) + 1,
        };
        all_hashes.push(hash_utxo(&op, &entry));
    }

    forest.modify(&all_hashes, &[]).map_err(bench_error)?;
    let stump = Stump::new()
        .modify(&all_hashes, &[], &Proof::default())
        .map_err(bench_error)?;

    // Spread target indices deterministically across the forest.
    let step = (forest_size / batch_size).max(1);
    let targets: Vec<BitcoinNodeHash> = (0..batch_size)
        .map(|k| all_hashes[(k * step) % forest_size])
        .collect();

    let proof = forest.prove(&targets).map_err(bench_error)?;
    // Sanity: the stateless deletion path must accept this proof.
    stump.modify(&[], &targets, &proof).map_err(bench_error)?;

    Ok(UtreexoFixture {
        forest,
        stump,
        targets,
        proof,
    })
}

fn bench_utreexo_prove(c: &mut Criterion) {
    let mut group = c.benchmark_group("utreexo_memforest_prove");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(6));

    for &forest_size in &[1_000usize, 10_000, 50_000] {
        for &batch_size in &[1usize, 16, 64] {
            let fx = match build_utreexo_fixture(forest_size, batch_size) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[bench] fixture setup failed: {e}");
                    return;
                }
            };
            group.throughput(Throughput::Elements(batch_size as u64));
            let label = format!("n{forest_size}_b{batch_size}");
            group.bench_with_input(BenchmarkId::from_parameter(label), &fx, |b, fx| {
                b.iter(|| {
                    let proof = fx.forest.prove(black_box(&fx.targets));
                    let _ = black_box(proof);
                });
            });
        }
    }

    group.finish();
}

fn bench_utreexo_stump_modify(c: &mut Criterion) {
    let mut group = c.benchmark_group("utreexo_stump_verify_modify");
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(6));

    for &forest_size in &[1_000usize, 10_000, 50_000] {
        for &batch_size in &[1usize, 16, 64] {
            let fx = match build_utreexo_fixture(forest_size, batch_size) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[bench] fixture setup failed: {e}");
                    return;
                }
            };
            group.throughput(Throughput::Elements(batch_size as u64));
            let label = format!("n{forest_size}_b{batch_size}");
            group.bench_with_input(BenchmarkId::from_parameter(label), &fx, |b, fx| {
                b.iter(|| {
                    let res = fx.stump.modify(&[], &fx.targets, &fx.proof);
                    let _ = black_box(res);
                });
            });
        }
    }

    group.finish();
}

criterion_group!(benches, bench_utreexo_prove, bench_utreexo_stump_modify);
criterion_main!(benches);
