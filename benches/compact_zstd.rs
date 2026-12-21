use blockchain::adapters::mempool::{CompactBlockReconstruction, Mempool, MempoolConfig};
use blockchain::adapters::p2p_network::{WireMessage, decode_wire_message, encode_wire_message};
use blockchain::domain::crypto::MlDsaSecretSeed;
use blockchain::domain::model::{
    Block, BlockHeader, BlockPackage, CompactBlock, DEFAULT_CHAIN_ID, OutPoint, SpentUtxo,
    Transaction, TxOut, UtxoEntry, block_subsidy, compute_merkle_root,
};
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use std::time::Duration;

fn bench_error(msg: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::other(msg.to_string())
}

struct CompactFixture {
    pkg: BlockPackage,
    compact: CompactBlock,
    full_msg: WireMessage,
    compact_msg: WireMessage,
    full_wire: Vec<u8>,
    compact_wire: Vec<u8>,
    warm_mempool: Mempool,
    full_raw_len: usize,
    compact_raw_len: usize,
}

fn build_compact_fixture(tx_count: usize) -> Result<CompactFixture, std::io::Error> {
    let (alice_seed, alice_pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
    let alice_hash = alice_pk.to_pubkey_hash();
    let (_, bob_pk) = MlDsaSecretSeed::generate().map_err(bench_error)?;
    let bob_hash = bob_pk.to_pubkey_hash();

    let mut transactions = Vec::with_capacity(tx_count + 1);
    transactions.push(Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        2,
        vec![TxOut::standard(
            block_subsidy(2) + (tx_count as u64) * 1_000,
            alice_hash,
        )],
    ));

    let mut warm_mempool = Mempool::new(MempoolConfig {
        max_txs: tx_count.saturating_add(64),
        min_fee: 0,
    });
    let mut spent_utxos = Vec::with_capacity(tx_count);

    for i in 0..tx_count {
        let mut txid = [0u8; 32];
        txid[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let outpoint = OutPoint { txid, vout: 0 };
        let entry = UtxoEntry {
            value: 100_000,
            recipient_pk_hash: alice_hash,
            height: 1,
        };
        let mut tx = Transaction::unsigned(
            DEFAULT_CHAIN_ID,
            vec![outpoint.clone()],
            vec![TxOut::standard(99_000, bob_hash)],
        );
        tx.sign_all_inputs(&[(&alice_seed, &entry)])
            .map_err(bench_error)?;
        warm_mempool
            .insert_for_compact_relay(tx.clone(), DEFAULT_CHAIN_ID)
            .map_err(bench_error)?;
        transactions.push(tx);
        spent_utxos.push(SpentUtxo { outpoint, entry });
    }

    let merkle_root = compute_merkle_root(&transactions).map_err(bench_error)?;
    let pkg = BlockPackage {
        block: Block {
            header: BlockHeader {
                chain_id: DEFAULT_CHAIN_ID,
                committee_hash: [0; 32],
                committee_update_hash: [0; 32],
                vault_update_hash: [0u8; 32],
                height: 2,
                prev_block_hash: [0x11; 32],
                merkle_root,
                utreexo_root_hash: [0x22; 32],
                bitcoin_anchor_txid: [0x33; 32],
                l1_anchor_height: 100,
                timestamp: 1_700_000_060,
            },
            transactions,
            committee_votes: Vec::new(),
            committee_update: None,
            vault_update: None,
        },
        spent_utxos,
        proof_bytes: vec![0xAA; 512],
    };

    let compact = CompactBlock::from_package(&pkg).map_err(bench_error)?;
    let full_msg = WireMessage::FullBlock(pkg.clone());
    let compact_msg = WireMessage::CompactBlock(compact.clone());

    let full_raw_len = postcard::to_allocvec(&full_msg).map_err(bench_error)?.len();
    let compact_raw_len = postcard::to_allocvec(&compact_msg)
        .map_err(bench_error)?
        .len();
    let full_wire = encode_wire_message(&full_msg).map_err(bench_error)?;
    let compact_wire = encode_wire_message(&compact_msg).map_err(bench_error)?;

    // Sanity: round-trips and mempool reconstruction must succeed, otherwise the
    // benches would time error/partial paths.
    decode_wire_message(&full_wire).map_err(bench_error)?;
    decode_wire_message(&compact_wire).map_err(bench_error)?;
    match warm_mempool.reconstruct_compact_block(&compact) {
        CompactBlockReconstruction::Complete(_) => {}
        CompactBlockReconstruction::MissingTxs {
            missing_indices, ..
        } => {
            return Err(bench_error(format!(
                "warm mempool missing {} txs for compact reconstruction",
                missing_indices.len()
            )));
        }
    }

    Ok(CompactFixture {
        pkg,
        compact,
        full_msg,
        compact_msg,
        full_wire,
        compact_wire,
        warm_mempool,
        full_raw_len,
        compact_raw_len,
    })
}

fn bench_compact_and_zstd(c: &mut Criterion) {
    let mut group = c.benchmark_group("compact_block_zstd");
    group.sample_size(25);
    group.measurement_time(Duration::from_secs(6));

    for &tx_count in &[10usize, 50, 200] {
        let fx = match build_compact_fixture(tx_count) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[bench] fixture setup failed: {e}");
                return;
            }
        };

        let ratio_full_zstd = 100.0 * (1.0 - (fx.full_wire.len() as f64 / fx.full_raw_len as f64));
        let ratio_compact_vs_full =
            100.0 * (1.0 - (fx.compact_wire.len() as f64 / fx.full_wire.len() as f64));
        eprintln!(
            "[compact_zstd tx={tx_count}] full_raw={}B full_zstd={}B (-{ratio_full_zstd:.1}%) | compact_raw={}B compact_zstd={}B (vs full_zstd: -{ratio_compact_vs_full:.1}%)",
            fx.full_raw_len,
            fx.full_wire.len(),
            fx.compact_raw_len,
            fx.compact_wire.len()
        );

        group.throughput(Throughput::Elements(tx_count as u64));
        group.bench_with_input(BenchmarkId::new("from_package", tx_count), &fx, |b, fx| {
            b.iter(|| {
                let res = CompactBlock::from_package(black_box(&fx.pkg));
                let _ = black_box(res);
            });
        });

        group.bench_with_input(
            BenchmarkId::new("mempool_reconstruct", tx_count),
            &fx,
            |b, fx| {
                b.iter(|| {
                    let res = fx
                        .warm_mempool
                        .reconstruct_compact_block(black_box(&fx.compact));
                    let _ = black_box(res);
                });
            },
        );

        group.throughput(Throughput::Bytes(fx.full_raw_len as u64));
        group.bench_with_input(
            BenchmarkId::new("encode_zstd_full", tx_count),
            &fx,
            |b, fx| {
                b.iter(|| {
                    let res = encode_wire_message(black_box(&fx.full_msg));
                    let _ = black_box(res);
                });
            },
        );
        group.bench_with_input(
            BenchmarkId::new("decode_zstd_full", tx_count),
            &fx,
            |b, fx| {
                b.iter(|| {
                    let res = decode_wire_message(black_box(&fx.full_wire));
                    let _ = black_box(res);
                });
            },
        );

        group.throughput(Throughput::Bytes(fx.compact_raw_len as u64));
        group.bench_with_input(
            BenchmarkId::new("encode_zstd_compact", tx_count),
            &fx,
            |b, fx| {
                b.iter(|| {
                    let res = encode_wire_message(black_box(&fx.compact_msg));
                    let _ = black_box(res);
                });
            },
        );
        group.bench_with_input(
            BenchmarkId::new("decode_zstd_compact", tx_count),
            &fx,
            |b, fx| {
                b.iter(|| {
                    let res = decode_wire_message(black_box(&fx.compact_wire));
                    let _ = black_box(res);
                });
            },
        );
    }

    group.finish();
}

criterion_group!(benches, bench_compact_and_zstd);
criterion_main!(benches);
