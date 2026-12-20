//! Writes a seed corpus of *valid* network inputs for the `fuzz/` targets, so libFuzzer starts
//! from real message structure (signed ML-DSA-65 txs, CompactBlocks, BFT proposals/votes,
//! sync frames, Traced/Sealed envelopes) instead of guessing it from random bytes.
//!
//!   cargo run --example fuzz_seeds            # writes fuzz/corpus/<target>/seed-*
//!   cargo run --example fuzz_seeds -- <dir>   # custom corpus root
//!
//! Each seed is prefixed with the target's mode byte (see the fuzz targets): for
//! `wire_message`, 0 = zstd wire bytes, 1 = raw postcard; for `sync_codec`, 0/1 = framed
//! request/response, 2/3 = raw postcard request/response.

use blockchain::adapters::observability::WireTraceContext;
use blockchain::adapters::p2p_network::{
    SyncCodec, SyncRequest, SyncResponse, WireMessage, encode_wire_message,
};
use blockchain::domain::bft::{BftMessage, BftProposal, BftVote, EquivocationEvidence, VoteKind};
use blockchain::domain::crypto::{MlDsaSecretSeed, PqKem, PqKemSecretKey};
use blockchain::domain::model::{
    Block, BlockHeader, BlockPackage, CompactBlock, DEFAULT_CHAIN_ID, OutPoint, SpentUtxo,
    Transaction, TxOut, UtxoEntry, block_subsidy, compute_merkle_root,
};
use futures::executor::block_on;
use futures::io::Cursor;
use libp2p::StreamProtocol;
use libp2p::request_response::Codec;
use std::error::Error;
use std::path::{Path, PathBuf};

const PROTOCOL: StreamProtocol = StreamProtocol::new("/qtreexo/sync/1.0.0");

fn seed_from(byte: u8) -> Result<MlDsaSecretSeed, Box<dyn Error>> {
    // Deterministic keys keep the corpus reproducible across runs.
    Ok(MlDsaSecretSeed::from_bytes(&[byte; 32])?)
}

fn sample_package(tx_count: usize) -> Result<(BlockPackage, Vec<Transaction>), Box<dyn Error>> {
    let alice = seed_from(0xA1)?;
    let alice_hash = alice.public_key().to_pubkey_hash();
    let bob_hash = seed_from(0xB2)?.public_key().to_pubkey_hash();

    let mut txs = vec![Transaction::coinbase(
        DEFAULT_CHAIN_ID,
        2,
        vec![TxOut::standard(
            block_subsidy(2) + 1_000 * tx_count as u64,
            alice_hash,
        )],
    )];
    let mut spent = Vec::new();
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
        tx.sign_all_inputs(&[(&alice, &entry)])?;
        txs.push(tx);
        spent.push(SpentUtxo { outpoint, entry });
    }
    let merkle_root = compute_merkle_root(&txs)?;
    let pkg = BlockPackage {
        block: Block {
            header: BlockHeader {
                height: 2,
                prev_block_hash: [0x11; 32],
                merkle_root,
                utreexo_root_hash: [0x22; 32],
                bitcoin_anchor_txid: [0x33; 32],
                l1_anchor_height: 100,
                timestamp: 1_700_000_060,
            },
            transactions: txs.clone(),
            committee_votes: Vec::new(),
        },
        spent_utxos: spent,
        proof_bytes: vec![0xAA; 64],
    };
    Ok((pkg, txs))
}

fn traced_ctx() -> WireTraceContext {
    WireTraceContext {
        trace_id: [0x42; 16],
        span_id: [0x24; 8],
        trace_flags: 0x01,
    }
}

fn write_seed(dir: &Path, name: &str, mode: u8, body: &[u8]) -> Result<(), Box<dyn Error>> {
    let mut bytes = Vec::with_capacity(body.len() + 1);
    bytes.push(mode);
    bytes.extend_from_slice(body);
    std::fs::write(dir.join(format!("seed-{name}-m{mode}")), bytes)?;
    Ok(())
}

fn framed_request(req: &SyncRequest) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Cursor::new(Vec::new());
    block_on(SyncCodec::default().write_request(&PROTOCOL, &mut out, req.clone()))?;
    Ok(out.into_inner())
}

fn framed_response(resp: &SyncResponse) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut out = Cursor::new(Vec::new());
    block_on(SyncCodec::default().write_response(&PROTOCOL, &mut out, resp.clone()))?;
    Ok(out.into_inner())
}

fn main() -> Result<(), Box<dyn Error>> {
    let root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/corpus"));

    let (pkg, txs) = sample_package(2)?;
    let compact = CompactBlock::from_package(&pkg)?;
    let block_hash = pkg.block.hash();
    let v0 = seed_from(0x01)?;
    let vote = |kind, bh: Option<[u8; 32]>| BftVote::sign(2, 0, kind, 0, bh, &v0);
    let prevote = vote(VoteKind::Prevote, Some(block_hash));
    let proposal = BftProposal::sign(2, 0, 0, None, pkg.clone(), &v0);
    let equivocation = EquivocationEvidence {
        height: 2,
        round: 0,
        kind: VoteKind::Prevote,
        validator_index: 0,
        vote_a: prevote.clone(),
        vote_b: vote(VoteKind::Prevote, None),
    };
    let (_dk, ek) = PqKemSecretKey::generate()?;
    let sealed_inner = postcard::to_allocvec(&WireMessage::NewTransaction(txs[1].clone()))?;
    let sealed = PqKem::seal_envelope(&ek, b"qtreexo/tx", &sealed_inner)?;

    // --- wire_message -------------------------------------------------------------
    let wire: Vec<(&str, WireMessage)> = vec![
        ("tx", WireMessage::NewTransaction(txs[1].clone())),
        ("coinbase", WireMessage::NewTransaction(txs[0].clone())),
        ("compact", WireMessage::CompactBlock(compact.clone())),
        (
            "get-block-txs",
            WireMessage::GetBlockTxs {
                block_hash,
                missing_indices: vec![1, 2],
            },
        ),
        (
            "block-txs",
            WireMessage::BlockTxs {
                block_hash,
                txs: vec![(1, txs[1].clone())],
            },
        ),
        ("full-block", WireMessage::FullBlock(pkg.clone())),
        (
            "sync-req",
            WireMessage::SyncRequest {
                from_height: 1,
                max_blocks: 64,
            },
        ),
        (
            "sync-resp",
            WireMessage::SyncResponse {
                blocks: vec![pkg.clone()],
            },
        ),
        (
            "bft-proposal",
            WireMessage::Bft(Box::new(BftMessage::Proposal(Box::new(proposal)))),
        ),
        (
            "bft-prevote",
            WireMessage::Bft(Box::new(BftMessage::Vote(Box::new(prevote)))),
        ),
        (
            "bft-precommit-nil",
            WireMessage::Bft(Box::new(BftMessage::Vote(Box::new(vote(
                VoteKind::Precommit,
                None,
            ))))),
        ),
        (
            "bft-equivocation",
            WireMessage::Bft(Box::new(BftMessage::Equivocation(Box::new(equivocation)))),
        ),
        ("sealed", WireMessage::Sealed(sealed)),
        (
            "traced-tx",
            WireMessage::Traced {
                ctx: traced_ctx(),
                payload: postcard::to_allocvec(&WireMessage::NewTransaction(txs[1].clone()))?,
            },
        ),
        (
            "traced-compact",
            WireMessage::Traced {
                ctx: traced_ctx(),
                payload: postcard::to_allocvec(&WireMessage::CompactBlock(compact))?,
            },
        ),
    ];
    let dir = root.join("wire_message");
    std::fs::create_dir_all(&dir)?;
    for (name, msg) in &wire {
        write_seed(&dir, name, 0, &encode_wire_message(msg)?)?;
        write_seed(&dir, name, 1, &postcard::to_allocvec(msg)?)?;
    }

    // --- sync_codec -----------------------------------------------------------------
    let get_blocks = SyncRequest::GetBlocks {
        from_height: 1,
        max_blocks: 64,
    };
    let requests: Vec<(&str, SyncRequest)> = vec![
        ("get-blocks", get_blocks.clone()),
        (
            "get-block-txs",
            SyncRequest::GetBlockTxs {
                block_hash,
                missing_indices: vec![1],
            },
        ),
        (
            "traced-get-blocks",
            SyncRequest::Traced {
                ctx: traced_ctx(),
                payload: postcard::to_allocvec(&get_blocks)?,
            },
        ),
        (
            "build-candidate",
            SyncRequest::BuildCandidate {
                parent_hash: block_hash,
                reward_to: Some([0x11; 32]),
                anchor_txid: [0u8; 32],
                max_txs: 1_000,
            },
        ),
    ];
    let responses: Vec<(&str, SyncResponse)> = vec![
        ("blocks", SyncResponse::Blocks(vec![pkg.clone()])),
        (
            "block-txs",
            SyncResponse::BlockTxs {
                block_hash,
                txs: vec![(1, txs[1].clone()), (2, txs[2].clone())],
            },
        ),
        ("candidate", SyncResponse::Candidate(Some(pkg.clone()))),
        ("candidate-none", SyncResponse::Candidate(None)),
    ];
    let dir = root.join("sync_codec");
    std::fs::create_dir_all(&dir)?;
    for (name, req) in &requests {
        write_seed(&dir, &format!("req-{name}"), 0, &framed_request(req)?)?;
        write_seed(
            &dir,
            &format!("req-{name}"),
            2,
            &postcard::to_allocvec(req)?,
        )?;
    }
    for (name, resp) in &responses {
        write_seed(&dir, &format!("resp-{name}"), 1, &framed_response(resp)?)?;
        write_seed(
            &dir,
            &format!("resp-{name}"),
            3,
            &postcard::to_allocvec(resp)?,
        )?;
    }

    // --- transaction (no mode byte: raw `Transaction::deserialize` input) ------------
    let dir = root.join("transaction");
    std::fs::create_dir_all(&dir)?;
    for (i, tx) in txs.iter().enumerate() {
        std::fs::write(dir.join(format!("seed-tx-{i}")), tx.serialize()?)?;
    }

    let count = |t: &str| {
        std::fs::read_dir(root.join(t))
            .map(|d| d.count())
            .unwrap_or(0)
    };
    println!(
        "wrote seed corpus to {}: wire_message={} sync_codec={} transaction={}",
        root.display(),
        count("wire_message"),
        count("sync_codec"),
        count("transaction")
    );
    Ok(())
}
