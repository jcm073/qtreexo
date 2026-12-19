pub use crate::adapters::plonky3_epoch_air::{
    NUM_EPOCH_PUBLIC_VALUES, NUM_EPOCH_ZK_COLS, P2_IN, P2_OUT, QtreexoEpochStateAir,
    build_epoch_trace_and_public_values, epoch_public_inputs_to_field_elements,
    populate_poseidon2_16_cols,
};
use crate::domain::crypto::Hash256;
use crate::domain::model::{BlockPackage, block_subsidy};
use crate::ports::zk_prover::{
    MAX_ZK_PROOF_DECOMPRESSED_BYTES, ZK_EPOCH_PROOF_VERSION, ZK_PROOF_VERSION, ZkBlockEvent,
    ZkBlockProof, ZkBlockPublicInputs, ZkBlockWitness, ZkEpochProof, ZkEpochWitness, ZkProverError,
    ZkStateProver, extract_block_zk_witness,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{BabyBear, Poseidon2BabyBear, default_babybear_poseidon2_16};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{CryptographicHasher, PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{Proof, StarkConfig, prove, verify};
use std::io::{Cursor, Read};
use std::time::Instant;

type Val = BabyBear;
type Perm = Poseidon2BabyBear<16>;
type MyHash = PaddingFreeSponge<Perm, 16, 8, 8>;
type MyCompress = TruncatedPermutation<Perm, 2, 8, 16>;
type ValMmcs =
    MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, MyHash, MyCompress, 2, 8>;
type Challenge = BinomialExtensionField<Val, 4>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Challenger = DuplexChallenger<Val, Perm, 16, 8>;
type Dft = Radix2DitParallel<Val>;
type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;
type StarkCfg = StarkConfig<Pcs, Challenge, Challenger>;

const ZSTD_LEVEL: i32 = 3;
const MIN_TRACE_ROWS: usize = 8;

const COL_AMT_BITS: usize = 0; // 64 cols (4 x 16-bit limbs)
const COL_SUM_A_BITS: usize = 64; // 64 cols (4 x 16-bit limbs)
const COL_SUM_B_BITS: usize = 128; // 64 cols (4 x 16-bit limbs)

const SEL_COINBASE: usize = 192;
const SEL_PEGIN: usize = 193;
const SEL_TX_IN: usize = 194;
const SEL_TX_OUT: usize = 195;
const SEL_PEGOUT: usize = 196;
const SEL_TX_FEE: usize = 197;
const SEL_COINBASE_SLACK: usize = 198;
const SEL_PADDING: usize = 199;
const NUM_SELECTORS: usize = 8;

const ACC_TX_IN: usize = 200; // 4 limbs
const ACC_TX_OUT: usize = 204; // 4 limbs
const ACC_COINBASE: usize = 208; // 4 limbs
const ACC_PEGIN: usize = 212; // 4 limbs
const ACC_PEGOUT: usize = 216; // 4 limbs
const ACC_FEES: usize = 220; // 4 limbs
const ACC_BLOCK_IN: usize = 224; // 4 limbs
const ACC_STD_OUT: usize = 228; // 4 limbs
const NUM_ACC_LIMBS: usize = 32;

const COL_CARRY_A: usize = 232; // 3 carry bits
const COL_CARRY_B: usize = 235; // 3 carry bits
const COL_SLACK_DONE: usize = 238; // 1 bit

pub const NUM_ZK_COLS: usize = 239;

// Public inputs layout (108 BabyBear elements, 16-bit limbs for u64 / Hash256):
//   0..4    height
//   4..8    l1_anchor_height
//   8..12   block_subsidy (referenced by PI_BLOCK_SUBSIDY)
//   12..28  prev_block_hash
//   28..44  block_hash
//   44..60  utreexo_root_hash
//   60..76  merkle_root
//   76..80  total_coinbase
//   80..84  total_fees
//   84..88  total_pegin
//   88..92  total_pegout
//   92..96  total_tx_in
//   96..100 total_tx_out
//   100..108 utxo_delta_commitment
const PI_BLOCK_SUBSIDY: usize = 8; // 4
const PI_TOTAL_COINBASE: usize = 76; // 4
const PI_TOTAL_FEES: usize = 80; // 4
const PI_TOTAL_PEGIN: usize = 84; // 4
const PI_TOTAL_PEGOUT: usize = 88; // 4
const PI_TOTAL_TX_IN: usize = 92; // 4
const PI_TOTAL_TX_OUT: usize = 96; // 4
pub const NUM_ZK_PUBLIC_VALUES: usize = 108;

/// Univariate Plonky3 AIR proving exact 64-bit Qtreexo block conservation & issuance rules.
///
/// Guarantees:
/// - All amounts, sums, and fees are decomposed into 64 booleans (zero modular wrap-around modulo BabyBear).
/// - Coinbase is only permitted at row 0.
/// - Every standard transaction satisfies exact unsigned `tx_in >= tx_out` and `fee = tx_in - tx_out`.
/// - Exactly one `CoinbaseSlack` transition proves `total_coinbase <= block_subsidy(height) + total_fees`.
/// - Final block accumulators and headers/UTXO delta commitments bind to the STARK public transcript.
#[derive(Clone, Copy, Debug, Default)]
pub struct QtreexoBlockAir;

impl<F> BaseAir<F> for QtreexoBlockAir {
    fn width(&self) -> usize {
        NUM_ZK_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_ZK_PUBLIC_VALUES
    }
}

fn limbs_from_bits_expr<AB: AirBuilder>(row: &[AB::Var], start: usize) -> [AB::Expr; 4] {
    core::array::from_fn(|limb| {
        let mut acc = AB::Expr::ZERO;
        let mut pow2 = AB::Expr::ONE;
        let base = start + limb * 16;
        for bit in 0..16 {
            acc += pow2.clone() * row[base + bit].into();
            pow2 = pow2.clone() + pow2;
        }
        acc
    })
}

fn limbs_from_vars<AB: AirBuilder>(vars: &[AB::Var], start: usize) -> [AB::Expr; 4] {
    core::array::from_fn(|k| vars[start + k].into())
}

fn limbs_from_pub<AB: AirBuilder>(pis: &[AB::PublicVar], start: usize) -> [AB::Expr; 4] {
    core::array::from_fn(|k| pis[start + k].into())
}

fn assert_eq_limbs<AB: AirBuilder>(builder: &mut AB, lhs: [AB::Expr; 4], rhs: [AB::Expr; 4]) {
    for (l, r) in lhs.into_iter().zip(rhs) {
        builder.assert_eq(l, r);
    }
}

fn assert_zero_limbs<AB: AirBuilder>(builder: &mut AB, limbs: [AB::Expr; 4]) {
    for l in limbs {
        builder.assert_zero(l);
    }
}

fn assert_add_64<AB: AirBuilder>(
    builder: &mut AB,
    x: [AB::Expr; 4],
    y: [AB::Expr; 4],
    sum: [AB::Expr; 4],
    carries: [AB::Expr; 3],
) {
    let base = AB::Expr::from_u32(65536);
    builder.assert_eq(
        x[0].clone() + y[0].clone(),
        sum[0].clone() + base.clone() * carries[0].clone(),
    );
    builder.assert_eq(
        x[1].clone() + y[1].clone() + carries[0].clone(),
        sum[1].clone() + base.clone() * carries[1].clone(),
    );
    builder.assert_eq(
        x[2].clone() + y[2].clone() + carries[1].clone(),
        sum[2].clone() + base * carries[2].clone(),
    );
    builder.assert_eq(
        x[3].clone() + y[3].clone() + carries[2].clone(),
        sum[3].clone(),
    );
}

fn assert_unchanged_except<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    skip_a: Option<usize>,
    skip_b: Option<usize>,
) {
    for acc_offset in (ACC_TX_IN..ACC_TX_IN + NUM_ACC_LIMBS).step_by(4) {
        if skip_a == Some(acc_offset) || skip_b == Some(acc_offset) {
            continue;
        }
        assert_eq_limbs(
            builder,
            limbs_from_vars::<AB>(next, acc_offset),
            limbs_from_vars::<AB>(local, acc_offset),
        );
    }
}

impl<AB: AirBuilder> Air<AB> for QtreexoBlockAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let pis = builder.public_values();
        let pub_subsidy = limbs_from_pub::<AB>(pis, PI_BLOCK_SUBSIDY);
        let pub_coinbase = limbs_from_pub::<AB>(pis, PI_TOTAL_COINBASE);
        let pub_fees = limbs_from_pub::<AB>(pis, PI_TOTAL_FEES);
        let pub_pegin = limbs_from_pub::<AB>(pis, PI_TOTAL_PEGIN);
        let pub_pegout = limbs_from_pub::<AB>(pis, PI_TOTAL_PEGOUT);
        let pub_tx_in = limbs_from_pub::<AB>(pis, PI_TOTAL_TX_IN);
        let pub_tx_out = limbs_from_pub::<AB>(pis, PI_TOTAL_TX_OUT);

        // 1. Booleanity for bit decompositions, selectors, carries, and slack_done.
        for v in &local[COL_AMT_BITS..COL_SUM_B_BITS + 64] {
            builder.assert_bool(*v);
        }
        let mut selector_sum = AB::Expr::ZERO;
        for &v in &local[SEL_COINBASE..SEL_COINBASE + NUM_SELECTORS] {
            builder.assert_bool(v);
            selector_sum += v.into();
        }
        builder.assert_one(selector_sum);

        for v in &local[COL_CARRY_A..COL_CARRY_B + 3] {
            builder.assert_bool(*v);
        }
        builder.assert_bool(local[COL_SLACK_DONE]);

        let amt = limbs_from_bits_expr::<AB>(local, COL_AMT_BITS);
        let sum_a = limbs_from_bits_expr::<AB>(local, COL_SUM_A_BITS);
        let sum_b = limbs_from_bits_expr::<AB>(local, COL_SUM_B_BITS);
        let carries_a: [AB::Expr; 3] = core::array::from_fn(|k| local[COL_CARRY_A + k].into());
        let carries_b: [AB::Expr; 3] = core::array::from_fn(|k| local[COL_CARRY_B + k].into());

        // Padding row carries zero amount.
        assert_zero_limbs(&mut builder.when(local[SEL_PADDING]), amt.clone());

        // 2. First row initializes all running accumulators and slack_done to zero.
        {
            let mut wf = builder.when_first_row();
            for acc_offset in (ACC_TX_IN..ACC_TX_IN + NUM_ACC_LIMBS).step_by(4) {
                assert_zero_limbs(&mut wf, limbs_from_vars::<AB>(local, acc_offset));
            }
            wf.assert_zero(local[COL_SLACK_DONE]);
        }

        // 3. Per-event transition semantics (every sub-constraint here has degree <= 3).
        {
            let mut wt = builder.when_transition();
            // Coinbase is only permitted at row 0.
            wt.assert_zero(next[SEL_COINBASE]);
            // Monotonic padding once padding starts.
            wt.when(local[SEL_PADDING]).assert_one(next[SEL_PADDING]);

            // 3a. Coinbase
            {
                let mut b = wt.when(local[SEL_COINBASE]);
                b.assert_zero(local[COL_SLACK_DONE]);
                b.assert_zero(next[COL_SLACK_DONE]);
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_COINBASE),
                    amt.clone(),
                );
                assert_unchanged_except(&mut b, local, next, Some(ACC_COINBASE), None);
            }

            // 3b. Peg-In
            {
                let mut b = wt.when(local[SEL_PEGIN]);
                b.assert_zero(local[COL_SLACK_DONE]);
                b.assert_zero(next[COL_SLACK_DONE]);
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_PEGIN),
                    amt.clone(),
                    sum_a.clone(),
                    carries_a.clone(),
                );
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_PEGIN),
                    sum_a.clone(),
                );
                assert_unchanged_except(&mut b, local, next, Some(ACC_PEGIN), None);
            }

            // 3c. TxInput
            {
                let mut b = wt.when(local[SEL_TX_IN]);
                b.assert_zero(local[COL_SLACK_DONE]);
                b.assert_zero(next[COL_SLACK_DONE]);
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_TX_IN),
                    amt.clone(),
                    sum_a.clone(),
                    carries_a.clone(),
                );
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_TX_IN),
                    sum_a.clone(),
                );
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_BLOCK_IN),
                    amt.clone(),
                    sum_b.clone(),
                    carries_b.clone(),
                );
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_BLOCK_IN),
                    sum_b.clone(),
                );
                assert_unchanged_except(&mut b, local, next, Some(ACC_TX_IN), Some(ACC_BLOCK_IN));
            }

            // 3d. TxOutput (non-pegout)
            {
                let mut b = wt.when(local[SEL_TX_OUT]);
                b.assert_zero(local[COL_SLACK_DONE]);
                b.assert_zero(next[COL_SLACK_DONE]);
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_TX_OUT),
                    amt.clone(),
                    sum_a.clone(),
                    carries_a.clone(),
                );
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_TX_OUT),
                    sum_a.clone(),
                );
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_STD_OUT),
                    amt.clone(),
                    sum_b.clone(),
                    carries_b.clone(),
                );
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_STD_OUT),
                    sum_b.clone(),
                );
                assert_unchanged_except(&mut b, local, next, Some(ACC_TX_OUT), Some(ACC_STD_OUT));
            }

            // 3e. PegOut
            {
                let mut b = wt.when(local[SEL_PEGOUT]);
                b.assert_zero(local[COL_SLACK_DONE]);
                b.assert_zero(next[COL_SLACK_DONE]);
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_TX_OUT),
                    amt.clone(),
                    sum_a.clone(),
                    carries_a.clone(),
                );
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_TX_OUT),
                    sum_a.clone(),
                );
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_PEGOUT),
                    amt.clone(),
                    sum_b.clone(),
                    carries_b.clone(),
                );
                assert_eq_limbs(
                    &mut b,
                    limbs_from_vars::<AB>(next, ACC_PEGOUT),
                    sum_b.clone(),
                );
                assert_unchanged_except(&mut b, local, next, Some(ACC_TX_OUT), Some(ACC_PEGOUT));
            }

            // 3f. TxFee: proves tx_out + fee == tx_in (fee >= 0 in Z) and resets tx accumulators.
            {
                let mut b = wt.when(local[SEL_TX_FEE]);
                b.assert_zero(local[COL_SLACK_DONE]);
                b.assert_zero(next[COL_SLACK_DONE]);
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_TX_OUT),
                    amt.clone(),
                    limbs_from_vars::<AB>(local, ACC_TX_IN),
                    carries_a.clone(),
                );
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_FEES),
                    amt.clone(),
                    sum_b.clone(),
                    carries_b.clone(),
                );
                assert_eq_limbs(&mut b, limbs_from_vars::<AB>(next, ACC_FEES), sum_b);
                assert_zero_limbs(&mut b, limbs_from_vars::<AB>(next, ACC_TX_IN));
                assert_zero_limbs(&mut b, limbs_from_vars::<AB>(next, ACC_TX_OUT));
                for acc_offset in [
                    ACC_COINBASE,
                    ACC_PEGIN,
                    ACC_PEGOUT,
                    ACC_BLOCK_IN,
                    ACC_STD_OUT,
                ] {
                    assert_eq_limbs(
                        &mut b,
                        limbs_from_vars::<AB>(next, acc_offset),
                        limbs_from_vars::<AB>(local, acc_offset),
                    );
                }
            }

            // 3g. CoinbaseSlack: runs once after all txs; proves acc_coinbase + slack == subsidy + acc_fees.
            {
                let mut b = wt.when(local[SEL_COINBASE_SLACK]);
                b.assert_zero(local[COL_SLACK_DONE]);
                b.assert_one(next[COL_SLACK_DONE]);
                b.assert_one(next[SEL_PADDING]);
                assert_zero_limbs(&mut b, limbs_from_vars::<AB>(local, ACC_TX_IN));
                assert_zero_limbs(&mut b, limbs_from_vars::<AB>(local, ACC_TX_OUT));
                assert_add_64(
                    &mut b,
                    limbs_from_vars::<AB>(local, ACC_COINBASE),
                    amt,
                    sum_a.clone(),
                    carries_a.clone(),
                );
                assert_add_64(
                    &mut b,
                    pub_subsidy,
                    limbs_from_vars::<AB>(local, ACC_FEES),
                    sum_a,
                    carries_b,
                );
                assert_unchanged_except(&mut b, local, next, None, None);
            }

            // 3h. Padding: preserves all state unchanged.
            {
                let mut b = wt.when(local[SEL_PADDING]);
                b.assert_eq(next[COL_SLACK_DONE], local[COL_SLACK_DONE]);
                assert_unchanged_except(&mut b, local, next, None, None);
            }
        }

        // 4. Last row binds settled accumulators directly to public inputs.
        {
            let mut wl = builder.when_last_row();
            wl.assert_one(local[SEL_PADDING]);
            wl.assert_one(local[COL_SLACK_DONE]);
            assert_zero_limbs(&mut wl, limbs_from_vars::<AB>(local, ACC_TX_IN));
            assert_zero_limbs(&mut wl, limbs_from_vars::<AB>(local, ACC_TX_OUT));

            assert_eq_limbs(
                &mut wl,
                limbs_from_vars::<AB>(local, ACC_COINBASE),
                pub_coinbase,
            );
            assert_eq_limbs(&mut wl, limbs_from_vars::<AB>(local, ACC_FEES), pub_fees);
            assert_eq_limbs(&mut wl, limbs_from_vars::<AB>(local, ACC_PEGIN), pub_pegin);
            assert_eq_limbs(
                &mut wl,
                limbs_from_vars::<AB>(local, ACC_PEGOUT),
                pub_pegout,
            );
            assert_eq_limbs(
                &mut wl,
                limbs_from_vars::<AB>(local, ACC_BLOCK_IN),
                pub_tx_in,
            );
            assert_add_64(
                &mut wl,
                limbs_from_vars::<AB>(local, ACC_STD_OUT),
                limbs_from_vars::<AB>(local, ACC_PEGOUT),
                pub_tx_out,
                carries_a,
            );
        }
    }
}

fn push_u64_limbs(out: &mut Vec<Val>, val: u64) {
    for shift in [0, 16, 32, 48] {
        out.push(Val::from_u32(((val >> shift) & 0xFFFF) as u32));
    }
}

fn push_hash256_limbs(out: &mut Vec<Val>, h: &Hash256) {
    for &chunk in h.as_chunks::<2>().0 {
        let limb = u16::from_le_bytes(chunk);
        out.push(Val::from_u32(limb as u32));
    }
}

/// Converts [`ZkBlockPublicInputs`] into the exact 108 canonical `BabyBear` public values.
pub fn public_inputs_to_field_elements(
    pis: &ZkBlockPublicInputs,
) -> Result<Vec<Val>, ZkProverError> {
    if pis.height == 0 {
        return Err(ZkProverError::InvalidWitness(
            "zk block proof height must be >= 1".into(),
        ));
    }
    let expected_subsidy = block_subsidy(pis.height);
    if pis.block_subsidy != expected_subsidy {
        return Err(ZkProverError::InvalidWitness(format!(
            "block_subsidy mismatch at height {}: got {}, expected {expected_subsidy}",
            pis.height, pis.block_subsidy
        )));
    }
    let mut vals = Vec::with_capacity(NUM_ZK_PUBLIC_VALUES);
    push_u64_limbs(&mut vals, pis.height);
    push_u64_limbs(&mut vals, pis.l1_anchor_height);
    push_u64_limbs(&mut vals, pis.block_subsidy);
    push_hash256_limbs(&mut vals, &pis.prev_block_hash);
    push_hash256_limbs(&mut vals, &pis.block_hash);
    push_hash256_limbs(&mut vals, &pis.utreexo_root_hash);
    push_hash256_limbs(&mut vals, &pis.merkle_root);
    push_u64_limbs(&mut vals, pis.total_coinbase);
    push_u64_limbs(&mut vals, pis.total_fees);
    push_u64_limbs(&mut vals, pis.total_pegin);
    push_u64_limbs(&mut vals, pis.total_pegout);
    push_u64_limbs(&mut vals, pis.total_tx_in);
    push_u64_limbs(&mut vals, pis.total_tx_out);

    for &limb in &pis.utxo_delta_commitment {
        if limb >= Val::ORDER_U32 {
            return Err(ZkProverError::InvalidWitness(format!(
                "utxo_delta_commitment limb {limb} exceeds BabyBear prime order"
            )));
        }
        vals.push(Val::from_u32(limb));
    }

    Ok(vals)
}

fn push_bytes_as_u16_limbs(out: &mut Vec<Val>, bytes: &[u8]) {
    for chunk in bytes.chunks(2) {
        let lo = chunk[0];
        let hi = *chunk.get(1).unwrap_or(&0);
        out.push(Val::from_u32(u16::from_le_bytes([lo, hi]) as u32));
    }
}

/// Computes a deterministic domain-separated `Poseidon2BabyBear<16>` commitment over the block's
/// spent inputs and created UTXO outputs (lossless 16-bit limb encoding inside BabyBear).
pub fn compute_utxo_delta_commitment(pkg: &BlockPackage) -> [u32; 8] {
    let perm = default_babybear_poseidon2_16();
    let hasher = MyHash::new(perm);
    let mut elems = Vec::new();
    push_bytes_as_u16_limbs(&mut elems, b"qtreexo/zk/utxo-delta/v1");
    push_u64_limbs(&mut elems, pkg.block.header.height);
    push_hash256_limbs(&mut elems, &pkg.block.hash());

    push_u64_limbs(&mut elems, pkg.spent_utxos.len() as u64);
    for su in &pkg.spent_utxos {
        push_hash256_limbs(&mut elems, &su.outpoint.txid);
        push_u64_limbs(&mut elems, su.outpoint.vout as u64);
        push_u64_limbs(&mut elems, su.entry.value);
        push_hash256_limbs(&mut elems, &su.entry.recipient_pk_hash);
        push_u64_limbs(&mut elems, su.entry.height);
    }

    push_u64_limbs(&mut elems, pkg.block.transactions.len() as u64);
    for tx in &pkg.block.transactions {
        let txid = tx.txid().unwrap_or([0u8; 32]);
        push_hash256_limbs(&mut elems, &txid);
        push_u64_limbs(&mut elems, tx.body.outputs.len() as u64);
        for (vout, out) in tx.body.outputs.iter().enumerate() {
            push_u64_limbs(&mut elems, vout as u64);
            push_u64_limbs(&mut elems, out.value);
            push_hash256_limbs(&mut elems, &out.recipient_pk_hash);
            elems.push(Val::from_bool(out.is_pegout()));
        }
    }

    let digest: [Val; 8] = hasher.hash_slice(&elems);
    digest.map(|v| v.as_canonical_u32())
}

/// Extracts a complete witness (with Poseidon2 UTXO-delta commitment) from a [`BlockPackage`].
pub fn extract_verified_block_witness(pkg: &BlockPackage) -> Result<ZkBlockWitness, ZkProverError> {
    let commitment = compute_utxo_delta_commitment(pkg);
    extract_block_zk_witness(pkg, commitment)
}

fn write_bits(row: &mut [Val], start: usize, val: u64) {
    for bit in 0..64 {
        row[start + bit] = Val::from_bool(((val >> bit) & 1) == 1);
    }
}

fn write_limbs(row: &mut [Val], start: usize, val: u64) {
    for limb in 0..4 {
        row[start + limb] = Val::from_u32(((val >> (limb * 16)) & 0xFFFF) as u32);
    }
}

fn add_with_carries(x: u64, y: u64) -> Option<(u64, [bool; 3])> {
    let sum = x.checked_add(y)?;
    let mut carries = [false; 3];
    let mut carry = 0u64;
    for (k, slot) in carries.iter_mut().enumerate() {
        let xl = (x >> (k * 16)) & 0xFFFF;
        let yl = (y >> (k * 16)) & 0xFFFF;
        let next_carry = (xl + yl + carry) >> 16;
        *slot = next_carry == 1;
        carry = next_carry;
    }
    Some((sum, carries))
}

/// Validates accounting invariants and builds the Plonky3 execution trace and public values.
pub fn build_witness_trace_and_public_values(
    witness: &ZkBlockWitness,
) -> Result<(RowMajorMatrix<Val>, Vec<Val>), ZkProverError> {
    let pis = &witness.public_inputs;
    let public_values = public_inputs_to_field_elements(pis)?;

    let raw_rows = witness
        .events
        .len()
        .checked_add(2)
        .ok_or_else(|| ZkProverError::InvalidWitness("trace row count overflow".into()))?;
    let num_rows = raw_rows.next_power_of_two().max(MIN_TRACE_ROWS);
    let mut trace = RowMajorMatrix::new(Val::zero_vec(num_rows * NUM_ZK_COLS), NUM_ZK_COLS);

    let mut tx_in: u64 = 0;
    let mut tx_out: u64 = 0;
    let mut acc_coinbase: u64 = 0;
    let mut acc_pegin: u64 = 0;
    let mut acc_pegout: u64 = 0;
    let mut acc_fees: u64 = 0;
    let mut acc_block_in: u64 = 0;
    let mut acc_std_out: u64 = 0;
    let mut slack_done = false;

    for (row_idx, event) in witness.events.iter().enumerate() {
        let row = &mut trace.values[row_idx * NUM_ZK_COLS..(row_idx + 1) * NUM_ZK_COLS];
        write_limbs(row, ACC_TX_IN, tx_in);
        write_limbs(row, ACC_TX_OUT, tx_out);
        write_limbs(row, ACC_COINBASE, acc_coinbase);
        write_limbs(row, ACC_PEGIN, acc_pegin);
        write_limbs(row, ACC_PEGOUT, acc_pegout);
        write_limbs(row, ACC_FEES, acc_fees);
        write_limbs(row, ACC_BLOCK_IN, acc_block_in);
        write_limbs(row, ACC_STD_OUT, acc_std_out);
        row[COL_SLACK_DONE] = Val::from_bool(slack_done);

        match *event {
            ZkBlockEvent::Coinbase(amt) => {
                if row_idx != 0 {
                    return Err(ZkProverError::InvalidWitness(
                        "Coinbase event only permitted at row 0".into(),
                    ));
                }
                row[SEL_COINBASE] = Val::ONE;
                write_bits(row, COL_AMT_BITS, amt);
                acc_coinbase = amt;
            }
            ZkBlockEvent::PegIn(amt) => {
                let (next_pegin, ca) = add_with_carries(acc_pegin, amt)
                    .ok_or_else(|| ZkProverError::InvalidWitness("acc_pegin overflow".into()))?;
                row[SEL_PEGIN] = Val::ONE;
                write_bits(row, COL_AMT_BITS, amt);
                write_bits(row, COL_SUM_A_BITS, next_pegin);
                for k in 0..3 {
                    row[COL_CARRY_A + k] = Val::from_bool(ca[k]);
                }
                acc_pegin = next_pegin;
            }
            ZkBlockEvent::TxInput(amt) => {
                let (next_tx_in, ca) = add_with_carries(tx_in, amt)
                    .ok_or_else(|| ZkProverError::InvalidWitness("tx_in overflow".into()))?;
                let (next_block_in, cb) = add_with_carries(acc_block_in, amt)
                    .ok_or_else(|| ZkProverError::InvalidWitness("block_in overflow".into()))?;
                row[SEL_TX_IN] = Val::ONE;
                write_bits(row, COL_AMT_BITS, amt);
                write_bits(row, COL_SUM_A_BITS, next_tx_in);
                write_bits(row, COL_SUM_B_BITS, next_block_in);
                for k in 0..3 {
                    row[COL_CARRY_A + k] = Val::from_bool(ca[k]);
                    row[COL_CARRY_B + k] = Val::from_bool(cb[k]);
                }
                tx_in = next_tx_in;
                acc_block_in = next_block_in;
            }
            ZkBlockEvent::TxOutput(amt) => {
                let (next_tx_out, ca) = add_with_carries(tx_out, amt)
                    .ok_or_else(|| ZkProverError::InvalidWitness("tx_out overflow".into()))?;
                let (next_std_out, cb) = add_with_carries(acc_std_out, amt)
                    .ok_or_else(|| ZkProverError::InvalidWitness("std_out overflow".into()))?;
                row[SEL_TX_OUT] = Val::ONE;
                write_bits(row, COL_AMT_BITS, amt);
                write_bits(row, COL_SUM_A_BITS, next_tx_out);
                write_bits(row, COL_SUM_B_BITS, next_std_out);
                for k in 0..3 {
                    row[COL_CARRY_A + k] = Val::from_bool(ca[k]);
                    row[COL_CARRY_B + k] = Val::from_bool(cb[k]);
                }
                tx_out = next_tx_out;
                acc_std_out = next_std_out;
            }
            ZkBlockEvent::PegOut(amt) => {
                let (next_tx_out, ca) = add_with_carries(tx_out, amt)
                    .ok_or_else(|| ZkProverError::InvalidWitness("tx_out overflow".into()))?;
                let (next_pegout, cb) = add_with_carries(acc_pegout, amt)
                    .ok_or_else(|| ZkProverError::InvalidWitness("acc_pegout overflow".into()))?;
                row[SEL_PEGOUT] = Val::ONE;
                write_bits(row, COL_AMT_BITS, amt);
                write_bits(row, COL_SUM_A_BITS, next_tx_out);
                write_bits(row, COL_SUM_B_BITS, next_pegout);
                for k in 0..3 {
                    row[COL_CARRY_A + k] = Val::from_bool(ca[k]);
                    row[COL_CARRY_B + k] = Val::from_bool(cb[k]);
                }
                tx_out = next_tx_out;
                acc_pegout = next_pegout;
            }
            ZkBlockEvent::TxFee(fee) => {
                let (sum_in_check, ca) = add_with_carries(tx_out, fee)
                    .ok_or_else(|| ZkProverError::InvalidWitness("tx_out + fee overflow".into()))?;
                if sum_in_check != tx_in {
                    return Err(ZkProverError::InvalidWitness(format!(
                        "tx_in ({tx_in}) != tx_out + fee ({tx_out} + {fee})"
                    )));
                }
                let (next_fees, cb) = add_with_carries(acc_fees, fee)
                    .ok_or_else(|| ZkProverError::InvalidWitness("acc_fees overflow".into()))?;
                row[SEL_TX_FEE] = Val::ONE;
                write_bits(row, COL_AMT_BITS, fee);
                write_bits(row, COL_SUM_B_BITS, next_fees);
                for k in 0..3 {
                    row[COL_CARRY_A + k] = Val::from_bool(ca[k]);
                    row[COL_CARRY_B + k] = Val::from_bool(cb[k]);
                }
                tx_in = 0;
                tx_out = 0;
                acc_fees = next_fees;
            }
        }
    }

    if tx_in != 0 || tx_out != 0 {
        return Err(ZkProverError::InvalidWitness(
            "unclosed transaction missing TxFee event".into(),
        ));
    }

    // Coinbase slack row: acc_coinbase + slack == block_subsidy + acc_fees
    let slack_idx = witness.events.len();
    {
        let (cap_a, ca) = add_with_carries(acc_coinbase, witness.coinbase_slack)
            .ok_or_else(|| ZkProverError::InvalidWitness("coinbase + slack u64 overflow".into()))?;
        let (cap_b, cb) = add_with_carries(pis.block_subsidy, acc_fees)
            .ok_or_else(|| ZkProverError::InvalidWitness("subsidy + fees u64 overflow".into()))?;
        if cap_a != cap_b {
            return Err(ZkProverError::InvalidWitness(format!(
                "issuance violation: coinbase ({acc_coinbase}) + slack ({}) != subsidy ({}) + fees ({acc_fees})",
                witness.coinbase_slack, pis.block_subsidy
            )));
        }

        let row = &mut trace.values[slack_idx * NUM_ZK_COLS..(slack_idx + 1) * NUM_ZK_COLS];
        write_limbs(row, ACC_TX_IN, 0);
        write_limbs(row, ACC_TX_OUT, 0);
        write_limbs(row, ACC_COINBASE, acc_coinbase);
        write_limbs(row, ACC_PEGIN, acc_pegin);
        write_limbs(row, ACC_PEGOUT, acc_pegout);
        write_limbs(row, ACC_FEES, acc_fees);
        write_limbs(row, ACC_BLOCK_IN, acc_block_in);
        write_limbs(row, ACC_STD_OUT, acc_std_out);
        row[COL_SLACK_DONE] = Val::ZERO;
        row[SEL_COINBASE_SLACK] = Val::ONE;
        write_bits(row, COL_AMT_BITS, witness.coinbase_slack);
        write_bits(row, COL_SUM_A_BITS, cap_a);
        for k in 0..3 {
            row[COL_CARRY_A + k] = Val::from_bool(ca[k]);
            row[COL_CARRY_B + k] = Val::from_bool(cb[k]);
        }
        slack_done = true;
    }

    let (total_out_sum, last_carries) = add_with_carries(acc_std_out, acc_pegout)
        .ok_or_else(|| ZkProverError::InvalidWitness("std_out + pegout overflow".into()))?;
    if acc_coinbase != pis.total_coinbase
        || acc_fees != pis.total_fees
        || acc_pegin != pis.total_pegin
        || acc_pegout != pis.total_pegout
        || acc_block_in != pis.total_tx_in
        || total_out_sum != pis.total_tx_out
    {
        return Err(ZkProverError::InvalidWitness(
            "public inputs totals do not match event stream".into(),
        ));
    }

    for row_idx in (slack_idx + 1)..num_rows {
        let row = &mut trace.values[row_idx * NUM_ZK_COLS..(row_idx + 1) * NUM_ZK_COLS];
        write_limbs(row, ACC_TX_IN, 0);
        write_limbs(row, ACC_TX_OUT, 0);
        write_limbs(row, ACC_COINBASE, acc_coinbase);
        write_limbs(row, ACC_PEGIN, acc_pegin);
        write_limbs(row, ACC_PEGOUT, acc_pegout);
        write_limbs(row, ACC_FEES, acc_fees);
        write_limbs(row, ACC_BLOCK_IN, acc_block_in);
        write_limbs(row, ACC_STD_OUT, acc_std_out);
        row[COL_SLACK_DONE] = Val::from_bool(slack_done);
        row[SEL_PADDING] = Val::ONE;
        if row_idx + 1 == num_rows {
            for k in 0..3 {
                row[COL_CARRY_A + k] = Val::from_bool(last_carries[k]);
            }
        }
    }

    Ok((trace, public_values))
}

fn build_stark_config() -> StarkCfg {
    let perm = default_babybear_poseidon2_16();
    let hash = MyHash::new(perm.clone());
    let compress = MyCompress::new(perm.clone());
    let val_mmcs = ValMmcs::new(hash, compress, 0);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let dft = Dft::default();
    let fri_params = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 2,
        max_log_arity: 1,
        num_queries: 42,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 8,
        query_proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    };
    let pcs = Pcs::new(dft, val_mmcs, fri_params);
    let challenger = Challenger::new(perm);
    StarkConfig::new(pcs, challenger)
}

/// Concrete Plonky3 `0.8.0` prover/verifier adapter (`BabyBear` + `Poseidon2` + `TwoAdicFriPcs`).
#[derive(Clone, Debug, Default)]
pub struct Plonky3BlockProver;

impl Plonky3BlockProver {
    pub fn new() -> Self {
        Self
    }
}

impl ZkStateProver for Plonky3BlockProver {
    fn prove_block(&self, witness: &ZkBlockWitness) -> Result<ZkBlockProof, ZkProverError> {
        let start = Instant::now();
        let (trace, public_values) = tracing::info_span!(
            "zk.block.build_trace",
            height = witness.public_inputs.height,
            events = witness.events.len()
        )
        .in_scope(|| build_witness_trace_and_public_values(witness))?;
        let trace_rows = u32::try_from(trace.height())
            .map_err(|_| ZkProverError::Proving("trace height exceeds u32".into()))?;
        let config = build_stark_config();

        let stark_proof = tracing::info_span!("zk.block.stark_prove", trace_rows)
            .in_scope(|| prove(&config, &QtreexoBlockAir, trace, &public_values))
            .map_err(|e| ZkProverError::Proving(format!("{e:?}")))?;

        let proof_bytes = {
            let span = tracing::info_span!(
                "zk.block.compress_zstd",
                raw_bytes = tracing::field::Empty,
                compressed_bytes = tracing::field::Empty
            );
            let _e = span.enter();
            let raw_bytes = postcard::to_allocvec(&stark_proof)
                .map_err(|e| ZkProverError::Serialization(e.to_string()))?;
            if raw_bytes.len() > MAX_ZK_PROOF_DECOMPRESSED_BYTES {
                return Err(ZkProverError::Serialization(format!(
                    "raw proof {} bytes exceeds limit {}",
                    raw_bytes.len(),
                    MAX_ZK_PROOF_DECOMPRESSED_BYTES
                )));
            }
            span.record("raw_bytes", raw_bytes.len() as u64);
            let compressed = zstd::bulk::compress(&raw_bytes, ZSTD_LEVEL)
                .map_err(|e| ZkProverError::Compression(e.to_string()))?;
            span.record("compressed_bytes", compressed.len() as u64);
            compressed
        };

        let proving_time_ms = start.elapsed().as_millis() as u64;
        Ok(ZkBlockProof {
            version: ZK_PROOF_VERSION,
            public_inputs: witness.public_inputs.clone(),
            trace_rows,
            proving_time_ms,
            proof_bytes,
        })
    }

    fn verify_block(&self, proof: &ZkBlockProof) -> Result<(), ZkProverError> {
        if proof.version != ZK_PROOF_VERSION {
            return Err(ZkProverError::Verification(format!(
                "unsupported zk proof version {} (expected {ZK_PROOF_VERSION})",
                proof.version
            )));
        }
        let stark_proof = {
            let _e = tracing::info_span!("zk.block.decompress_zstd").entered();
            let decoder = zstd::stream::read::Decoder::new(Cursor::new(&proof.proof_bytes))
                .map_err(|e| ZkProverError::Compression(e.to_string()))?;
            let mut limited = decoder.take((MAX_ZK_PROOF_DECOMPRESSED_BYTES as u64) + 1);
            let mut raw_bytes = Vec::new();
            limited
                .read_to_end(&mut raw_bytes)
                .map_err(|e| ZkProverError::Compression(e.to_string()))?;
            if raw_bytes.len() > MAX_ZK_PROOF_DECOMPRESSED_BYTES {
                return Err(ZkProverError::Verification(
                    "decompressed zk proof exceeds 8 MiB limit".into(),
                ));
            }

            let (stark_proof, rem) = postcard::take_from_bytes::<Proof<StarkCfg>>(&raw_bytes)
                .map_err(|e| ZkProverError::Serialization(e.to_string()))?;
            if !rem.is_empty() {
                return Err(ZkProverError::Serialization(
                    "trailing bytes in serialized Plonky3 block proof".into(),
                ));
            }
            stark_proof
        };
        let public_values = public_inputs_to_field_elements(&proof.public_inputs)?;
        let config = build_stark_config();

        tracing::info_span!("zk.block.stark_verify", trace_rows = proof.trace_rows)
            .in_scope(|| verify(&config, &QtreexoBlockAir, &stark_proof, &public_values))
            .map_err(|e| ZkProverError::Verification(format!("{e:?}")))
    }

    fn prove_epoch(&self, witness: &ZkEpochWitness) -> Result<ZkEpochProof, ZkProverError> {
        let start = Instant::now();
        let (trace, public_values) = tracing::info_span!(
            "zk.epoch.build_trace",
            start_height = witness.public_inputs.start_height,
            end_height = witness.public_inputs.end_height,
            num_blocks = witness.blocks.len()
        )
        .in_scope(|| build_epoch_trace_and_public_values(witness))?;
        let trace_rows = u32::try_from(trace.height())
            .map_err(|_| ZkProverError::Proving("epoch trace height exceeds u32".into()))?;
        let config = build_stark_config();

        let stark_proof = tracing::info_span!("zk.epoch.stark_prove", trace_rows)
            .in_scope(|| prove(&config, &QtreexoEpochStateAir, trace, &public_values))
            .map_err(|e| ZkProverError::Proving(format!("{e:?}")))?;

        let proof_bytes = {
            let span = tracing::info_span!(
                "zk.epoch.compress_zstd",
                raw_bytes = tracing::field::Empty,
                compressed_bytes = tracing::field::Empty
            );
            let _e = span.enter();
            let raw_bytes = postcard::to_allocvec(&stark_proof)
                .map_err(|e| ZkProverError::Serialization(e.to_string()))?;
            if raw_bytes.len() > MAX_ZK_PROOF_DECOMPRESSED_BYTES {
                return Err(ZkProverError::Serialization(format!(
                    "raw epoch proof {} bytes exceeds limit {}",
                    raw_bytes.len(),
                    MAX_ZK_PROOF_DECOMPRESSED_BYTES
                )));
            }
            span.record("raw_bytes", raw_bytes.len() as u64);
            let compressed = zstd::bulk::compress(&raw_bytes, ZSTD_LEVEL)
                .map_err(|e| ZkProverError::Compression(e.to_string()))?;
            span.record("compressed_bytes", compressed.len() as u64);
            compressed
        };

        let proving_time_ms = start.elapsed().as_millis() as u64;
        Ok(ZkEpochProof {
            version: ZK_EPOCH_PROOF_VERSION,
            public_inputs: witness.public_inputs.clone(),
            trace_rows,
            proving_time_ms,
            proof_bytes,
        })
    }

    fn verify_epoch(&self, proof: &ZkEpochProof) -> Result<(), ZkProverError> {
        if proof.version != ZK_EPOCH_PROOF_VERSION {
            return Err(ZkProverError::Verification(format!(
                "unsupported zk epoch proof version {} (expected {ZK_EPOCH_PROOF_VERSION})",
                proof.version
            )));
        }
        let stark_proof = {
            let _e = tracing::info_span!("zk.epoch.decompress_zstd").entered();
            let decoder = zstd::stream::read::Decoder::new(Cursor::new(&proof.proof_bytes))
                .map_err(|e| ZkProverError::Compression(e.to_string()))?;
            let mut limited = decoder.take((MAX_ZK_PROOF_DECOMPRESSED_BYTES as u64) + 1);
            let mut raw_bytes = Vec::new();
            limited
                .read_to_end(&mut raw_bytes)
                .map_err(|e| ZkProverError::Compression(e.to_string()))?;
            if raw_bytes.len() > MAX_ZK_PROOF_DECOMPRESSED_BYTES {
                return Err(ZkProverError::Verification(
                    "decompressed zk epoch proof exceeds 8 MiB limit".into(),
                ));
            }

            let (stark_proof, rem) = postcard::take_from_bytes::<Proof<StarkCfg>>(&raw_bytes)
                .map_err(|e| ZkProverError::Serialization(e.to_string()))?;
            if !rem.is_empty() {
                return Err(ZkProverError::Serialization(
                    "trailing bytes in serialized Plonky3 epoch proof".into(),
                ));
            }
            stark_proof
        };
        let public_values = epoch_public_inputs_to_field_elements(&proof.public_inputs)?;
        let config = build_stark_config();

        tracing::info_span!("zk.epoch.stark_verify", trace_rows = proof.trace_rows)
            .in_scope(|| verify(&config, &QtreexoEpochStateAir, &stark_proof, &public_values))
            .map_err(|e| ZkProverError::Verification(format!("{e:?}")))
    }
}
