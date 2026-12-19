use crate::adapters::poseidon2_accumulator::{
    EMPTY_ZK_LEAF, IO_TAG_BLOCK_END, IO_TAG_PEGOUT, encode_utxo_leaf_chunks,
    hash256_half_to_u16_limbs, spent_tombstone_leaf, u64_to_u16_limbs,
};
use crate::domain::crypto::Hash256;
use crate::domain::model::block_subsidy;
use crate::ports::zk_prover::{
    MAX_ZK_EPOCH_BLOCKS, ZK_UTXO_TREE_DEPTH, ZkEpochPublicInputs, ZkEpochStep, ZkEpochWitness,
    ZkMerkleOpKind, ZkProverError,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::{
    BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, BABYBEAR_POSEIDON2_RC_16_INTERNAL, BabyBear,
    GenericPoseidon2LinearLayersBabyBear,
};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use std::sync::OnceLock;

type Val = BabyBear;

const MIN_EPOCH_TRACE_ROWS: usize = 16;

// --- 1. Unconditional Poseidon2BabyBear<16> Gadget (298 cols, degree 3) ---
const P2_WIDTH: usize = 16;
const P2_HALF_FULL: usize = BABYBEAR_POSEIDON2_HALF_FULL_ROUNDS; // 4

pub const P2_IN: usize = 0; // 16
const P2_INIT_FULL: usize = 16; // 4 * 32 = 128 (16..144)
const P2_PARTIAL: usize = 144; // 13 * 2 = 26 (144..170)
const P2_FINAL_FULL: usize = 170; // 4 * 32 = 128 (170..298)
pub const P2_OUT: usize = P2_FINAL_FULL + (P2_HALF_FULL - 1) * 32 + 16; // 282..298
pub const NUM_P2_COLS: usize = 298;

// --- 2. Multiplexed 64-bit Boolean Register & Carries (67 cols) ---
const COL_BITS_64: usize = 298; // 64 (298..362)
const COL_CARRIES: usize = 362; // 3 (362..365)

// --- 3. Mutually Exclusive Row Selectors (25 cols: 365..390) ---
const SEL_SPONGE_0: usize = 365;
const SEL_SPONGE_1: usize = 366;
const SEL_SPONGE_2: usize = 367;
const SEL_SPONGE_3: usize = 368;
const SEL_SPONGE_4: usize = 369;
const SEL_SPONGE_5: usize = 370;
const SEL_MERKLE_OLD: usize = 371;
const SEL_MERKLE_NEW_MID: usize = 372;
const SEL_MERKLE_NEW_15: usize = 373;
const SEL_MERKLE_NEW_LAST: usize = 374;
const SEL_UTXO_IO_1: usize = 375;
const SEL_UTXO_IO_2: usize = 376;
const SEL_PEGOUT_0: usize = 377;
const SEL_PEGOUT_1: usize = 378;
const SEL_PEGOUT_2: usize = 379;
const SEL_PEGOUT_3: usize = 380;
const SEL_TX_FEE_1: usize = 381;
const SEL_TX_FEE_2: usize = 382;
const SEL_TX_FEE_3: usize = 383;
const SEL_BLK_END_0: usize = 384;
const SEL_BLK_END_1: usize = 385;
const SEL_BLK_END_2: usize = 386;
const SEL_BLK_END_3: usize = 387;
const SEL_BLK_END_4: usize = 388;
const SEL_BLK_END_5: usize = 389;
const SEL_PADDING: usize = 390;
const FIRST_ROW_SEL: usize = SEL_SPONGE_0;
const NUM_ROW_SELECTORS: usize = 26; // 365..391

// --- 4. Boolean Mode, Merkle & Grammar Flags (10 cols: 391..401) ---
const MODE_CB: usize = 391;
const MODE_PEGIN: usize = 392;
const MODE_TX_IN: usize = 393;
const MODE_TX_OUT: usize = 394;
const COL_IS_HI_HALF: usize = 395;
const COL_DIR_BIT: usize = 396;
const COL_PAST_CB: usize = 397;
const COL_IN_STD_TX: usize = 398;
const COL_SEEN_TX_OUT: usize = 399;
const COL_IS_FINAL_BLOCK: usize = 400;

// --- 5. Working Registers (50 cols: 401..451) ---
const COL_STEP_DELTA: usize = 401; // 1 (unconditional DIR_BIT * REG_POW2)
const REG_HASH_BUF: usize = 402; // 8 (402..410)
const REG_OLD_NODE: usize = 410; // 8 (410..418)
const REG_NEW_NODE: usize = 418; // 8 (418..426)
const REG_SIBLING: usize = 426; // 8 (426..434)
const REG_LEVEL: usize = 434; // 1
const REG_POW2: usize = 435; // 1
const REG_POS_LO: usize = 436; // 1
const REG_POS_HI: usize = 437; // 1
const REG_CUR_VAL: usize = 438; // 4 (438..442)
const REG_BLK_SUBSIDY: usize = 442; // 4 (442..446)

// --- 6. Persistent Epoch & Block State (65 cols: 446..511) ---
const REG_BLK_IDX: usize = 446; // 1
const REG_CUR_HEIGHT: usize = 447; // 4 (447..451)
const ACC_ZK_ROOT: usize = 451; // 8 (451..459)
const ACC_NEXT_IDX: usize = 459; // 4 (459..463)
const ACC_IO_COMMIT: usize = 463; // 8 (463..471)
const ACC_TX_IN: usize = 471; // 4 (471..475)
const ACC_TX_OUT: usize = 475; // 4 (475..479)
const ACC_BLK_CB: usize = 479; // 4 (479..483)
const ACC_BLK_FEES: usize = 483; // 4 (483..487)
const ACC_EP_CB: usize = 487; // 4 (487..491)
const ACC_EP_FEES: usize = 491; // 4 (491..495)
const ACC_EP_PEGIN: usize = 495; // 4 (495..499)
const ACC_EP_PEGOUT: usize = 499; // 4 (499..503)
const ACC_EP_TX_IN: usize = 503; // 4 (503..507)
const ACC_EP_TX_OUT: usize = 507; // 4 (507..511)

const PERSISTENT_START: usize = REG_BLK_IDX;
pub const NUM_EPOCH_ZK_COLS: usize = 511;

// --- Public Values Layout (373 BabyBear elements) ---
const PI_START_HEIGHT: usize = 0; // 4
const PI_END_HEIGHT_PLUS_1: usize = 4; // 4
const PI_NUM_BLOCKS: usize = 8; // 1
const PI_LAST_L1_ANCHOR: usize = 9; // 4
// 13..29: first_prev_block_hash (bound via Fiat-Shamir Challenger)
const PI_LAST_BLOCK_HASH: usize = 29; // 16
const PI_LAST_UTREEXO_ROOT: usize = 45; // 16
const PI_PREV_ZK_ROOT: usize = 61; // 8
const PI_PREV_NEXT_IDX: usize = 69; // 4
const PI_NEW_ZK_ROOT: usize = 73; // 8
const PI_NEW_NEXT_IDX: usize = 81; // 4
const PI_TOTAL_CB: usize = 85; // 4
const PI_TOTAL_FEES: usize = 89; // 4
const PI_TOTAL_PEGIN: usize = 93; // 4
const PI_TOTAL_PEGOUT: usize = 97; // 4
const PI_TOTAL_TX_IN: usize = 101; // 4
const PI_TOTAL_TX_OUT: usize = 105; // 4
const PI_TX_IO_COMMIT: usize = 109; // 8
const PI_BLOCK_SUBSIDIES: usize = 117; // 64 * 4 = 256
pub const NUM_EPOCH_PUBLIC_VALUES: usize = PI_BLOCK_SUBSIDIES + MAX_ZK_EPOCH_BLOCKS * 4; // 373

static ZERO_POSEIDON2_ROW: OnceLock<[Val; NUM_P2_COLS]> = OnceLock::new();

/// Populates columns `0..298` for one `Poseidon2BabyBear<16>` permutation on `input` (100% safe Rust).
pub fn populate_poseidon2_16_cols(row: &mut [Val], input: &[Val; P2_WIDTH]) -> [Val; P2_WIDTH] {
    row[P2_IN..P2_IN + P2_WIDTH].copy_from_slice(input);
    let mut state = *input;
    GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);

    for (r, rc_round) in BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.iter().enumerate() {
        let base = P2_INIT_FULL + r * 32;
        for i in 0..P2_WIDTH {
            state[i] += rc_round[i];
            let x3 = state[i].cube();
            row[base + i] = x3;
            state[i] = x3.square() * state[i];
        }
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        row[base + 16..base + 32].copy_from_slice(&state);
    }

    for (r, &rc) in BABYBEAR_POSEIDON2_RC_16_INTERNAL.iter().enumerate() {
        let base = P2_PARTIAL + r * 2;
        state[0] += rc;
        let x3 = state[0].cube();
        let x7 = x3.square() * state[0];
        row[base] = x3;
        row[base + 1] = x7;
        state[0] = x7;
        GenericPoseidon2LinearLayersBabyBear::internal_linear_layer(&mut state);
    }

    for (r, rc_round) in BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.iter().enumerate() {
        let base = P2_FINAL_FULL + r * 32;
        for i in 0..P2_WIDTH {
            state[i] += rc_round[i];
            let x3 = state[i].cube();
            row[base + i] = x3;
            state[i] = x3.square() * state[i];
        }
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        row[base + 16..base + 32].copy_from_slice(&state);
    }

    state
}

fn default_zero_p2_cols() -> &'static [Val; NUM_P2_COLS] {
    ZERO_POSEIDON2_ROW.get_or_init(|| {
        let mut cols = [Val::ZERO; NUM_P2_COLS];
        let _ = populate_poseidon2_16_cols(&mut cols, &[Val::ZERO; P2_WIDTH]);
        cols
    })
}

/// Evaluates the unconditional `Poseidon2BabyBear<16>` degree-3 constraints on `local[0..298]`.
fn eval_poseidon2_16_air<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var]) {
    let mut state: [AB::Expr; P2_WIDTH] = core::array::from_fn(|i| local[P2_IN + i].into());
    GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);

    for (r, rc_round) in BABYBEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL.iter().enumerate() {
        let base = P2_INIT_FULL + r * 32;
        for i in 0..P2_WIDTH {
            let x = state[i].clone() + rc_round[i];
            let sbox_x3: AB::Expr = local[base + i].into();
            builder.assert_eq(sbox_x3.clone(), x.clone().cube());
            state[i] = sbox_x3.square() * x;
        }
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        for i in 0..P2_WIDTH {
            let post_var = local[base + 16 + i];
            builder.assert_eq(state[i].clone(), post_var);
            state[i] = post_var.into();
        }
    }

    for (r, &rc) in BABYBEAR_POSEIDON2_RC_16_INTERNAL.iter().enumerate() {
        let base = P2_PARTIAL + r * 2;
        let x = state[0].clone() + rc;
        let sbox_x3: AB::Expr = local[base].into();
        let post_sbox = local[base + 1];
        builder.assert_eq(sbox_x3.clone(), x.clone().cube());
        builder.assert_eq(sbox_x3.square() * x, post_sbox);
        state[0] = post_sbox.into();
        GenericPoseidon2LinearLayersBabyBear::internal_linear_layer(&mut state);
    }

    for (r, rc_round) in BABYBEAR_POSEIDON2_RC_16_EXTERNAL_FINAL.iter().enumerate() {
        let base = P2_FINAL_FULL + r * 32;
        for i in 0..P2_WIDTH {
            let x = state[i].clone() + rc_round[i];
            let sbox_x3: AB::Expr = local[base + i].into();
            builder.assert_eq(sbox_x3.clone(), x.clone().cube());
            state[i] = sbox_x3.square() * x;
        }
        GenericPoseidon2LinearLayersBabyBear::external_linear_layer(&mut state);
        for i in 0..P2_WIDTH {
            let post_var = local[base + 16 + i];
            builder.assert_eq(state[i].clone(), post_var);
            state[i] = post_var.into();
        }
    }
}

/// Marco 4B Unified Plonky3 AIR proving in-circuit depth-32 Poseidon2 Merkle inclusion/insertion/tombstoning,
/// stateless `tx_io_commitment` equivalence, 64-bit value conservation, and multi-block epoch transitions.
#[derive(Clone, Copy, Debug, Default)]
pub struct QtreexoEpochStateAir;

impl<F> BaseAir<F> for QtreexoEpochStateAir {
    fn width(&self) -> usize {
        NUM_EPOCH_ZK_COLS
    }

    fn num_public_values(&self) -> usize {
        NUM_EPOCH_PUBLIC_VALUES
    }
}

fn limbs4_from_bits<AB: AirBuilder>(row: &[AB::Var], start: usize) -> [AB::Expr; 4] {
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

fn limbs4_vars<AB: AirBuilder>(vars: &[AB::Var], start: usize) -> [AB::Expr; 4] {
    core::array::from_fn(|k| vars[start + k].into())
}

fn limbs8_vars<AB: AirBuilder>(vars: &[AB::Var], start: usize) -> [AB::Expr; 8] {
    core::array::from_fn(|k| vars[start + k].into())
}

fn limbs4_pub<AB: AirBuilder>(pis: &[AB::PublicVar], start: usize) -> [AB::Expr; 4] {
    core::array::from_fn(|k| pis[start + k].into())
}

fn limbs8_pub<AB: AirBuilder>(pis: &[AB::PublicVar], start: usize) -> [AB::Expr; 8] {
    core::array::from_fn(|k| pis[start + k].into())
}

fn limbs16_pub<AB: AirBuilder>(pis: &[AB::PublicVar], start: usize) -> [AB::Expr; 16] {
    core::array::from_fn(|k| pis[start + k].into())
}

fn assert_eq_n<AB: AirBuilder, const N: usize>(
    builder: &mut AB,
    lhs: [AB::Expr; N],
    rhs: [AB::Expr; N],
) {
    for (l, r) in lhs.into_iter().zip(rhs) {
        builder.assert_eq(l, r);
    }
}

fn assert_zero_n<AB: AirBuilder, const N: usize>(builder: &mut AB, arr: [AB::Expr; N]) {
    for x in arr {
        builder.assert_zero(x);
    }
}

fn assert_add_64_plus_c<AB: AirBuilder>(
    builder: &mut AB,
    x: [AB::Expr; 4],
    y: [AB::Expr; 4],
    extra_c0: AB::Expr,
    sum: [AB::Expr; 4],
    carries: [AB::Expr; 3],
) {
    let base = AB::Expr::from_u32(65536);
    builder.assert_eq(
        x[0].clone() + y[0].clone() + extra_c0,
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

fn assert_persistent_unchanged_except<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    skip_ranges: &[(usize, usize)],
) {
    for col in PERSISTENT_START..NUM_EPOCH_ZK_COLS {
        if skip_ranges
            .iter()
            .any(|&(start, len)| col >= start && col < start + len)
        {
            continue;
        }
        builder.assert_eq(next[col], local[col]);
    }
}

fn assert_grammar_unchanged<AB: AirBuilder>(builder: &mut AB, local: &[AB::Var], next: &[AB::Var]) {
    builder.assert_eq(next[COL_PAST_CB], local[COL_PAST_CB]);
    builder.assert_eq(next[COL_IN_STD_TX], local[COL_IN_STD_TX]);
    builder.assert_eq(next[COL_SEEN_TX_OUT], local[COL_SEEN_TX_OUT]);
}

fn utxo_tag_constants<AB: AirBuilder<F = Val>>() -> [AB::Expr; 6] {
    let tag = b"QTRX_UTXO_V1";
    core::array::from_fn(|i| {
        AB::Expr::from_u32(u16::from_le_bytes([tag[i * 2], tag[i * 2 + 1]]) as u32)
    })
}

impl<AB: AirBuilder<F = Val>> Air<AB> for QtreexoEpochStateAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();

        let pis = builder.public_values();
        let pub_start_height = limbs4_pub::<AB>(pis, PI_START_HEIGHT);
        let pub_end_height_plus_1 = limbs4_pub::<AB>(pis, PI_END_HEIGHT_PLUS_1);
        let pub_num_blocks: AB::Expr = pis[PI_NUM_BLOCKS].into();
        let pub_last_l1_anchor = limbs4_pub::<AB>(pis, PI_LAST_L1_ANCHOR);
        let pub_last_blk_hash = limbs16_pub::<AB>(pis, PI_LAST_BLOCK_HASH);
        let pub_last_utreexo = limbs16_pub::<AB>(pis, PI_LAST_UTREEXO_ROOT);
        let pub_prev_zk_root = limbs8_pub::<AB>(pis, PI_PREV_ZK_ROOT);
        let pub_prev_next_idx = limbs4_pub::<AB>(pis, PI_PREV_NEXT_IDX);
        let pub_new_zk_root = limbs8_pub::<AB>(pis, PI_NEW_ZK_ROOT);
        let pub_new_next_idx = limbs4_pub::<AB>(pis, PI_NEW_NEXT_IDX);
        let pub_total_cb = limbs4_pub::<AB>(pis, PI_TOTAL_CB);
        let pub_total_fees = limbs4_pub::<AB>(pis, PI_TOTAL_FEES);
        let pub_total_pegin = limbs4_pub::<AB>(pis, PI_TOTAL_PEGIN);
        let pub_total_pegout = limbs4_pub::<AB>(pis, PI_TOTAL_PEGOUT);
        let pub_total_tx_in = limbs4_pub::<AB>(pis, PI_TOTAL_TX_IN);
        let pub_total_tx_out = limbs4_pub::<AB>(pis, PI_TOTAL_TX_OUT);
        let pub_tx_io_commit = limbs8_pub::<AB>(pis, PI_TX_IO_COMMIT);
        let pub_subsidies: [[AB::Expr; 4]; MAX_ZK_EPOCH_BLOCKS] =
            core::array::from_fn(|b| limbs4_pub::<AB>(pis, PI_BLOCK_SUBSIDIES + b * 4));

        let tombstone = spent_tombstone_leaf();

        // 1. Unconditional degree-3 Poseidon2BabyBear<16> permutation gadget on every row.
        eval_poseidon2_16_air(builder, local);

        // 2. Booleanity for bit register, carries, selectors, and control flags.
        for &v in &local[COL_BITS_64..COL_CARRIES + 3] {
            builder.assert_bool(v);
        }
        let mut sel_sum = AB::Expr::ZERO;
        for &v in &local[FIRST_ROW_SEL..FIRST_ROW_SEL + NUM_ROW_SELECTORS] {
            builder.assert_bool(v);
            sel_sum += v.into();
        }
        builder.assert_one(sel_sum);

        for &v in &local[MODE_CB..=COL_IS_FINAL_BLOCK] {
            builder.assert_bool(v);
        }

        // UTXO mode flags sum to 1 iff on a UTXO row (SEL_SPONGE_0..=SEL_UTXO_IO_2).
        let mut utxo_sel_sum = AB::Expr::ZERO;
        for &v in &local[SEL_SPONGE_0..=SEL_UTXO_IO_2] {
            utxo_sel_sum += v.into();
        }
        let mode_sum: AB::Expr = local[MODE_CB].into()
            + local[MODE_PEGIN].into()
            + local[MODE_TX_IN].into()
            + local[MODE_TX_OUT].into();
        builder.assert_eq(mode_sum, utxo_sel_sum);

        // Unconditional degree-2 helper product: STEP_DELTA = DIR_BIT * REG_POW2.
        builder.assert_eq(
            local[COL_STEP_DELTA],
            local[COL_DIR_BIT].into() * local[REG_POW2].into(),
        );

        let bits_limbs = limbs4_from_bits::<AB>(local, COL_BITS_64);
        let carries: [AB::Expr; 3] = core::array::from_fn(|k| local[COL_CARRIES + k].into());
        let p2_in8_lo = limbs8_vars::<AB>(local, P2_IN);
        let p2_in8_hi = limbs8_vars::<AB>(local, P2_IN + 8);
        let p2_out8_lo = limbs8_vars::<AB>(local, P2_OUT);
        let p2_out8_hi = limbs8_vars::<AB>(local, P2_OUT + 8);

        // 3. First row boundary constraints.
        {
            let mut wf = builder.when_first_row();
            wf.assert_zero(local[REG_BLK_IDX]);
            assert_eq_n(
                &mut wf,
                limbs4_vars::<AB>(local, REG_CUR_HEIGHT),
                pub_start_height,
            );
            assert_eq_n(
                &mut wf,
                limbs8_vars::<AB>(local, ACC_ZK_ROOT),
                pub_prev_zk_root,
            );
            assert_eq_n(
                &mut wf,
                limbs4_vars::<AB>(local, ACC_NEXT_IDX),
                pub_prev_next_idx,
            );
            assert_zero_n(&mut wf, limbs8_vars::<AB>(local, ACC_IO_COMMIT));
            for off in (ACC_TX_IN..NUM_EPOCH_ZK_COLS).step_by(4) {
                assert_zero_n(&mut wf, limbs4_vars::<AB>(local, off));
            }
            wf.assert_zero(local[COL_PAST_CB]);
            wf.assert_zero(local[COL_IN_STD_TX]);
            wf.assert_zero(local[COL_SEEN_TX_OUT]);
            wf.assert_one(local[SEL_SPONGE_0].into() + local[SEL_BLK_END_0].into());
        }

        // 4. Deterministic state-machine transition constraints (all degree <= 3).
        {
            let mut wt = builder.when_transition();

            // UTXO mode flags stay constant across the 72-row UTXO pipeline (SEL_SPONGE_0..SEL_UTXO_IO_1).
            let mut utxo_non_term = AB::Expr::ZERO;
            for &v in &local[SEL_SPONGE_0..=SEL_UTXO_IO_1] {
                utxo_non_term += v.into();
            }
            {
                let mut b = wt.when(utxo_non_term);
                for m in MODE_CB..=MODE_TX_OUT {
                    b.assert_eq(next[m], local[m]);
                }
            }

            // 4a. Leaf Sponge rows 0..5
            {
                let mut b = wt.when(local[SEL_SPONGE_0]);
                b.assert_one(next[SEL_SPONGE_1]);
                // Grammar checks at UTXO instruction entry:
                b.assert_zero(local[MODE_CB].into() * local[COL_IN_STD_TX].into());
                b.assert_zero(local[MODE_CB].into() * local[COL_PAST_CB].into());
                b.assert_zero(local[MODE_PEGIN].into() * local[COL_IN_STD_TX].into());
                b.assert_zero(local[MODE_TX_IN].into() * local[COL_SEEN_TX_OUT].into());
                b.assert_zero(
                    local[MODE_TX_OUT].into() * (AB::Expr::ONE - local[COL_IN_STD_TX].into()),
                );
                // Domain tag "QTRX_UTXO_V1" + fresh sponge capacity = 0:
                let tag6 = utxo_tag_constants::<AB>();
                for (i, t) in tag6.into_iter().enumerate() {
                    b.assert_eq(local[P2_IN + i], t);
                }
                assert_zero_n(&mut b, p2_in8_hi.clone());
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, P2_IN + 8),
                    p2_out8_hi.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }

            for (cur_sel, nxt_sel) in [
                (SEL_SPONGE_1, SEL_SPONGE_2),
                (SEL_SPONGE_2, SEL_SPONGE_3),
                (SEL_SPONGE_3, SEL_SPONGE_4),
                (SEL_SPONGE_4, SEL_SPONGE_5),
            ] {
                let mut b = wt.when(local[cur_sel]);
                b.assert_one(next[nxt_sel]);
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, P2_IN + 8),
                    p2_out8_hi.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }

            {
                let mut b = wt.when(local[SEL_SPONGE_5]);
                b.assert_one(next[SEL_MERKLE_OLD]);
                // Bind chunk 5 [value(4), height(4)]:
                // value limbs must match 64-bit boolean decomposition COL_BITS_64!
                for k in 0..4 {
                    b.assert_eq(local[P2_IN + k], bits_limbs[k].clone());
                    b.assert_eq(next[REG_CUR_VAL + k], bits_limbs[k].clone());
                }
                // For created UTXOs (1 - MODE_TX_IN == 1), entry.height must equal cur_block_height!
                let is_create = AB::Expr::ONE - local[MODE_TX_IN].into();
                for k in 0..4 {
                    b.assert_zero(
                        is_create.clone()
                            * (local[P2_IN + 4 + k].into() - local[REG_CUR_HEIGHT + k].into()),
                    );
                }
                // Save leaf_hash = P2_OUT[0..8] into REG_HASH_BUF and initialize Merkle level 0:
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                for i in 0..8 {
                    let old_init = local[MODE_TX_IN].into() * p2_out8_lo[i].clone();
                    let new_init = local[MODE_TX_IN].into() * AB::Expr::from_u32(tombstone[i])
                        + is_create.clone() * p2_out8_lo[i].clone();
                    b.assert_eq(next[REG_OLD_NODE + i], old_init);
                    b.assert_eq(next[REG_NEW_NODE + i], new_init);
                }
                b.assert_zero(next[REG_LEVEL]);
                b.assert_zero(next[COL_IS_HI_HALF]);
                b.assert_one(next[REG_POW2]);
                b.assert_zero(next[REG_POS_LO]);
                b.assert_zero(next[REG_POS_HI]);
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }

            // 4b. Merkle walk: 32 pairs (SEL_MERKLE_OLD -> SEL_MERKLE_NEW_{MID|15|LAST})
            {
                let mut b = wt.when(local[SEL_MERKLE_OLD]);
                b.assert_one(
                    next[SEL_MERKLE_NEW_MID].into()
                        + next[SEL_MERKLE_NEW_15].into()
                        + next[SEL_MERKLE_NEW_LAST].into(),
                );
                let dir: AB::Expr = local[COL_DIR_BIT].into();
                for i in 0..8 {
                    let node: AB::Expr = local[REG_OLD_NODE + i].into();
                    let sib: AB::Expr = local[REG_SIBLING + i].into();
                    let left = node.clone() + dir.clone() * (sib.clone() - node.clone());
                    let right = sib.clone() + dir.clone() * (node - sib);
                    b.assert_eq(local[P2_IN + i], left);
                    b.assert_eq(local[P2_IN + 8 + i], right);
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_OLD_NODE),
                    p2_out8_lo.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_NEW_NODE),
                    limbs8_vars::<AB>(local, REG_NEW_NODE),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_SIBLING),
                    limbs8_vars::<AB>(local, REG_SIBLING),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                );
                b.assert_eq(next[COL_DIR_BIT], local[COL_DIR_BIT]);
                b.assert_eq(next[REG_LEVEL], local[REG_LEVEL]);
                b.assert_eq(next[COL_IS_HI_HALF], local[COL_IS_HI_HALF]);
                b.assert_eq(next[REG_POW2], local[REG_POW2]);

                let is_hi: AB::Expr = local[COL_IS_HI_HALF].into();
                let is_lo = AB::Expr::ONE - is_hi.clone();
                let delta: AB::Expr = local[COL_STEP_DELTA].into();
                b.assert_eq(
                    next[REG_POS_LO],
                    local[REG_POS_LO].into() + is_lo * delta.clone(),
                );
                b.assert_eq(next[REG_POS_HI], local[REG_POS_HI].into() + is_hi * delta);
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }

            // Shared new-branch Poseidon2 input check across all 3 SEL_MERKLE_NEW_* variants:
            let merkle_new_any: AB::Expr = local[SEL_MERKLE_NEW_MID].into()
                + local[SEL_MERKLE_NEW_15].into()
                + local[SEL_MERKLE_NEW_LAST].into();
            {
                let mut b = wt.when(merkle_new_any);
                let dir: AB::Expr = local[COL_DIR_BIT].into();
                for i in 0..8 {
                    let node: AB::Expr = local[REG_NEW_NODE + i].into();
                    let sib: AB::Expr = local[REG_SIBLING + i].into();
                    let left = node.clone() + dir.clone() * (sib.clone() - node.clone());
                    let right = sib.clone() + dir.clone() * (node - sib);
                    b.assert_eq(local[P2_IN + i], left);
                    b.assert_eq(local[P2_IN + 8 + i], right);
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                );
                assert_grammar_unchanged(&mut b, local, next);
            }

            {
                let mut b = wt.when(local[SEL_MERKLE_NEW_MID]);
                b.assert_one(next[SEL_MERKLE_OLD]);
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_OLD_NODE),
                    limbs8_vars::<AB>(local, REG_OLD_NODE),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_NEW_NODE),
                    p2_out8_lo.clone(),
                );
                b.assert_eq(next[REG_LEVEL], local[REG_LEVEL].into() + AB::Expr::ONE);
                b.assert_eq(next[COL_IS_HI_HALF], local[COL_IS_HI_HALF]);
                b.assert_eq(next[REG_POW2], local[REG_POW2].into().double());
                b.assert_eq(next[REG_POS_LO], local[REG_POS_LO]);
                b.assert_eq(next[REG_POS_HI], local[REG_POS_HI]);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }

            {
                let mut b = wt.when(local[SEL_MERKLE_NEW_15]);
                b.assert_one(next[SEL_MERKLE_OLD]);
                b.assert_zero(local[COL_IS_HI_HALF]);
                b.assert_eq(local[REG_LEVEL], AB::Expr::from_u32(15));
                b.assert_eq(local[REG_POW2], AB::Expr::from_u32(32768));
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_OLD_NODE),
                    limbs8_vars::<AB>(local, REG_OLD_NODE),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_NEW_NODE),
                    p2_out8_lo.clone(),
                );
                b.assert_eq(next[REG_LEVEL], AB::Expr::from_u32(16));
                b.assert_one(next[COL_IS_HI_HALF]);
                b.assert_one(next[REG_POW2]);
                b.assert_eq(next[REG_POS_LO], local[REG_POS_LO]);
                b.assert_eq(next[REG_POS_HI], local[REG_POS_HI]);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }

            {
                let mut b = wt.when(local[SEL_MERKLE_NEW_LAST]);
                b.assert_one(next[SEL_UTXO_IO_1]);
                b.assert_one(local[COL_IS_HI_HALF]);
                b.assert_eq(local[REG_LEVEL], AB::Expr::from_u32(31));
                b.assert_eq(local[REG_POW2], AB::Expr::from_u32(32768));
                // Verify old_root == acc_zk_root and transition acc_zk_root := new_root!
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(local, REG_OLD_NODE),
                    limbs8_vars::<AB>(local, ACC_ZK_ROOT),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, ACC_ZK_ROOT),
                    p2_out8_lo.clone(),
                );

                // Verify leaf position:
                // - Creation (is_create == 1): pos == cur_next_idx, next.acc_next_idx = cur_next_idx + 1 (via COL_BITS_64)
                // - Spend (is_spend == 1): pos + bits_64 + 1 == cur_next_idx (proves 0 <= pos < cur_next_idx), next.acc_next_idx = cur_next_idx
                let is_spend: AB::Expr = local[MODE_TX_IN].into();
                let is_create = AB::Expr::ONE - is_spend.clone();
                let cur_idx = limbs4_vars::<AB>(local, ACC_NEXT_IDX);
                b.assert_zero(local[ACC_NEXT_IDX + 2]);
                b.assert_zero(local[ACC_NEXT_IDX + 3]);

                b.assert_zero(is_create.clone() * (local[REG_POS_LO].into() - cur_idx[0].clone()));
                b.assert_zero(is_create.clone() * (local[REG_POS_HI].into() - cur_idx[1].clone()));

                let add_lhs: [AB::Expr; 4] = [
                    is_create.clone() * cur_idx[0].clone()
                        + is_spend.clone() * local[REG_POS_LO].into(),
                    is_create.clone() * cur_idx[1].clone()
                        + is_spend.clone() * local[REG_POS_HI].into(),
                    AB::Expr::ZERO,
                    AB::Expr::ZERO,
                ];
                let add_rhs: [AB::Expr; 4] =
                    core::array::from_fn(|k| is_spend.clone() * bits_limbs[k].clone());
                let add_sum: [AB::Expr; 4] = core::array::from_fn(|k| {
                    is_create.clone() * bits_limbs[k].clone()
                        + is_spend.clone() * cur_idx[k].clone()
                });
                assert_add_64_plus_c(
                    &mut b,
                    add_lhs,
                    add_rhs,
                    AB::Expr::ONE,
                    add_sum,
                    carries.clone(),
                );
                for k in 0..4 {
                    let nxt_idx = is_create.clone() * bits_limbs[k].clone()
                        + is_spend.clone() * cur_idx[k].clone();
                    b.assert_eq(next[ACC_NEXT_IDX + k], nxt_idx);
                }

                assert_persistent_unchanged_except(
                    &mut b,
                    local,
                    next,
                    &[(ACC_ZK_ROOT, 8), (ACC_NEXT_IDX, 4)],
                );
            }

            // 4c. UTXO IO Folding + 64-bit Block/Epoch Accumulator Additions
            {
                let mut b = wt.when(local[SEL_UTXO_IO_1]);
                b.assert_one(next[SEL_UTXO_IO_2]);
                // P2_IN = [ACC_IO_COMMIT, [op_tag, cur_height[0..4], 0, 0, 0]]
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, ACC_IO_COMMIT),
                );
                let op_tag: AB::Expr = local[MODE_CB].into()
                    + AB::Expr::TWO * local[MODE_PEGIN].into()
                    + AB::Expr::from_u32(3) * local[MODE_TX_IN].into()
                    + AB::Expr::from_u32(4) * local[MODE_TX_OUT].into();
                b.assert_eq(local[P2_IN + 8], op_tag);
                for k in 0..4 {
                    b.assert_eq(local[P2_IN + 9 + k], local[REG_CUR_HEIGHT + k]);
                }
                b.assert_zero(local[P2_IN + 13]);
                b.assert_zero(local[P2_IN + 14]);
                b.assert_zero(local[P2_IN + 15]);
                // Store mid IO hash in next.REG_OLD_NODE, keep leaf_hash in REG_HASH_BUF & value in REG_CUR_VAL:
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_OLD_NODE),
                    p2_out8_lo.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                );

                // 64-bit Addition #1: Block/Tx accumulator (CB -> ACC_BLK_CB, TX_IN -> ACC_TX_IN, TX_OUT -> ACC_TX_OUT)
                let base_acc: [AB::Expr; 4] = core::array::from_fn(|k| {
                    local[MODE_CB].into() * local[ACC_BLK_CB + k].into()
                        + local[MODE_TX_IN].into() * local[ACC_TX_IN + k].into()
                        + local[MODE_TX_OUT].into() * local[ACC_TX_OUT + k].into()
                });
                let non_pegin = AB::Expr::ONE - local[MODE_PEGIN].into();
                let rhs_val: [AB::Expr; 4] =
                    core::array::from_fn(|k| non_pegin.clone() * local[REG_CUR_VAL + k].into());
                assert_add_64_plus_c(
                    &mut b,
                    base_acc,
                    rhs_val,
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                for k in 0..4 {
                    b.assert_eq(
                        next[ACC_BLK_CB + k].into() - local[ACC_BLK_CB + k].into(),
                        local[MODE_CB].into()
                            * (bits_limbs[k].clone() - local[ACC_BLK_CB + k].into()),
                    );
                    b.assert_eq(
                        next[ACC_TX_IN + k].into() - local[ACC_TX_IN + k].into(),
                        local[MODE_TX_IN].into()
                            * (bits_limbs[k].clone() - local[ACC_TX_IN + k].into()),
                    );
                    b.assert_eq(
                        next[ACC_TX_OUT + k].into() - local[ACC_TX_OUT + k].into(),
                        local[MODE_TX_OUT].into()
                            * (bits_limbs[k].clone() - local[ACC_TX_OUT + k].into()),
                    );
                }
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(
                    &mut b,
                    local,
                    next,
                    &[(ACC_BLK_CB, 4), (ACC_TX_IN, 4), (ACC_TX_OUT, 4)],
                );
            }

            {
                let mut b = wt.when(local[SEL_UTXO_IO_2]);
                b.assert_one(
                    next[SEL_SPONGE_0].into()
                        + next[SEL_PEGOUT_0].into()
                        + next[SEL_TX_FEE_1].into()
                        + next[SEL_BLK_END_0].into(),
                );
                // P2_IN = [REG_OLD_NODE (mid IO), REG_HASH_BUF (leaf_hash)] -> next.ACC_IO_COMMIT
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, REG_OLD_NODE),
                );
                assert_eq_n(
                    &mut b,
                    p2_in8_hi.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, ACC_IO_COMMIT),
                    p2_out8_lo.clone(),
                );

                // 64-bit Addition #2: Epoch totals (ACC_EP_CB, ACC_EP_PEGIN, ACC_EP_TX_IN, ACC_EP_TX_OUT)
                let ep_base: [AB::Expr; 4] = core::array::from_fn(|k| {
                    local[MODE_CB].into() * local[ACC_EP_CB + k].into()
                        + local[MODE_PEGIN].into() * local[ACC_EP_PEGIN + k].into()
                        + local[MODE_TX_IN].into() * local[ACC_EP_TX_IN + k].into()
                        + local[MODE_TX_OUT].into() * local[ACC_EP_TX_OUT + k].into()
                });
                assert_add_64_plus_c(
                    &mut b,
                    ep_base,
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                for (m_col, acc_col) in [
                    (MODE_CB, ACC_EP_CB),
                    (MODE_PEGIN, ACC_EP_PEGIN),
                    (MODE_TX_IN, ACC_EP_TX_IN),
                    (MODE_TX_OUT, ACC_EP_TX_OUT),
                ] {
                    for k in 0..4 {
                        b.assert_eq(
                            next[acc_col + k].into() - local[acc_col + k].into(),
                            local[m_col].into()
                                * (bits_limbs[k].clone() - local[acc_col + k].into()),
                        );
                    }
                }

                // Update grammar flags after completing this UTXO touch:
                b.assert_eq(next[COL_PAST_CB], AB::Expr::ONE - local[MODE_CB].into());
                b.assert_eq(
                    next[COL_IN_STD_TX],
                    local[MODE_TX_IN].into() + local[MODE_TX_OUT].into(),
                );
                b.assert_eq(next[COL_SEEN_TX_OUT], local[MODE_TX_OUT]);

                assert_persistent_unchanged_except(
                    &mut b,
                    local,
                    next,
                    &[
                        (ACC_IO_COMMIT, 8),
                        (ACC_EP_CB, 4),
                        (ACC_EP_PEGIN, 4),
                        (ACC_EP_TX_IN, 4),
                        (ACC_EP_TX_OUT, 4),
                    ],
                );
            }

            // 4d. PegOut (4 rows: SEL_PEGOUT_0..3)
            {
                let mut b = wt.when(local[SEL_PEGOUT_0]);
                b.assert_one(next[SEL_PEGOUT_1]);
                b.assert_one(local[COL_IN_STD_TX]);
                // P2_IN = [[5, cur_h[0..4], 0, 0, 0], [val_limbs[0..4], 0, 0, 0]]
                b.assert_eq(local[P2_IN], AB::Expr::from_u32(IO_TAG_PEGOUT));
                for k in 0..4 {
                    b.assert_eq(local[P2_IN + 1 + k], local[REG_CUR_HEIGHT + k]);
                    b.assert_eq(local[P2_IN + 8 + k], bits_limbs[k].clone());
                    b.assert_eq(next[REG_CUR_VAL + k], bits_limbs[k].clone());
                }
                for z in [5, 6, 7, 12, 13, 14, 15] {
                    b.assert_zero(local[P2_IN + z]);
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }
            {
                let mut b = wt.when(local[SEL_PEGOUT_1]);
                b.assert_one(next[SEL_PEGOUT_2]);
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                );
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, ACC_TX_OUT),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, ACC_TX_OUT),
                    bits_limbs.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[(ACC_TX_OUT, 4)]);
            }
            {
                let mut b = wt.when(local[SEL_PEGOUT_2]);
                b.assert_one(next[SEL_PEGOUT_3]);
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                );
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, ACC_EP_PEGOUT),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, ACC_EP_PEGOUT),
                    bits_limbs.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[(ACC_EP_PEGOUT, 4)]);
            }
            {
                let mut b = wt.when(local[SEL_PEGOUT_3]);
                b.assert_one(
                    next[SEL_PEGOUT_0].into()
                        + next[SEL_SPONGE_0].into()
                        + next[SEL_TX_FEE_1].into(),
                );
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, ACC_IO_COMMIT),
                );
                assert_eq_n(
                    &mut b,
                    p2_in8_hi.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, ACC_IO_COMMIT),
                    p2_out8_lo.clone(),
                );
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, ACC_EP_TX_OUT),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, ACC_EP_TX_OUT),
                    bits_limbs.clone(),
                );
                b.assert_one(next[COL_PAST_CB]);
                b.assert_one(next[COL_IN_STD_TX]);
                b.assert_one(next[COL_SEEN_TX_OUT]);
                assert_persistent_unchanged_except(
                    &mut b,
                    local,
                    next,
                    &[(ACC_IO_COMMIT, 8), (ACC_EP_TX_OUT, 4)],
                );
            }

            // 4e. TxFee (3 rows: SEL_TX_FEE_1..3)
            {
                let mut b = wt.when(local[SEL_TX_FEE_1]);
                b.assert_one(next[SEL_TX_FEE_2]);
                b.assert_one(local[COL_IN_STD_TX]);
                b.assert_one(local[COL_SEEN_TX_OUT]);
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, ACC_TX_OUT),
                    bits_limbs.clone(),
                    AB::Expr::ZERO,
                    limbs4_vars::<AB>(local, ACC_TX_IN),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    bits_limbs.clone(),
                );
                assert_zero_n(&mut b, limbs4_vars::<AB>(next, ACC_TX_IN));
                assert_zero_n(&mut b, limbs4_vars::<AB>(next, ACC_TX_OUT));
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(
                    &mut b,
                    local,
                    next,
                    &[(ACC_TX_IN, 4), (ACC_TX_OUT, 4)],
                );
            }
            {
                let mut b = wt.when(local[SEL_TX_FEE_2]);
                b.assert_one(next[SEL_TX_FEE_3]);
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                );
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, ACC_BLK_FEES),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, ACC_BLK_FEES),
                    bits_limbs.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[(ACC_BLK_FEES, 4)]);
            }
            {
                let mut b = wt.when(local[SEL_TX_FEE_3]);
                b.assert_one(next[SEL_SPONGE_0].into() + next[SEL_BLK_END_0].into());
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, ACC_EP_FEES),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, ACC_EP_FEES),
                    bits_limbs.clone(),
                );
                b.assert_one(next[COL_PAST_CB]);
                b.assert_zero(next[COL_IN_STD_TX]);
                b.assert_zero(next[COL_SEEN_TX_OUT]);
                assert_persistent_unchanged_except(&mut b, local, next, &[(ACC_EP_FEES, 4)]);
            }

            // 4f. BlockEnd (6 rows: SEL_BLK_END_0..5)
            {
                let mut b = wt.when(local[SEL_BLK_END_0]);
                b.assert_one(next[SEL_BLK_END_1]);
                b.assert_zero(local[COL_IN_STD_TX]);
                b.assert_zero(local[COL_SEEN_TX_OUT]);
                assert_zero_n(&mut b, limbs4_vars::<AB>(local, ACC_TX_IN));
                assert_zero_n(&mut b, limbs4_vars::<AB>(local, ACC_TX_OUT));
                b.assert_eq(next[COL_IS_FINAL_BLOCK], local[COL_IS_FINAL_BLOCK]);

                // Reuse COL_BITS_64 as one-hot selector for REG_BLK_IDX -> loads exact block_subsidy(cur_height)!
                let mut onehot_sum = AB::Expr::ZERO;
                let mut onehot_idx = AB::Expr::ZERO;
                let mut selected_subsidy: [AB::Expr; 4] = core::array::from_fn(|_| AB::Expr::ZERO);
                for slot in 0..MAX_ZK_EPOCH_BLOCKS {
                    let bit: AB::Expr = local[COL_BITS_64 + slot].into();
                    onehot_sum += bit.clone();
                    onehot_idx += bit.clone() * AB::Expr::from_u32(slot as u32);
                    for k in 0..4 {
                        selected_subsidy[k] += bit.clone() * pub_subsidies[slot][k].clone();
                    }
                }
                b.assert_one(onehot_sum);
                b.assert_eq(onehot_idx, local[REG_BLK_IDX]);
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_BLK_SUBSIDY),
                    selected_subsidy,
                );

                // P2_IN = [[6, cur_h[0..4], 0, 0, 0], [l1_anchor_h[0..4], 0, 0, 0]]
                b.assert_eq(local[P2_IN], AB::Expr::from_u32(IO_TAG_BLOCK_END));
                for k in 0..4 {
                    b.assert_eq(local[P2_IN + 1 + k], local[REG_CUR_HEIGHT + k]);
                    b.assert_zero(
                        local[COL_IS_FINAL_BLOCK].into()
                            * (local[P2_IN + 8 + k].into() - pub_last_l1_anchor[k].clone()),
                    );
                }
                for z in [5, 6, 7, 12, 13, 14, 15] {
                    b.assert_zero(local[P2_IN + z]);
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }
            {
                let mut b = wt.when(local[SEL_BLK_END_1]);
                b.assert_one(next[SEL_BLK_END_2]);
                b.assert_eq(next[COL_IS_FINAL_BLOCK], local[COL_IS_FINAL_BLOCK]);
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_BLK_SUBSIDY),
                    limbs4_vars::<AB>(local, REG_BLK_SUBSIDY),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    bits_limbs.clone(),
                );
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                for i in 0..8 {
                    b.assert_zero(
                        local[COL_IS_FINAL_BLOCK].into()
                            * (local[P2_IN + 8 + i].into() - pub_last_blk_hash[i].clone()),
                    );
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }
            {
                let mut b = wt.when(local[SEL_BLK_END_2]);
                b.assert_one(next[SEL_BLK_END_3]);
                b.assert_eq(next[COL_IS_FINAL_BLOCK], local[COL_IS_FINAL_BLOCK]);
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_BLK_SUBSIDY),
                    limbs4_vars::<AB>(local, REG_BLK_SUBSIDY),
                );
                // cap = ACC_BLK_CB + slack (REG_CUR_VAL) -> next.REG_CUR_VAL
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, ACC_BLK_CB),
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    AB::Expr::ZERO,
                    bits_limbs.clone(),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    limbs4_vars::<AB>(next, REG_CUR_VAL),
                    bits_limbs.clone(),
                );
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                for i in 0..8 {
                    b.assert_zero(
                        local[COL_IS_FINAL_BLOCK].into()
                            * (local[P2_IN + 8 + i].into() - pub_last_blk_hash[8 + i].clone()),
                    );
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }
            {
                let mut b = wt.when(local[SEL_BLK_END_3]);
                b.assert_one(next[SEL_BLK_END_4]);
                b.assert_eq(next[COL_IS_FINAL_BLOCK], local[COL_IS_FINAL_BLOCK]);
                // Assert REG_BLK_SUBSIDY + ACC_BLK_FEES == REG_CUR_VAL (proves coinbase + slack == subsidy + fees!)
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, REG_BLK_SUBSIDY),
                    limbs4_vars::<AB>(local, ACC_BLK_FEES),
                    AB::Expr::ZERO,
                    limbs4_vars::<AB>(local, REG_CUR_VAL),
                    carries.clone(),
                );
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                for i in 0..8 {
                    b.assert_zero(
                        local[COL_IS_FINAL_BLOCK].into()
                            * (local[P2_IN + 8 + i].into() - pub_last_utreexo[i].clone()),
                    );
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }
            {
                let mut b = wt.when(local[SEL_BLK_END_4]);
                b.assert_one(next[SEL_BLK_END_5]);
                b.assert_eq(next[COL_IS_FINAL_BLOCK], local[COL_IS_FINAL_BLOCK]);
                // Increment cur_height += 1 in exact 64-bit arithmetic:
                assert_add_64_plus_c(
                    &mut b,
                    limbs4_vars::<AB>(local, REG_CUR_HEIGHT),
                    [
                        AB::Expr::ZERO,
                        AB::Expr::ZERO,
                        AB::Expr::ZERO,
                        AB::Expr::ZERO,
                    ],
                    AB::Expr::ONE,
                    bits_limbs.clone(),
                    carries,
                );
                assert_eq_n(&mut b, limbs4_vars::<AB>(next, REG_CUR_HEIGHT), bits_limbs);
                assert_eq_n(
                    &mut b,
                    p2_in8_lo.clone(),
                    limbs8_vars::<AB>(local, REG_HASH_BUF),
                );
                for i in 0..8 {
                    b.assert_zero(
                        local[COL_IS_FINAL_BLOCK].into()
                            * (local[P2_IN + 8 + i].into() - pub_last_utreexo[8 + i].clone()),
                    );
                }
                assert_eq_n(
                    &mut b,
                    limbs8_vars::<AB>(next, REG_HASH_BUF),
                    p2_out8_lo.clone(),
                );
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[(REG_CUR_HEIGHT, 4)]);
            }
            {
                let mut b = wt.when(local[SEL_BLK_END_5]);
                // If COL_IS_FINAL_BLOCK == 1 -> must transition to SEL_PADDING; else must start next block!
                let is_final: AB::Expr = local[COL_IS_FINAL_BLOCK].into();
                b.assert_eq(next[SEL_PADDING], is_final.clone());
                b.assert_eq(
                    next[SEL_SPONGE_0].into() + next[SEL_BLK_END_0].into(),
                    AB::Expr::ONE - is_final,
                );
                assert_eq_n(&mut b, p2_in8_lo, limbs8_vars::<AB>(local, ACC_IO_COMMIT));
                assert_eq_n(&mut b, p2_in8_hi, limbs8_vars::<AB>(local, REG_HASH_BUF));
                assert_eq_n(&mut b, limbs8_vars::<AB>(next, ACC_IO_COMMIT), p2_out8_lo);

                b.assert_eq(next[REG_BLK_IDX], local[REG_BLK_IDX].into() + AB::Expr::ONE);
                assert_zero_n(&mut b, limbs4_vars::<AB>(next, ACC_BLK_CB));
                assert_zero_n(&mut b, limbs4_vars::<AB>(next, ACC_BLK_FEES));
                b.assert_zero(next[COL_PAST_CB]);
                b.assert_zero(next[COL_IN_STD_TX]);
                b.assert_zero(next[COL_SEEN_TX_OUT]);
                assert_persistent_unchanged_except(
                    &mut b,
                    local,
                    next,
                    &[
                        (REG_BLK_IDX, 1),
                        (ACC_IO_COMMIT, 8),
                        (ACC_BLK_CB, 4),
                        (ACC_BLK_FEES, 4),
                    ],
                );
            }

            // 4g. Monotonic Padding
            {
                let mut b = wt.when(local[SEL_PADDING]);
                b.assert_one(next[SEL_PADDING]);
                assert_grammar_unchanged(&mut b, local, next);
                assert_persistent_unchanged_except(&mut b, local, next, &[]);
            }
        }

        // 5. Last row boundary constraints binding final epoch state to public inputs.
        {
            let mut wl = builder.when_last_row();
            wl.assert_one(local[SEL_PADDING]);
            wl.assert_eq(local[REG_BLK_IDX], pub_num_blocks);
            assert_eq_n(
                &mut wl,
                limbs4_vars::<AB>(local, REG_CUR_HEIGHT),
                pub_end_height_plus_1,
            );
            assert_eq_n(
                &mut wl,
                limbs8_vars::<AB>(local, ACC_ZK_ROOT),
                pub_new_zk_root,
            );
            assert_eq_n(
                &mut wl,
                limbs4_vars::<AB>(local, ACC_NEXT_IDX),
                pub_new_next_idx,
            );
            assert_eq_n(
                &mut wl,
                limbs8_vars::<AB>(local, ACC_IO_COMMIT),
                pub_tx_io_commit,
            );
            assert_zero_n(&mut wl, limbs4_vars::<AB>(local, ACC_TX_IN));
            assert_zero_n(&mut wl, limbs4_vars::<AB>(local, ACC_TX_OUT));
            assert_zero_n(&mut wl, limbs4_vars::<AB>(local, ACC_BLK_CB));
            assert_zero_n(&mut wl, limbs4_vars::<AB>(local, ACC_BLK_FEES));
            assert_eq_n(&mut wl, limbs4_vars::<AB>(local, ACC_EP_CB), pub_total_cb);
            assert_eq_n(
                &mut wl,
                limbs4_vars::<AB>(local, ACC_EP_FEES),
                pub_total_fees,
            );
            assert_eq_n(
                &mut wl,
                limbs4_vars::<AB>(local, ACC_EP_PEGIN),
                pub_total_pegin,
            );
            assert_eq_n(
                &mut wl,
                limbs4_vars::<AB>(local, ACC_EP_PEGOUT),
                pub_total_pegout,
            );
            assert_eq_n(
                &mut wl,
                limbs4_vars::<AB>(local, ACC_EP_TX_IN),
                pub_total_tx_in,
            );
            assert_eq_n(
                &mut wl,
                limbs4_vars::<AB>(local, ACC_EP_TX_OUT),
                pub_total_tx_out,
            );
        }
    }
}

fn push_u64_limbs(out: &mut Vec<Val>, val: u64) {
    for limb in u64_to_u16_limbs(val) {
        out.push(Val::from_u32(limb));
    }
}

fn push_hash256_limbs(out: &mut Vec<Val>, h: &Hash256) {
    for &chunk in h.as_chunks::<2>().0 {
        out.push(Val::from_u32(u16::from_le_bytes(chunk) as u32));
    }
}

fn push_digest8(out: &mut Vec<Val>, d: &[u32; 8], label: &str) -> Result<(), ZkProverError> {
    for &v in d {
        if v >= Val::ORDER_U32 {
            return Err(ZkProverError::InvalidWitness(format!(
                "{label} element {v} exceeds BabyBear prime order"
            )));
        }
        out.push(Val::from_u32(v));
    }
    Ok(())
}

/// Deterministically expands [`ZkEpochPublicInputs`] into the 373 `BabyBear` public values,
/// computing `block_subsidy(h)` directly for every block height in `[start_height..=end_height]`.
pub fn epoch_public_inputs_to_field_elements(
    pis: &ZkEpochPublicInputs,
) -> Result<Vec<Val>, ZkProverError> {
    if pis.start_height == 0 {
        return Err(ZkProverError::InvalidWitness(
            "epoch start_height must be >= 1".into(),
        ));
    }
    if pis.end_height < pis.start_height {
        return Err(ZkProverError::InvalidWitness(
            "epoch end_height cannot be less than start_height".into(),
        ));
    }
    let num_blocks_u64 = pis
        .end_height
        .checked_sub(pis.start_height)
        .and_then(|d| d.checked_add(1))
        .ok_or_else(|| ZkProverError::InvalidWitness("epoch block count overflow".into()))?;
    if num_blocks_u64 == 0 || num_blocks_u64 > MAX_ZK_EPOCH_BLOCKS as u64 {
        return Err(ZkProverError::InvalidWitness(format!(
            "epoch block count {num_blocks_u64} must be in 1..={MAX_ZK_EPOCH_BLOCKS}"
        )));
    }
    let end_plus_1 = pis
        .end_height
        .checked_add(1)
        .ok_or_else(|| ZkProverError::InvalidWitness("end_height + 1 overflow".into()))?;
    if pis.prev_zk_state.next_leaf_index > (1u64 << ZK_UTXO_TREE_DEPTH)
        || pis.new_zk_state.next_leaf_index > (1u64 << ZK_UTXO_TREE_DEPTH)
        || pis.new_zk_state.next_leaf_index < pis.prev_zk_state.next_leaf_index
    {
        return Err(ZkProverError::InvalidWitness(
            "invalid Poseidon2 accumulator next_leaf_index bounds".into(),
        ));
    }

    let mut vals = Vec::with_capacity(NUM_EPOCH_PUBLIC_VALUES);
    push_u64_limbs(&mut vals, pis.start_height);
    push_u64_limbs(&mut vals, end_plus_1);
    vals.push(Val::from_u32(num_blocks_u64 as u32));
    push_u64_limbs(&mut vals, pis.last_l1_anchor_height);
    push_hash256_limbs(&mut vals, &pis.first_prev_block_hash);
    push_hash256_limbs(&mut vals, &pis.last_block_hash);
    push_hash256_limbs(&mut vals, &pis.last_utreexo_root_hash);
    push_digest8(&mut vals, &pis.prev_zk_state.root, "prev_zk_state.root")?;
    push_u64_limbs(&mut vals, pis.prev_zk_state.next_leaf_index);
    push_digest8(&mut vals, &pis.new_zk_state.root, "new_zk_state.root")?;
    push_u64_limbs(&mut vals, pis.new_zk_state.next_leaf_index);
    push_u64_limbs(&mut vals, pis.total_coinbase);
    push_u64_limbs(&mut vals, pis.total_fees);
    push_u64_limbs(&mut vals, pis.total_pegin);
    push_u64_limbs(&mut vals, pis.total_pegout);
    push_u64_limbs(&mut vals, pis.total_tx_in);
    push_u64_limbs(&mut vals, pis.total_tx_out);
    push_digest8(&mut vals, &pis.tx_io_commitment, "tx_io_commitment")?;

    let num_blocks = num_blocks_u64 as usize;
    for slot in 0..MAX_ZK_EPOCH_BLOCKS {
        if slot < num_blocks {
            let h = pis.start_height + (slot as u64);
            push_u64_limbs(&mut vals, block_subsidy(h));
        } else {
            push_u64_limbs(&mut vals, 0);
        }
    }

    Ok(vals)
}

fn write_bits64(row: &mut [Val], val: u64) {
    for bit in 0..64 {
        row[COL_BITS_64 + bit] = Val::from_bool(((val >> bit) & 1) == 1);
    }
}

fn write_carries(row: &mut [Val], carries: [bool; 3]) {
    for (k, c) in carries.into_iter().enumerate() {
        row[COL_CARRIES + k] = Val::from_bool(c);
    }
}

fn write_u64_limbs(row: &mut [Val], offset: usize, val: u64) {
    for (k, limb) in u64_to_u16_limbs(val).into_iter().enumerate() {
        row[offset + k] = Val::from_u32(limb);
    }
}

fn write_digest8(row: &mut [Val], offset: usize, d: &[u32; 8]) {
    for (k, &v) in d.iter().enumerate() {
        row[offset + k] = Val::from_u32(v);
    }
}

fn add_u64_carries(x: u64, y: u64, c0: u64) -> Option<(u64, [bool; 3])> {
    let sum = x.checked_add(y)?.checked_add(c0)?;
    let mut carries = [false; 3];
    let mut carry = c0;
    for (k, slot) in carries.iter_mut().enumerate() {
        let xl = (x >> (k * 16)) & 0xFFFF;
        let yl = (y >> (k * 16)) & 0xFFFF;
        let next_c = (xl + yl + carry) >> 16;
        *slot = next_c == 1;
        carry = next_c;
    }
    Some((sum, carries))
}

fn mode_col_for_kind(kind: ZkMerkleOpKind) -> usize {
    match kind {
        ZkMerkleOpKind::CoinbaseCreate => MODE_CB,
        ZkMerkleOpKind::PegInCreate => MODE_PEGIN,
        ZkMerkleOpKind::TxInputSpend => MODE_TX_IN,
        ZkMerkleOpKind::TxOutputCreate => MODE_TX_OUT,
    }
}

#[derive(Clone, Copy)]
struct RunningState {
    blk_idx: u32,
    cur_height: u64,
    zk_root: [u32; 8],
    next_idx: u64,
    io_commit: [u32; 8],
    tx_in: u64,
    tx_out: u64,
    blk_cb: u64,
    blk_fees: u64,
    ep_cb: u64,
    ep_fees: u64,
    ep_pegin: u64,
    ep_pegout: u64,
    ep_tx_in: u64,
    ep_tx_out: u64,
    past_cb: bool,
    in_std_tx: bool,
    seen_tx_out: bool,
}

impl RunningState {
    fn stamp(&self, row: &mut [Val]) {
        row[REG_BLK_IDX] = Val::from_u32(self.blk_idx);
        write_u64_limbs(row, REG_CUR_HEIGHT, self.cur_height);
        write_digest8(row, ACC_ZK_ROOT, &self.zk_root);
        write_u64_limbs(row, ACC_NEXT_IDX, self.next_idx);
        write_digest8(row, ACC_IO_COMMIT, &self.io_commit);
        write_u64_limbs(row, ACC_TX_IN, self.tx_in);
        write_u64_limbs(row, ACC_TX_OUT, self.tx_out);
        write_u64_limbs(row, ACC_BLK_CB, self.blk_cb);
        write_u64_limbs(row, ACC_BLK_FEES, self.blk_fees);
        write_u64_limbs(row, ACC_EP_CB, self.ep_cb);
        write_u64_limbs(row, ACC_EP_FEES, self.ep_fees);
        write_u64_limbs(row, ACC_EP_PEGIN, self.ep_pegin);
        write_u64_limbs(row, ACC_EP_PEGOUT, self.ep_pegout);
        write_u64_limbs(row, ACC_EP_TX_IN, self.ep_tx_in);
        write_u64_limbs(row, ACC_EP_TX_OUT, self.ep_tx_out);
        row[COL_PAST_CB] = Val::from_bool(self.past_cb);
        row[COL_IN_STD_TX] = Val::from_bool(self.in_std_tx);
        row[COL_SEEN_TX_OUT] = Val::from_bool(self.seen_tx_out);
    }
}

fn p2_from_halves(row: &mut [Val], left: &[u32; 8], right: &[u32; 8]) -> [u32; 8] {
    let mut input = [Val::ZERO; P2_WIDTH];
    for i in 0..8 {
        input[i] = Val::from_u32(left[i]);
        input[8 + i] = Val::from_u32(right[i]);
    }
    let out = populate_poseidon2_16_cols(row, &input);
    core::array::from_fn(|i| out[i].as_canonical_u32())
}

/// Validates all Merkle, conservation, and multi-block invariants and builds the `QtreexoEpochStateAir` trace.
pub fn build_epoch_trace_and_public_values(
    witness: &ZkEpochWitness,
) -> Result<(RowMajorMatrix<Val>, Vec<Val>), ZkProverError> {
    let pis = &witness.public_inputs;
    let public_values = epoch_public_inputs_to_field_elements(pis)?;
    let expected_blocks = (pis.end_height - pis.start_height + 1) as usize;
    if witness.blocks.len() != expected_blocks {
        return Err(ZkProverError::InvalidWitness(format!(
            "witness block count {} != expected {expected_blocks}",
            witness.blocks.len()
        )));
    }

    // Count exact active rows before power-of-two padding:
    // MerkleUtxo = 6 (sponge) + 64 (Merkle) + 2 (IO fold) = 72 rows
    // PegOut = 4 rows, TxFee = 3 rows, BlockEnd = 6 rows, plus >= 1 padding row.
    let mut active_rows: usize = 0;
    for blk in &witness.blocks {
        for step in &blk.steps {
            let step_rows = match step {
                ZkEpochStep::MerkleUtxo(_) => 72,
                ZkEpochStep::PegOut { .. } => 4,
                ZkEpochStep::TxFee(_) => 3,
            };
            active_rows = active_rows
                .checked_add(step_rows)
                .ok_or_else(|| ZkProverError::InvalidWitness("trace row overflow".into()))?;
        }
        active_rows = active_rows
            .checked_add(6)
            .ok_or_else(|| ZkProverError::InvalidWitness("trace row overflow".into()))?;
    }
    let total_needed = active_rows
        .checked_add(1)
        .ok_or_else(|| ZkProverError::InvalidWitness("trace row overflow".into()))?;
    let num_rows = total_needed.next_power_of_two().max(MIN_EPOCH_TRACE_ROWS);
    let mut trace = RowMajorMatrix::new(
        Val::zero_vec(num_rows * NUM_EPOCH_ZK_COLS),
        NUM_EPOCH_ZK_COLS,
    );
    let zero_p2 = default_zero_p2_cols();

    let mut st = RunningState {
        blk_idx: 0,
        cur_height: pis.start_height,
        zk_root: pis.prev_zk_state.root,
        next_idx: pis.prev_zk_state.next_leaf_index,
        io_commit: [0u32; 8],
        tx_in: 0,
        tx_out: 0,
        blk_cb: 0,
        blk_fees: 0,
        ep_cb: 0,
        ep_fees: 0,
        ep_pegin: 0,
        ep_pegout: 0,
        ep_tx_in: 0,
        ep_tx_out: 0,
        past_cb: false,
        in_std_tx: false,
        seen_tx_out: false,
    };

    let tombstone = spent_tombstone_leaf();
    let mut cursor: usize = 0;

    for (b_idx, blk) in witness.blocks.iter().enumerate() {
        if blk.height != st.cur_height {
            return Err(ZkProverError::InvalidWitness(format!(
                "block height mismatch: got {}, expected {}",
                blk.height, st.cur_height
            )));
        }
        if b_idx == 0 && blk.prev_block_hash != pis.first_prev_block_hash {
            return Err(ZkProverError::InvalidWitness(
                "first_prev_block_hash mismatch in epoch witness".into(),
            ));
        }

        for step in &blk.steps {
            match step {
                ZkEpochStep::MerkleUtxo(mw) => {
                    let mode_col = mode_col_for_kind(mw.kind);
                    match mw.kind {
                        ZkMerkleOpKind::CoinbaseCreate => {
                            if st.in_std_tx || st.past_cb {
                                return Err(ZkProverError::InvalidWitness(
                                    "CoinbaseCreate after non-coinbase transaction".into(),
                                ));
                            }
                            if mw.entry.height != st.cur_height {
                                return Err(ZkProverError::InvalidWitness(
                                    "CoinbaseCreate UTXO height != block height".into(),
                                ));
                            }
                        }
                        ZkMerkleOpKind::PegInCreate => {
                            if st.in_std_tx {
                                return Err(ZkProverError::InvalidWitness(
                                    "PegInCreate inside unclosed standard tx".into(),
                                ));
                            }
                            if mw.entry.height != st.cur_height {
                                return Err(ZkProverError::InvalidWitness(
                                    "PegInCreate UTXO height != block height".into(),
                                ));
                            }
                        }
                        ZkMerkleOpKind::TxInputSpend => {
                            if st.seen_tx_out {
                                return Err(ZkProverError::InvalidWitness(
                                    "TxInputSpend after outputs within same tx".into(),
                                ));
                            }
                        }
                        ZkMerkleOpKind::TxOutputCreate => {
                            if !st.in_std_tx {
                                return Err(ZkProverError::InvalidWitness(
                                    "TxOutputCreate without preceding TxInputSpend".into(),
                                ));
                            }
                            if mw.entry.height != st.cur_height {
                                return Err(ZkProverError::InvalidWitness(
                                    "TxOutputCreate UTXO height != block height".into(),
                                ));
                            }
                        }
                    }

                    // 1. 6 Leaf Sponge rows
                    let chunks = encode_utxo_leaf_chunks(&mw.outpoint, &mw.entry);
                    let mut p2_state = [Val::ZERO; P2_WIDTH];
                    for (s_idx, chunk) in chunks.iter().enumerate() {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        st.stamp(row);
                        row[SEL_SPONGE_0 + s_idx] = Val::ONE;
                        row[mode_col] = Val::ONE;
                        for i in 0..8 {
                            p2_state[i] = Val::from_u32(chunk[i]);
                        }
                        if s_idx == 5 {
                            write_bits64(row, mw.entry.value);
                        }
                        p2_state = populate_poseidon2_16_cols(row, &p2_state);
                        cursor += 1;
                    }
                    let computed_leaf: [u32; 8] =
                        core::array::from_fn(|i| p2_state[i].as_canonical_u32());
                    if computed_leaf != mw.leaf_hash {
                        return Err(ZkProverError::InvalidWitness(
                            "MerkleUtxo leaf_hash does not match encoded UTXO".into(),
                        ));
                    }

                    // 2. 32 pairs of (SEL_MERKLE_OLD, SEL_MERKLE_NEW_*)
                    let mut old_node = if mw.kind.is_creation() {
                        EMPTY_ZK_LEAF
                    } else {
                        computed_leaf
                    };
                    let mut new_node = if mw.kind.is_creation() {
                        computed_leaf
                    } else {
                        tombstone
                    };
                    let mut pos_lo: u32 = 0;
                    let mut pos_hi: u32 = 0;

                    for lvl in 0..ZK_UTXO_TREE_DEPTH {
                        let sib = mw.siblings[lvl];
                        let dir_bit = ((mw.pos >> lvl) & 1) == 1;
                        let is_hi = lvl >= 16;
                        let half_shift = if is_hi { lvl - 16 } else { lvl };
                        let pow2 = 1u32 << half_shift;
                        let step_delta = if dir_bit { pow2 } else { 0 };

                        // SEL_MERKLE_OLD
                        let next_old = {
                            let row = &mut trace.values
                                [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                            st.stamp(row);
                            row[SEL_MERKLE_OLD] = Val::ONE;
                            row[mode_col] = Val::ONE;
                            row[COL_IS_HI_HALF] = Val::from_bool(is_hi);
                            row[COL_DIR_BIT] = Val::from_bool(dir_bit);
                            row[REG_LEVEL] = Val::from_u32(lvl as u32);
                            row[REG_POW2] = Val::from_u32(pow2);
                            row[COL_STEP_DELTA] = Val::from_u32(step_delta);
                            row[REG_POS_LO] = Val::from_u32(pos_lo);
                            row[REG_POS_HI] = Val::from_u32(pos_hi);
                            write_digest8(row, REG_HASH_BUF, &computed_leaf);
                            write_digest8(row, REG_OLD_NODE, &old_node);
                            write_digest8(row, REG_NEW_NODE, &new_node);
                            write_digest8(row, REG_SIBLING, &sib);
                            write_u64_limbs(row, REG_CUR_VAL, mw.entry.value);

                            let (l, r) = if dir_bit {
                                (&sib, &old_node)
                            } else {
                                (&old_node, &sib)
                            };
                            p2_from_halves(row, l, r)
                        };
                        cursor += 1;

                        if is_hi {
                            pos_hi += step_delta;
                        } else {
                            pos_lo += step_delta;
                        }
                        old_node = next_old;

                        // SEL_MERKLE_NEW_{MID|15|LAST}
                        let next_new = {
                            let row = &mut trace.values
                                [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                            st.stamp(row);
                            let sel = if lvl == 15 {
                                SEL_MERKLE_NEW_15
                            } else if lvl + 1 == ZK_UTXO_TREE_DEPTH {
                                SEL_MERKLE_NEW_LAST
                            } else {
                                SEL_MERKLE_NEW_MID
                            };
                            row[sel] = Val::ONE;
                            row[mode_col] = Val::ONE;
                            row[COL_IS_HI_HALF] = Val::from_bool(is_hi);
                            row[COL_DIR_BIT] = Val::from_bool(dir_bit);
                            row[REG_LEVEL] = Val::from_u32(lvl as u32);
                            row[REG_POW2] = Val::from_u32(pow2);
                            row[COL_STEP_DELTA] = Val::from_u32(step_delta);
                            row[REG_POS_LO] = Val::from_u32(pos_lo);
                            row[REG_POS_HI] = Val::from_u32(pos_hi);
                            write_digest8(row, REG_HASH_BUF, &computed_leaf);
                            write_digest8(row, REG_OLD_NODE, &old_node);
                            write_digest8(row, REG_NEW_NODE, &new_node);
                            write_digest8(row, REG_SIBLING, &sib);
                            write_u64_limbs(row, REG_CUR_VAL, mw.entry.value);

                            if lvl + 1 == ZK_UTXO_TREE_DEPTH {
                                if mw.kind.is_creation() {
                                    if (mw.pos as u64) != st.next_idx {
                                        return Err(ZkProverError::InvalidWitness(format!(
                                            "creation pos {} != next_leaf_index {}",
                                            mw.pos, st.next_idx
                                        )));
                                    }
                                    let (inc_idx, carries) = add_u64_carries(st.next_idx, 0, 1)
                                        .ok_or_else(|| {
                                            ZkProverError::InvalidWitness(
                                                "next_idx overflow".into(),
                                            )
                                        })?;
                                    if inc_idx > (1u64 << ZK_UTXO_TREE_DEPTH) {
                                        return Err(ZkProverError::InvalidWitness(
                                            "tree capacity overflow".into(),
                                        ));
                                    }
                                    write_bits64(row, inc_idx);
                                    write_carries(row, carries);
                                } else {
                                    if (mw.pos as u64) >= st.next_idx {
                                        return Err(ZkProverError::InvalidWitness(format!(
                                            "spend pos {} >= next_leaf_index {}",
                                            mw.pos, st.next_idx
                                        )));
                                    }
                                    let diff = st.next_idx - 1 - (mw.pos as u64);
                                    let (chk, carries) = add_u64_carries(mw.pos as u64, diff, 1)
                                        .ok_or_else(|| {
                                            ZkProverError::InvalidWitness(
                                                "pos+diff overflow".into(),
                                            )
                                        })?;
                                    if chk != st.next_idx {
                                        return Err(ZkProverError::InvalidWitness(
                                            "pos bound check failed".into(),
                                        ));
                                    }
                                    write_bits64(row, diff);
                                    write_carries(row, carries);
                                }
                            }

                            let (l, r) = if dir_bit {
                                (&sib, &new_node)
                            } else {
                                (&new_node, &sib)
                            };
                            p2_from_halves(row, l, r)
                        };
                        cursor += 1;
                        new_node = next_new;
                    }

                    if old_node != st.zk_root || old_node != mw.old_root {
                        return Err(ZkProverError::InvalidWitness(
                            "Merkle old_root mismatch against running Poseidon2 accumulator".into(),
                        ));
                    }
                    if new_node != mw.new_root {
                        return Err(ZkProverError::InvalidWitness(
                            "Merkle new_root mismatch against witness".into(),
                        ));
                    }
                    st.zk_root = new_node;
                    if mw.kind.is_creation() {
                        st.next_idx += 1;
                    }

                    // 3. SEL_UTXO_IO_1 + Block/Tx 64-bit addition
                    let io_mid = {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        st.stamp(row);
                        row[SEL_UTXO_IO_1] = Val::ONE;
                        row[mode_col] = Val::ONE;
                        write_digest8(row, REG_HASH_BUF, &computed_leaf);
                        write_u64_limbs(row, REG_CUR_VAL, mw.entry.value);

                        let (sum1, c1) = match mw.kind {
                            ZkMerkleOpKind::CoinbaseCreate => {
                                let res = add_u64_carries(st.blk_cb, mw.entry.value, 0)
                                    .ok_or_else(|| {
                                        ZkProverError::InvalidWitness("blk_cb overflow".into())
                                    })?;
                                st.blk_cb = res.0;
                                res
                            }
                            ZkMerkleOpKind::PegInCreate => (0, [false; 3]),
                            ZkMerkleOpKind::TxInputSpend => {
                                let res = add_u64_carries(st.tx_in, mw.entry.value, 0).ok_or_else(
                                    || ZkProverError::InvalidWitness("tx_in overflow".into()),
                                )?;
                                st.tx_in = res.0;
                                res
                            }
                            ZkMerkleOpKind::TxOutputCreate => {
                                let res = add_u64_carries(st.tx_out, mw.entry.value, 0)
                                    .ok_or_else(|| {
                                        ZkProverError::InvalidWitness("tx_out overflow".into())
                                    })?;
                                st.tx_out = res.0;
                                res
                            }
                        };
                        write_bits64(row, sum1);
                        write_carries(row, c1);

                        let h = u64_to_u16_limbs(st.cur_height);
                        let meta = [mw.kind.tag_u16() as u32, h[0], h[1], h[2], h[3], 0, 0, 0];
                        p2_from_halves(row, &st.io_commit, &meta)
                    };
                    cursor += 1;

                    // 4. SEL_UTXO_IO_2 + Epoch 64-bit addition
                    {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        st.stamp(row);
                        row[SEL_UTXO_IO_2] = Val::ONE;
                        row[mode_col] = Val::ONE;
                        write_digest8(row, REG_OLD_NODE, &io_mid);
                        write_digest8(row, REG_HASH_BUF, &computed_leaf);
                        write_u64_limbs(row, REG_CUR_VAL, mw.entry.value);

                        let (sum2, c2) = match mw.kind {
                            ZkMerkleOpKind::CoinbaseCreate => {
                                let res = add_u64_carries(st.ep_cb, mw.entry.value, 0).ok_or_else(
                                    || ZkProverError::InvalidWitness("ep_cb overflow".into()),
                                )?;
                                st.ep_cb = res.0;
                                res
                            }
                            ZkMerkleOpKind::PegInCreate => {
                                let res = add_u64_carries(st.ep_pegin, mw.entry.value, 0)
                                    .ok_or_else(|| {
                                        ZkProverError::InvalidWitness("ep_pegin overflow".into())
                                    })?;
                                st.ep_pegin = res.0;
                                res
                            }
                            ZkMerkleOpKind::TxInputSpend => {
                                let res = add_u64_carries(st.ep_tx_in, mw.entry.value, 0)
                                    .ok_or_else(|| {
                                        ZkProverError::InvalidWitness("ep_tx_in overflow".into())
                                    })?;
                                st.ep_tx_in = res.0;
                                res
                            }
                            ZkMerkleOpKind::TxOutputCreate => {
                                let res = add_u64_carries(st.ep_tx_out, mw.entry.value, 0)
                                    .ok_or_else(|| {
                                        ZkProverError::InvalidWitness("ep_tx_out overflow".into())
                                    })?;
                                st.ep_tx_out = res.0;
                                res
                            }
                        };
                        write_bits64(row, sum2);
                        write_carries(row, c2);

                        let new_io = p2_from_halves(row, &io_mid, &computed_leaf);
                        st.io_commit = new_io;
                        st.past_cb = !matches!(mw.kind, ZkMerkleOpKind::CoinbaseCreate);
                        st.in_std_tx = matches!(
                            mw.kind,
                            ZkMerkleOpKind::TxInputSpend | ZkMerkleOpKind::TxOutputCreate
                        );
                        st.seen_tx_out = matches!(mw.kind, ZkMerkleOpKind::TxOutputCreate);
                    }
                    cursor += 1;
                }

                ZkEpochStep::PegOut {
                    value,
                    recipient_pk_hash,
                } => {
                    if !st.in_std_tx {
                        return Err(ZkProverError::InvalidWitness(
                            "PegOut without preceding TxInputSpend".into(),
                        ));
                    }
                    let h = u64_to_u16_limbs(st.cur_height);
                    let v = u64_to_u16_limbs(*value);

                    // SEL_PEGOUT_0
                    let p0 = {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        st.stamp(row);
                        row[SEL_PEGOUT_0] = Val::ONE;
                        write_bits64(row, *value);
                        let meta = [IO_TAG_PEGOUT, h[0], h[1], h[2], h[3], 0, 0, 0];
                        let val_chunk = [v[0], v[1], v[2], v[3], 0, 0, 0, 0];
                        p2_from_halves(row, &meta, &val_chunk)
                    };
                    cursor += 1;

                    // SEL_PEGOUT_1 (updates ACC_TX_OUT)
                    let p1 = {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        st.stamp(row);
                        row[SEL_PEGOUT_1] = Val::ONE;
                        write_digest8(row, REG_HASH_BUF, &p0);
                        write_u64_limbs(row, REG_CUR_VAL, *value);
                        let (next_tx_out, c1) =
                            add_u64_carries(st.tx_out, *value, 0).ok_or_else(|| {
                                ZkProverError::InvalidWitness("tx_out overflow".into())
                            })?;
                        write_bits64(row, next_tx_out);
                        write_carries(row, c1);
                        st.tx_out = next_tx_out;
                        p2_from_halves(
                            row,
                            &p0,
                            &hash256_half_to_u16_limbs(&recipient_pk_hash[0..16]),
                        )
                    };
                    cursor += 1;

                    // SEL_PEGOUT_2 (updates ACC_EP_PEGOUT)
                    let p2 = {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        st.stamp(row);
                        row[SEL_PEGOUT_2] = Val::ONE;
                        write_digest8(row, REG_HASH_BUF, &p1);
                        write_u64_limbs(row, REG_CUR_VAL, *value);
                        let (next_ep_po, c2) = add_u64_carries(st.ep_pegout, *value, 0)
                            .ok_or_else(|| {
                                ZkProverError::InvalidWitness("ep_pegout overflow".into())
                            })?;
                        write_bits64(row, next_ep_po);
                        write_carries(row, c2);
                        st.ep_pegout = next_ep_po;
                        p2_from_halves(
                            row,
                            &p1,
                            &hash256_half_to_u16_limbs(&recipient_pk_hash[16..32]),
                        )
                    };
                    cursor += 1;

                    // SEL_PEGOUT_3 (folds into ACC_IO_COMMIT & updates ACC_EP_TX_OUT)
                    {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        st.stamp(row);
                        row[SEL_PEGOUT_3] = Val::ONE;
                        write_digest8(row, REG_HASH_BUF, &p2);
                        write_u64_limbs(row, REG_CUR_VAL, *value);
                        let (next_ep_to, c3) = add_u64_carries(st.ep_tx_out, *value, 0)
                            .ok_or_else(|| {
                                ZkProverError::InvalidWitness("ep_tx_out overflow".into())
                            })?;
                        write_bits64(row, next_ep_to);
                        write_carries(row, c3);
                        st.ep_tx_out = next_ep_to;
                        st.io_commit = p2_from_halves(row, &st.io_commit, &p2);
                        st.past_cb = true;
                        st.in_std_tx = true;
                        st.seen_tx_out = true;
                    }
                    cursor += 1;
                }

                ZkEpochStep::TxFee(fee) => {
                    if !st.in_std_tx || !st.seen_tx_out {
                        return Err(ZkProverError::InvalidWitness(
                            "TxFee requires an active standard transaction with at least one output"
                                .into(),
                        ));
                    }
                    // SEL_TX_FEE_1: ACC_TX_OUT + fee == ACC_TX_IN
                    {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        row[..NUM_P2_COLS].copy_from_slice(zero_p2);
                        st.stamp(row);
                        row[SEL_TX_FEE_1] = Val::ONE;
                        let (chk_in, c1) =
                            add_u64_carries(st.tx_out, *fee, 0).ok_or_else(|| {
                                ZkProverError::InvalidWitness("tx_out + fee overflow".into())
                            })?;
                        if chk_in != st.tx_in {
                            return Err(ZkProverError::InvalidWitness(format!(
                                "tx conservation failed: tx_in ({}) != tx_out ({}) + fee ({fee})",
                                st.tx_in, st.tx_out
                            )));
                        }
                        write_bits64(row, *fee);
                        write_carries(row, c1);
                        st.tx_in = 0;
                        st.tx_out = 0;
                    }
                    cursor += 1;

                    // SEL_TX_FEE_2: updates ACC_BLK_FEES
                    {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        row[..NUM_P2_COLS].copy_from_slice(zero_p2);
                        st.stamp(row);
                        row[SEL_TX_FEE_2] = Val::ONE;
                        write_u64_limbs(row, REG_CUR_VAL, *fee);
                        let (next_bf, c2) =
                            add_u64_carries(st.blk_fees, *fee, 0).ok_or_else(|| {
                                ZkProverError::InvalidWitness("blk_fees overflow".into())
                            })?;
                        write_bits64(row, next_bf);
                        write_carries(row, c2);
                        st.blk_fees = next_bf;
                    }
                    cursor += 1;

                    // SEL_TX_FEE_3: updates ACC_EP_FEES & closes standard tx
                    {
                        let row = &mut trace.values
                            [cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
                        row[..NUM_P2_COLS].copy_from_slice(zero_p2);
                        st.stamp(row);
                        row[SEL_TX_FEE_3] = Val::ONE;
                        write_u64_limbs(row, REG_CUR_VAL, *fee);
                        let (next_ef, c3) =
                            add_u64_carries(st.ep_fees, *fee, 0).ok_or_else(|| {
                                ZkProverError::InvalidWitness("ep_fees overflow".into())
                            })?;
                        write_bits64(row, next_ef);
                        write_carries(row, c3);
                        st.ep_fees = next_ef;
                        st.past_cb = true;
                        st.in_std_tx = false;
                        st.seen_tx_out = false;
                    }
                    cursor += 1;
                }
            }
        }

        if st.in_std_tx || st.tx_in != 0 || st.tx_out != 0 {
            return Err(ZkProverError::InvalidWitness(format!(
                "unclosed transaction at end of block {}",
                st.cur_height
            )));
        }

        let is_final_block = b_idx + 1 == expected_blocks;
        let subsidy = block_subsidy(st.cur_height);
        let h_limbs = u64_to_u16_limbs(st.cur_height);
        let a_limbs = u64_to_u16_limbs(blk.l1_anchor_height);

        // SEL_BLK_END_0: one-hot block index -> subsidy + header fold step 0
        let b0 = {
            let row =
                &mut trace.values[cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
            st.stamp(row);
            row[SEL_BLK_END_0] = Val::ONE;
            row[COL_IS_FINAL_BLOCK] = Val::from_bool(is_final_block);
            row[COL_BITS_64 + b_idx] = Val::ONE;
            let meta = [
                IO_TAG_BLOCK_END,
                h_limbs[0],
                h_limbs[1],
                h_limbs[2],
                h_limbs[3],
                0,
                0,
                0,
            ];
            let anchor_chunk = [a_limbs[0], a_limbs[1], a_limbs[2], a_limbs[3], 0, 0, 0, 0];
            p2_from_halves(row, &meta, &anchor_chunk)
        };
        cursor += 1;

        // SEL_BLK_END_1: slack boolean decomposition + block_hash[0..16]
        let b1 = {
            let row =
                &mut trace.values[cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
            st.stamp(row);
            row[SEL_BLK_END_1] = Val::ONE;
            row[COL_IS_FINAL_BLOCK] = Val::from_bool(is_final_block);
            write_u64_limbs(row, REG_BLK_SUBSIDY, subsidy);
            write_digest8(row, REG_HASH_BUF, &b0);
            write_bits64(row, blk.coinbase_slack);
            p2_from_halves(row, &b0, &hash256_half_to_u16_limbs(&blk.block_hash[0..16]))
        };
        cursor += 1;

        // SEL_BLK_END_2: cap = blk_cb + slack + block_hash[16..32]
        let (cap, b2) = {
            let row =
                &mut trace.values[cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
            st.stamp(row);
            row[SEL_BLK_END_2] = Val::ONE;
            row[COL_IS_FINAL_BLOCK] = Val::from_bool(is_final_block);
            write_u64_limbs(row, REG_BLK_SUBSIDY, subsidy);
            write_u64_limbs(row, REG_CUR_VAL, blk.coinbase_slack);
            write_digest8(row, REG_HASH_BUF, &b1);
            let (cap_val, c_cap) = add_u64_carries(st.blk_cb, blk.coinbase_slack, 0)
                .ok_or_else(|| ZkProverError::InvalidWitness("cb + slack overflow".into()))?;
            write_bits64(row, cap_val);
            write_carries(row, c_cap);
            let out = p2_from_halves(
                row,
                &b1,
                &hash256_half_to_u16_limbs(&blk.block_hash[16..32]),
            );
            (cap_val, out)
        };
        cursor += 1;

        // SEL_BLK_END_3: subsidy + blk_fees == cap + utreexo_root[0..16]
        let b3 = {
            let row =
                &mut trace.values[cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
            st.stamp(row);
            row[SEL_BLK_END_3] = Val::ONE;
            row[COL_IS_FINAL_BLOCK] = Val::from_bool(is_final_block);
            write_u64_limbs(row, REG_BLK_SUBSIDY, subsidy);
            write_u64_limbs(row, REG_CUR_VAL, cap);
            write_digest8(row, REG_HASH_BUF, &b2);
            let (expected_cap, c_sub) = add_u64_carries(subsidy, st.blk_fees, 0)
                .ok_or_else(|| ZkProverError::InvalidWitness("subsidy + fees overflow".into()))?;
            if cap != expected_cap {
                return Err(ZkProverError::InvalidWitness(format!(
                    "issuance mismatch at height {}: cb+slack ({cap}) != subsidy+fees ({expected_cap})",
                    st.cur_height
                )));
            }
            write_carries(row, c_sub);
            p2_from_halves(
                row,
                &b2,
                &hash256_half_to_u16_limbs(&blk.utreexo_root_hash[0..16]),
            )
        };
        cursor += 1;

        // SEL_BLK_END_4: cur_height += 1 + utreexo_root[16..32]
        let b4 = {
            let row =
                &mut trace.values[cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
            st.stamp(row);
            row[SEL_BLK_END_4] = Val::ONE;
            row[COL_IS_FINAL_BLOCK] = Val::from_bool(is_final_block);
            write_digest8(row, REG_HASH_BUF, &b3);
            let (next_h, c_h) = add_u64_carries(st.cur_height, 0, 1)
                .ok_or_else(|| ZkProverError::InvalidWitness("height + 1 overflow".into()))?;
            write_bits64(row, next_h);
            write_carries(row, c_h);
            st.cur_height = next_h;
            p2_from_halves(
                row,
                &b3,
                &hash256_half_to_u16_limbs(&blk.utreexo_root_hash[16..32]),
            )
        };
        cursor += 1;

        // SEL_BLK_END_5: fold header digest into ACC_IO_COMMIT, reset block accumulators, blk_idx += 1
        {
            let row =
                &mut trace.values[cursor * NUM_EPOCH_ZK_COLS..(cursor + 1) * NUM_EPOCH_ZK_COLS];
            st.stamp(row);
            row[SEL_BLK_END_5] = Val::ONE;
            row[COL_IS_FINAL_BLOCK] = Val::from_bool(is_final_block);
            write_digest8(row, REG_HASH_BUF, &b4);
            if is_final_block
                && (blk.l1_anchor_height != pis.last_l1_anchor_height
                    || blk.block_hash != pis.last_block_hash
                    || blk.utreexo_root_hash != pis.last_utreexo_root_hash)
            {
                return Err(ZkProverError::InvalidWitness(
                    "final block header fields do not match epoch public inputs".into(),
                ));
            }
            st.io_commit = p2_from_halves(row, &st.io_commit, &b4);
            st.blk_idx += 1;
            st.blk_cb = 0;
            st.blk_fees = 0;
            st.past_cb = false;
            st.in_std_tx = false;
            st.seen_tx_out = false;
        }
        cursor += 1;
    }

    if st.zk_root != pis.new_zk_state.root
        || st.next_idx != pis.new_zk_state.next_leaf_index
        || st.io_commit != pis.tx_io_commitment
        || st.ep_cb != pis.total_coinbase
        || st.ep_fees != pis.total_fees
        || st.ep_pegin != pis.total_pegin
        || st.ep_pegout != pis.total_pegout
        || st.ep_tx_in != pis.total_tx_in
        || st.ep_tx_out != pis.total_tx_out
    {
        return Err(ZkProverError::InvalidWitness(
            "epoch public inputs do not match settled trace accumulators".into(),
        ));
    }

    for pad_idx in cursor..num_rows {
        let row = &mut trace.values[pad_idx * NUM_EPOCH_ZK_COLS..(pad_idx + 1) * NUM_EPOCH_ZK_COLS];
        row[..NUM_P2_COLS].copy_from_slice(zero_p2);
        st.stamp(row);
        row[SEL_PADDING] = Val::ONE;
    }

    Ok((trace, public_values))
}
