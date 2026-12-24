//! Public-batch aggregation circuit (monolithic prebuilt-circuit form).
//!
//! Verifies N private-batch aggregated proofs and emits a public-batch aggregated proof.
//! The private-batch verifier key is baked in as constants to prevent verifier key substitution.
//!
//! # Nullifiers: forwarded, not deduplicated
//!
//! Inner-proof nullifiers are forwarded verbatim into this circuit's public
//! inputs; no uniqueness check is performed here (nor anywhere else in the
//! proof stack), within or across inner proofs. Double-spend prevention is
//! enforced on-chain by the wormhole pallet's persistent settled-nullifier
//! set. See "Nullifiers and Double-Spend Prevention" in `wormhole/README.md`.

use anyhow::{ensure, Result};
use plonky2::{
    field::types::Field,
    iop::target::{BoolTarget, Target},
    plonk::{
        circuit_builder::CircuitBuilder,
        circuit_data::{
            CircuitConfig, CircuitData, CommonCircuitData, ProverCircuitData, VerifierCircuitData,
            VerifierOnlyCircuitData,
        },
        proof::ProofWithPublicInputsTarget,
    },
};
use qp_wormhole_inputs::{validate_public_batch_arity, PrivateBatchShape};

use zk_circuits_common::{
    circuit::{validate_circuit_config, C, D, F},
    gadget_builder::GadgetBuilder,
    gadgets::bytes_digest_eq,
};

use crate::common::recursive::add_recursive_verifiers;

use super::constants::AGGREGATOR_ADDRESS_LEN;

use super::constants as pbc;

/// Runtime targets for the prebuilt public-batch aggregation circuit.
#[derive(Debug, Clone)]
pub struct PublicBatchCircuitTargets {
    /// One proof target per private-batch slot.
    pub private_batch_proofs: Vec<ProofWithPublicInputsTarget<D>>,
    /// Aggregator address (4 felts, 8 bytes/felt) for hash-derived accounts.
    pub aggregator_address: [Target; AGGREGATOR_ADDRESS_LEN],
    /// Prover-witnessed reference header shared by all non-dummy inner proofs
    /// (constrained to zero when every inner proof is dummy).
    pub asset_id_ref: Target,
    pub volume_fee_bps_ref: Target,
    pub block_hash_ref: [Target; 4],
    pub block_number_ref: Target,
}

impl PublicBatchCircuitTargets {
    /// Allocate every non-proof witness target for the public-batch wrapper.
    pub(crate) fn allocate(
        builder: &mut impl GadgetBuilder<F, D>,
        private_batch_proofs: Vec<ProofWithPublicInputsTarget<D>>,
    ) -> Self {
        let aggregator_address: [Target; AGGREGATOR_ADDRESS_LEN] = builder
            .add_virtual_targets(AGGREGATOR_ADDRESS_LEN)
            .try_into()
            .unwrap();
        let asset_id_ref = builder.add_virtual_target();
        let volume_fee_bps_ref = builder.add_virtual_target();
        let block_hash_ref: [Target; 4] = builder.add_virtual_targets(4).try_into().unwrap();
        let block_number_ref = builder.add_virtual_target();

        Self {
            private_batch_proofs,
            aggregator_address,
            asset_id_ref,
            volume_fee_bps_ref,
            block_hash_ref,
            block_number_ref,
        }
    }
}

pub struct PublicBatchCircuit {
    builder: CircuitBuilder<F, D>,
    targets: PublicBatchCircuitTargets,
}

impl PublicBatchCircuit {
    /// Build a monolithic public-batch aggregation circuit that verifies `n_inner` private-batch aggregated proofs.
    ///
    /// The `private_batch_verifier_only` is baked in as constants to prevent verifier key substitution.
    /// Returns an error for unsupported counts, an inconsistent private-batch
    /// PI shape, or a `config` failing the shared structural policy
    /// ([`validate_circuit_config`]) — an unchecked config would otherwise
    /// panic deep inside plonky2 mid-construction or drive exponential
    /// allocations during the expensive build phase (audit finding).
    pub fn new(
        config: CircuitConfig,
        private_batch_common: CommonCircuitData<F, D>,
        private_batch_verifier_only: &VerifierOnlyCircuitData<C, D>,
        n_inner: usize,
        private_batch_shape: PrivateBatchShape,
    ) -> Result<Self> {
        validate_circuit_config(&config)?;
        validate_public_batch_arity(n_inner, "n_inner")?;
        private_batch_shape.validate()?;

        let expected_l0_pi_len = pbc::private_batch_pi_len(private_batch_shape);

        // Runtime (not debug-only) shape check: the public-batch circuit indexes
        // fixed offsets derived from `private_batch_shape` into each inner
        // proof's public inputs, so a mismatch must fail loudly instead of going
        // out of bounds in release builds (#97071).
        ensure!(
            private_batch_common.num_public_inputs == expected_l0_pi_len,
            "private_batch_common.num_public_inputs ({}) != expected private_batch PI len ({}) for private_batch_shape={:?}",
            private_batch_common.num_public_inputs,
            expected_l0_pi_len,
            private_batch_shape,
        );

        let mut builder = CircuitBuilder::<F, D>::new(config);

        let private_batch_proofs = add_recursive_verifiers::<F, C, D>(
            &mut builder,
            &private_batch_common,
            private_batch_verifier_only,
            n_inner,
        )?;

        let targets = PublicBatchCircuitTargets::allocate(&mut builder, private_batch_proofs);

        // Build wrapper constraints and register public inputs.
        build_public_batch_constraints(&mut builder, &targets, n_inner, private_batch_shape);

        Ok(Self { builder, targets })
    }

    pub fn targets(&self) -> PublicBatchCircuitTargets {
        self.targets.clone()
    }

    pub fn build_circuit(self) -> CircuitData<F, C, D> {
        self.builder.build()
    }

    pub fn build_prover(self) -> ProverCircuitData<F, C, D> {
        self.builder.build_prover()
    }

    pub fn build_verifier(self) -> VerifierCircuitData<F, C, D> {
        self.builder.build_verifier()
    }

    /// Build circuit with profiling output. Prints gate counts before building.
    #[cfg(feature = "profile")]
    pub fn build_circuit_profiled(self) -> CircuitData<F, C, D> {
        println!("\n=== Public-batch Gate Instance Counts ===");
        self.builder.print_gate_counts(0);
        self.builder.build()
    }

    /// Returns the current number of gates in the circuit (before building).
    pub fn num_gates(&self) -> usize {
        self.builder.num_gates()
    }

    /// The builder's pre-`build` state.
    pub fn builder(&self) -> &CircuitBuilder<F, D> {
        &self.builder
    }
}

/// Build the public-batch wrapper constraints and register output public inputs.
///
/// Dummy inner proofs (private-batch proofs over all-dummy leaves, identified by
/// `block_hash == 0`) are supported so partial public batches can be padded:
/// - dummies are exempt from asset/fee/block consistency,
/// - header reference values are prover-witnessed, constrained to match every
///   non-dummy inner (`is_real * (field - ref) == 0`) and forced to zero when
///   every inner proof is dummy (`all_dummy * ref == 0`),
/// - dummy inners' exit slots and nullifiers are zeroed in the output, so the
///   on-chain verifier can skip them and a single dummy proof template can be
///   reused across slots without nullifier collisions.
///
/// Unlike the private-batch wrapper there is NO shuffling and NO cross-proof
/// grouping: forwarding stays order-preserving so each inner proof owns a
/// contiguous, attributable segment of the output (required for on-chain
/// per-segment denial). Dummies here serve batch-filling, not privacy.
///
/// Output layout (public-batch):
/// [aggregator_address(4),
///  asset_id(1),
///  volume_fee_bps(1),
///  block_hash(4),
///  block_number(1),
///  total_exit_slots(1),
///  [amount(1), exit_account(4)] * total_exit_slots,
///  nullifier(4) * total_nullifiers]
/// The wrapper logic, written against [`GadgetBuilder`] so the `formal-export` tracing
/// builder can record the exact gadget calls the production `CircuitBuilder` receives.
pub(crate) fn build_public_batch_constraints(
    builder: &mut impl GadgetBuilder<F, D>,
    targets: &PublicBatchCircuitTargets,
    n_inner: usize,
    private_batch_shape: PrivateBatchShape,
) {
    assert!(
        n_inner > 0,
        "public batch requires at least one inner proof"
    );

    let zero = builder.zero();

    let private_batch_pi_len = pbc::private_batch_pi_len(private_batch_shape);
    let private_batch_exit_slots_per_proof =
        pbc::private_batch_exit_slots_count(private_batch_shape);
    let private_batch_nullifiers_per_proof =
        pbc::private_batch_nullifiers_count(private_batch_shape);

    // Convenience: references to each child proof's PI slice
    let private_batch_pi_targets: Vec<&[Target]> = targets
        .private_batch_proofs
        .iter()
        .map(|p| p.public_inputs.as_slice())
        .collect();

    // Runtime shape check: each inner proof's PI slice must match the private-batch
    // PI length derived from `private_batch_shape` before fixed-offset indexing.
    assert!(private_batch_pi_targets
        .iter()
        .all(|pis| pis.len() == private_batch_pi_len));

    // Bind each inner proof's exit-slot header to the configured shape. The PI
    // length alone does not identify the shape (e.g. (N=1, M=5) and (N=6, M=1)
    // are both 37 felts), and a mismatch would reinterpret exit slots as
    // nullifiers in the forwarded regions below.
    let expected_exit_slots =
        builder.constant(F::from_canonical_usize(private_batch_exit_slots_per_proof));
    for pis_i in private_batch_pi_targets.iter().take(n_inner) {
        builder.connect(
            pis_i[pbc::PRIVATE_BATCH_NUM_EXIT_SLOTS_OFFSET],
            expected_exit_slots,
        );
    }

    // -------------------------------------------------------------------------
    // Dummy detection (sentinel: inner block_hash == 0, i.e. an all-dummy
    // private batch, mirroring the leaf-level sentinel one layer down)
    // -------------------------------------------------------------------------
    let dummy_sentinel = [zero, zero, zero, zero];
    let mut is_dummy_flags: Vec<BoolTarget> = Vec::with_capacity(n_inner);
    let mut is_real_flags: Vec<BoolTarget> = Vec::with_capacity(n_inner);
    let mut block_hashes: Vec<[Target; 4]> = Vec::with_capacity(n_inner);
    for pis_i in private_batch_pi_targets.iter().take(n_inner) {
        let block_i: [Target; 4] =
            core::array::from_fn(|j| pis_i[pbc::PRIVATE_BATCH_BLOCK_HASH_OFFSET + j]);
        let is_dummy_i = bytes_digest_eq(builder, block_i, dummy_sentinel);
        let is_real_i = builder.not(is_dummy_i);
        is_dummy_flags.push(is_dummy_i);
        is_real_flags.push(is_real_i);
        block_hashes.push(block_i);
    }

    // -------------------------------------------------------------------------
    // Header consistency against prover-witnessed references.
    // Every real inner proof must match the witnessed references via
    // `is_real * (field - ref) == 0`. When every inner proof is dummy,
    // `all_dummy * ref == 0` forces every reference field to zero so an
    // all-dummy public batch preserves its zero header outputs.
    // -------------------------------------------------------------------------
    let asset_ref = targets.asset_id_ref;
    let fee_ref = targets.volume_fee_bps_ref;
    let block_ref = targets.block_hash_ref;
    let block_number_ref = targets.block_number_ref;

    for (i, pis_i) in private_batch_pi_targets.iter().take(n_inner).enumerate() {
        let is_real_i = is_real_flags[i].target;
        let fields = [
            (pis_i[pbc::PRIVATE_BATCH_ASSET_ID_OFFSET], asset_ref),
            (pis_i[pbc::PRIVATE_BATCH_VOLUME_FEE_BPS_OFFSET], fee_ref),
            (block_hashes[i][0], block_ref[0]),
            (block_hashes[i][1], block_ref[1]),
            (block_hashes[i][2], block_ref[2]),
            (block_hashes[i][3], block_ref[3]),
            (
                pis_i[pbc::PRIVATE_BATCH_BLOCK_NUMBER_OFFSET],
                block_number_ref,
            ),
        ];
        for (value, reference) in fields {
            let diff = builder.sub(value, reference);
            let gated = builder.mul(is_real_i, diff);
            builder.connect(gated, zero);
        }
    }

    let mut all_dummy = is_dummy_flags[0];
    for &is_dummy_i in &is_dummy_flags[1..] {
        all_dummy = builder.and(all_dummy, is_dummy_i);
    }
    for reference in [
        asset_ref,
        fee_ref,
        block_ref[0],
        block_ref[1],
        block_ref[2],
        block_ref[3],
        block_number_ref,
    ] {
        let gated = builder.mul(all_dummy.target, reference);
        builder.connect(gated, zero);
    }

    // -------------------------------------------------------------------------
    // Output PIs
    // -------------------------------------------------------------------------
    let mut output_pis: Vec<Target> = Vec::new();

    // 1) Aggregator address (witness target, 4 felts, 8 bytes/felt)
    output_pis.extend_from_slice(&targets.aggregator_address);

    // 2) Reference header values (shared by all real inners, zero if all-dummy)
    output_pis.push(asset_ref);
    output_pis.push(fee_ref);
    output_pis.extend_from_slice(&block_ref);
    output_pis.push(block_number_ref);

    // 3) Total exit slots across all private-batch proofs (structural constant;
    //    dummy inners contribute zeroed slots that the chain skips)
    let total_exit_slots = n_inner * private_batch_exit_slots_per_proof;
    output_pis.push(builder.constant(F::from_canonical_usize(total_exit_slots)));

    // 4) Forward exit slots from all private-batch proofs.
    //    Each slot is [amount(1), exit_account(4)]. An all-dummy inner private
    //    batch already constrains every exit amount to zero via its 32-bit
    //    amount range checks and zero-input fee inequality, so amounts forward
    //    verbatim. Dummy exit accounts are unconstrained inside the inner proof
    //    and stay masked by `is_real`.
    let exit_slots_start = pbc::private_batch_exit_slots_start();
    for (i, pis_i) in private_batch_pi_targets.iter().take(n_inner).enumerate() {
        let is_real_i = is_real_flags[i].target;
        for slot_idx in 0..private_batch_exit_slots_per_proof {
            let slot_base = exit_slots_start + slot_idx * pbc::PRIVATE_BATCH_EXIT_SLOT_LEN;
            output_pis.push(pis_i[slot_base]);
            for j in 1..pbc::PRIVATE_BATCH_EXIT_SLOT_LEN {
                let forwarded = builder.mul(is_real_i, pis_i[slot_base + j]);
                output_pis.push(forwarded);
            }
        }
    }

    // 5) Forward nullifiers from all private-batch proofs, zeroing dummy inners'
    //    nullifiers. This lets the chain skip them (no storage bloat) and lets a
    //    single dummy proof template fill several slots without collisions. Real
    //    nullifiers are hash outputs and are never zero.
    let nullifiers_start = pbc::private_batch_nullifiers_start(private_batch_shape);
    for (i, pis_i) in private_batch_pi_targets.iter().take(n_inner).enumerate() {
        let is_real_i = is_real_flags[i].target;
        for n_idx in 0..private_batch_nullifiers_per_proof {
            let base = nullifiers_start + n_idx * 4;
            for j in 0..4 {
                let forwarded = builder.mul(is_real_i, pis_i[base + j]);
                output_pis.push(forwarded);
            }
        }
    }

    // Register output public inputs (fixed length for fixed n_inner and private_batch_shape)
    builder.register_public_inputs(&output_pis);
}

#[cfg(test)]
#[path = "tests/circuit_logic.rs"]
mod tests;
