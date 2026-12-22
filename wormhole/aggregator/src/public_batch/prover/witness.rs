//! Witness filling for the public-batch aggregation circuit.
//!
//! Crate-private: callers with untrusted proof vectors must go through
//! [`super::PublicBatchProver::build_witness`], which verifies each inner proof,
//! enforces metadata compatibility, pads only after validation, and rejects
//! all-dummy batches before this helper runs.

use anyhow::{bail, Result};
use plonky2::field::types::Field;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::proof::ProofWithPublicInputs;

use zk_circuits_common::circuit::{C, D, F};
use zk_circuits_common::utils::Digest;

use crate::common::utils::ensure_proof_shape_matches_targets;
use crate::public_batch::circuit::circuit_logic::PublicBatchCircuitTargets;
use crate::public_batch::circuit::constants as pbc;

/// Fill a partial witness for the public-batch aggregation circuit.
///
/// Structural checks only (proof count + shape). Not safe for untrusted inputs
/// on its own — see the module docs.
pub(crate) fn fill_public_batch_witness(
    pw: &mut PartialWitness<F>,
    targets: &PublicBatchCircuitTargets,
    private_batch_proofs: &[ProofWithPublicInputs<F, C, D>],
    aggregator_address: Digest,
) -> Result<()> {
    if private_batch_proofs.len() != targets.private_batch_proofs.len() {
        bail!(
            "public_batch witness fill expected {} private_batch proofs, got {}",
            targets.private_batch_proofs.len(),
            private_batch_proofs.len()
        );
    }

    for (target, value) in targets
        .aggregator_address
        .iter()
        .zip(aggregator_address.iter())
    {
        pw.set_target(*target, *value)?;
    }

    for (i, (proof_t, proof)) in targets
        .private_batch_proofs
        .iter()
        .zip(private_batch_proofs.iter())
        .enumerate()
    {
        // Full proof-shape preflight at this Result boundary: a malformed
        // proof (wrong PI count, truncated FRI query rounds, inconsistent
        // opening vectors, ...) would otherwise panic inside plonky2's
        // witness writer or silently leave targets unset.
        ensure_proof_shape_matches_targets(proof_t, proof, i, "private-batch proof")?;
        pw.set_proof_with_pis_target(proof_t, proof)?;
    }

    let first_real = private_batch_proofs.iter().find(|proof| {
        let block_hash = &proof.public_inputs
            [pbc::PRIVATE_BATCH_BLOCK_HASH_OFFSET..pbc::PRIVATE_BATCH_BLOCK_HASH_OFFSET + 4];
        block_hash.iter().any(|limb| *limb != F::ZERO)
    });

    let (asset_id_ref, volume_fee_bps_ref, block_hash_ref, block_number_ref) = match first_real {
        Some(proof) => {
            let pis = &proof.public_inputs;
            (
                pis[pbc::PRIVATE_BATCH_ASSET_ID_OFFSET],
                pis[pbc::PRIVATE_BATCH_VOLUME_FEE_BPS_OFFSET],
                core::array::from_fn(|j| pis[pbc::PRIVATE_BATCH_BLOCK_HASH_OFFSET + j]),
                pis[pbc::PRIVATE_BATCH_BLOCK_NUMBER_OFFSET],
            )
        }
        None => (F::ZERO, F::ZERO, [F::ZERO; 4], F::ZERO),
    };

    pw.set_target(targets.asset_id_ref, asset_id_ref)?;
    pw.set_target(targets.volume_fee_bps_ref, volume_fee_bps_ref)?;
    for (target, value) in targets.block_hash_ref.iter().zip(block_hash_ref.iter()) {
        pw.set_target(*target, *value)?;
    }
    pw.set_target(targets.block_number_ref, block_number_ref)?;

    Ok(())
}
