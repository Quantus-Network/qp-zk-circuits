//! Witness filling for the public-batch aggregation circuit.
//!
//! [`super::PublicBatchProver::prove_batch`] and
//! [`super::PublicBatchProver::build_witness`] verify each inner proof, enforce
//! metadata compatibility, reject all-dummy batches and pad the inputs before
//! this crate-private helper runs.

use anyhow::{bail, Result};
use plonky2::field::types::Field;
#[cfg(feature = "gpu")]
use plonky2::iop::target::Target;
use plonky2::iop::witness::WitnessWrite;
use plonky2::plonk::proof::ProofWithPublicInputs;

use zk_circuits_common::circuit::{C, D, F};
use zk_circuits_common::utils::Digest;

use crate::common::utils::ensure_proof_shape_matches_targets;
use crate::public_batch::circuit::circuit_logic::PublicBatchCircuitTargets;
use crate::public_batch::circuit::constants as pbc;

/// Write private-batch proofs and the aggregator address through a witness writer.
///
/// Structural checks only (proof count + shape). Not safe for untrusted inputs
/// on its own — see the module docs.
pub(crate) fn fill_public_batch_witness<'a, I>(
    pw: &mut impl WitnessWrite<F>,
    targets: &PublicBatchCircuitTargets,
    private_batch_proofs: I,
    aggregator_address: Digest,
) -> Result<()>
where
    I: IntoIterator<Item = &'a ProofWithPublicInputs<F, C, D>>,
    I::IntoIter: ExactSizeIterator,
{
    let private_batch_proofs = private_batch_proofs.into_iter();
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

    let mut first_real: Option<&ProofWithPublicInputs<F, C, D>> = None;
    for (i, (proof_t, proof)) in targets
        .private_batch_proofs
        .iter()
        .zip(private_batch_proofs)
        .enumerate()
    {
        // Full proof-shape preflight at this Result boundary: a malformed
        // proof (wrong PI count, truncated FRI query rounds, inconsistent
        // opening vectors, ...) would otherwise panic inside plonky2's
        // witness writer or silently leave targets unset.
        ensure_proof_shape_matches_targets(proof_t, proof, i, "private-batch proof")?;
        pw.set_proof_with_pis_target(proof_t, proof)?;

        if first_real.is_none() {
            let block_hash = &proof.public_inputs
                [pbc::PRIVATE_BATCH_BLOCK_HASH_OFFSET..pbc::PRIVATE_BATCH_BLOCK_HASH_OFFSET + 4];
            if block_hash.iter().any(|limb| *limb != F::ZERO) {
                first_real = Some(proof);
            }
        }
    }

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

/// Collects the input targets assigned by public-batch witness filling.
#[cfg(feature = "gpu")]
pub(super) fn public_batch_input_targets(
    targets: &PublicBatchCircuitTargets,
    dummy_proof: &ProofWithPublicInputs<F, C, D>,
) -> Result<Vec<Target>> {
    struct InputTargets(Vec<Target>);

    impl WitnessWrite<F> for InputTargets {
        fn set_target(&mut self, target: Target, _value: F) -> Result<()> {
            self.0.push(target);
            Ok(())
        }
    }

    let mut inputs = InputTargets(Vec::new());
    let proofs = (0..targets.private_batch_proofs.len()).map(|_| dummy_proof);
    fill_public_batch_witness(
        &mut inputs,
        targets,
        proofs,
        targets.aggregator_address.map(|_| F::ZERO),
    )?;
    Ok(inputs.0)
}
