//! Public-batch aggregation prover.
//!
//! The private-batch verifier key is baked in as constants at circuit build time to prevent
//! verifier key substitution attacks. The public-batch circuit (and its prover-only data)
//! is always rebuilt from source rather than loaded from a serialized artifact; see
//! [`PublicBatchProver::new_from_bytes`].

use super::backend::ProvingBackend;
use anyhow::{anyhow, bail, Context, Result};
use plonky2::field::types::PrimeField64;
#[cfg(feature = "std")]
use plonky2::{
    iop::witness::PartialWitness,
    plonk::{
        circuit_data::{
            CircuitConfig, CircuitData, CommonCircuitData, VerifierCircuitData,
            VerifierOnlyCircuitData,
        },
        proof::ProofWithPublicInputs,
    },
};
use qp_wormhole_inputs::{
    validate_public_batch_arity, BytesDigest, PrivateBatchPublicInputs, PrivateBatchShape,
};
use std::sync::Arc;

#[cfg(feature = "std")]
use std::path::Path;

use zk_circuits_common::{
    circuit::{wormhole_public_batch_circuit_config, C, D, F},
    utils::{bytes_to_digest, Digest},
};

#[cfg(feature = "std")]
use crate::common::utils::read_artifact_file;
use crate::{
    common::utils::{
        canonical_leaf_verifier_data, ensure_proof_public_input_len,
        load_canonical_private_batch_verifier_data,
    },
    public_batch::{
        circuit::{
            circuit_logic::{PublicBatchCircuit, PublicBatchCircuitTargets},
            constants::private_batch_pi_len,
        },
        prover::witness::fill_public_batch_witness,
    },
};

/// GPU resource preparation and CPU witness execution settings.
#[cfg(feature = "gpu")]
#[derive(Clone, Copy, Debug)]
pub struct GpuProvingOptions {
    pub preparation: qp_wormhole_gpu::PreparationOptions,
    /// Number of witness workers when `gpu-parallel-witness` is enabled.
    /// Defaults to `std::thread::available_parallelism()`, or one if unavailable.
    /// Must be positive when parallel witness generation is enabled.
    pub witness_workers: usize,
}

#[cfg(feature = "gpu")]
impl Default for GpuProvingOptions {
    fn default() -> Self {
        Self {
            preparation: qp_wormhole_gpu::PreparationOptions::default(),
            witness_workers: std::thread::available_parallelism()
                .map(|count| count.get())
                .unwrap_or(1),
        }
    }
}

#[cfg(feature = "gpu")]
impl GpuProvingOptions {
    pub(super) fn validate(&self) -> Result<()> {
        #[cfg(feature = "gpu-parallel-witness")]
        anyhow::ensure!(
            self.witness_workers > 0,
            "witness worker count must be nonzero"
        );
        Ok(())
    }
}

#[derive(Debug)]
pub struct PublicBatchInputs {
    pub proofs: Vec<ProofWithPublicInputs<F, C, D>>,
    pub aggregator_address: BytesDigest,
}

#[derive(Debug)]
pub struct PublicBatchProver {
    /// Immutable proving data shared with the selected backend.
    pub circuit_data: Arc<CircuitData<F, C, D>>,
    backend: ProvingBackend,
    targets: PublicBatchCircuitTargets,
    num_private_batch_proofs: usize,
    private_batch_shape: PrivateBatchShape,
    /// Dummy private-batch proof (over all-dummy leaves, `block_hash == 0`) used to
    /// pad partial public batches. The circuit zeroes dummy inners' exit slots and
    /// nullifiers, so one template can fill several slots without collisions.
    dummy_proof_template: ProofWithPublicInputs<F, C, D>,
    /// Private-batch verifier data, kept so `build_witness` can cheaply verify
    /// each supplied inner proof before starting the expensive proving run.
    private_batch_verifier: VerifierCircuitData<F, C, D>,
}

impl PublicBatchProver {
    /// Build a fresh public-batch aggregation prover from circuit definitions.
    ///
    /// In production, prefer `new_from_binaries_dir(...)` to load prebuilt circuits.
    /// Returns an error when either proof count is outside the supported range,
    /// or when `dummy_proof_template` is not a valid all-dummy private-batch
    /// proof (zero block-hash sentinel and zero payouts).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        public_batch_circuit_config: CircuitConfig,
        private_batch_common: CommonCircuitData<F, D>,
        private_batch_verifier_only: &VerifierOnlyCircuitData<C, D>,
        num_private_batch_proofs: usize,
        private_batch_shape: PrivateBatchShape,
        dummy_proof_template: ProofWithPublicInputs<F, C, D>,
    ) -> Result<Self> {
        private_batch_shape.validate()?;
        validate_public_batch_arity(num_private_batch_proofs, "num_private_batch_proofs")?;

        let private_batch_verifier_data = VerifierCircuitData {
            verifier_only: private_batch_verifier_only.clone(),
            common: private_batch_common.clone(),
        };

        // Enforce the same template invariant as the byte-loading constructors:
        // `prove_batch` clones this template into every padded slot, and the
        // circuit only zeroes a slot's exits/nullifiers when its block_hash is
        // the zero sentinel — a caller-supplied REAL proof here would be
        // forwarded as a legitimate batch member (#97026). The template is a
        // genuine proof of the inner circuit, so its decoded shape also pins
        // `private_batch_shape` to the verifier before the circuit is built.
        verify_dummy_private_batch_template(
            &dummy_proof_template,
            &private_batch_verifier_data,
            private_batch_shape,
        )?;

        // Proof-count bounds are enforced by PublicBatchCircuit::new.
        let public_batch_circuit = PublicBatchCircuit::new(
            public_batch_circuit_config,
            private_batch_common,
            private_batch_verifier_only,
            num_private_batch_proofs,
            private_batch_shape,
        )?;

        let targets = public_batch_circuit.targets();
        let circuit_data = public_batch_circuit.build_circuit();

        Ok(Self {
            circuit_data: Arc::new(circuit_data),
            backend: ProvingBackend::Cpu,
            targets,
            num_private_batch_proofs,
            private_batch_shape,
            dummy_proof_template,
            private_batch_verifier: private_batch_verifier_data,
        })
    }

    /// Create a public-batch prover from serialized bytes.
    ///
    /// The public-batch circuit itself (including its `ProverOnlyCircuitData`)
    /// is always rebuilt from source rather than deserialized: prover-only data
    /// decides which witness wires are exposed as public inputs, so a poisoned
    /// prover artifact could exfiltrate witness data through the proof's
    /// public-input list. The full circuit build was already required here to
    /// pin the loaded artifacts, so rebuilding adds no extra cost.
    pub fn new_from_bytes(
        private_batch_common_bytes: &[u8],
        private_batch_verifier_only_bytes: &[u8],
        dummy_private_batch_proof_bytes: &[u8],
        num_private_batch_proofs: usize,
        private_batch_shape: PrivateBatchShape,
    ) -> Result<Self> {
        // Validate batch counts at the public byte-loading boundary so a zero or
        // oversized config returns an error instead of panicking inside the
        // circuit builder (#97027, #97070).
        private_batch_shape.validate()?;
        validate_public_batch_arity(num_private_batch_proofs, "num_private_batch_proofs")?;

        // 1) Load and pin private-batch verifier data to the canonical circuit.
        let private_batch_verifier_data = load_canonical_private_batch_verifier_data(
            private_batch_common_bytes,
            private_batch_verifier_only_bytes,
            &canonical_leaf_verifier_data(),
            private_batch_shape,
        )?;

        // Ensure the loaded private-batch artifact's public-input shape matches the
        // caller-supplied shape before building the public-batch circuit, which
        // indexes fixed offsets derived from that shape (#97071).
        let expected_l0_pi_len = private_batch_pi_len(private_batch_shape);
        if private_batch_verifier_data.common.num_public_inputs != expected_l0_pi_len {
            bail!(
                "private-batch common data has {} public inputs, expected {} for private_batch_shape={:?}; \
                 refusing to build a public-batch circuit over an inconsistent private-batch artifact",
                private_batch_verifier_data.common.num_public_inputs,
                expected_l0_pi_len,
                private_batch_shape,
            );
        }

        // 2) Load the dummy private-batch proof template used to pad partial batches
        let dummy_proof_template = ProofWithPublicInputs::<F, C, D>::from_bytes(
            dummy_private_batch_proof_bytes.to_vec(),
            &private_batch_verifier_data.common,
        )
        .map_err(|e| anyhow!("failed to deserialize dummy private-batch proof: {}", e))?;

        // Verify the template is a valid all-dummy private-batch proof (zero
        // block-hash sentinel and zero forwarded payouts) so a poisoned padding
        // template cannot inject real exits into partial public batches (#97026).
        // Its decoded shape also pins `private_batch_shape` to the verifier,
        // which the PI length check above cannot do on its own.
        verify_dummy_private_batch_template(
            &dummy_proof_template,
            &private_batch_verifier_data,
            private_batch_shape,
        )?;

        // 3) Rebuild the canonical public-batch circuit from source. Its prover
        // data is used directly instead of loading a serialized prover artifact.
        let circuit = PublicBatchCircuit::new(
            wormhole_public_batch_circuit_config(),
            private_batch_verifier_data.common.clone(),
            &private_batch_verifier_data.verifier_only,
            num_private_batch_proofs,
            private_batch_shape,
        )?;
        let targets = circuit.targets();
        let circuit_data = circuit.build_circuit();

        Ok(Self {
            circuit_data: Arc::new(circuit_data),
            backend: ProvingBackend::Cpu,
            targets,
            num_private_batch_proofs,
            private_batch_shape,
            dummy_proof_template,
            private_batch_verifier: private_batch_verifier_data,
        })
    }

    #[cfg(feature = "std")]
    pub fn new_from_files(
        private_batch_common_path: &Path,
        private_batch_verifier_path: &Path,
        dummy_private_batch_proof_path: &Path,
        num_private_batch_proofs: usize,
        private_batch_shape: PrivateBatchShape,
    ) -> Result<Self> {
        let private_batch_common_bytes = read_artifact_file(private_batch_common_path)
            .with_context(|| format!("Failed to read {:?}", private_batch_common_path))?;
        let private_batch_verifier_only_bytes = read_artifact_file(private_batch_verifier_path)
            .with_context(|| format!("Failed to read {:?}", private_batch_verifier_path))?;
        let dummy_private_batch_proof_bytes = read_artifact_file(dummy_private_batch_proof_path)
            .with_context(|| format!("Failed to read {:?}", dummy_private_batch_proof_path))?;

        Self::new_from_bytes(
            &private_batch_common_bytes,
            &private_batch_verifier_only_bytes,
            &dummy_private_batch_proof_bytes,
            num_private_batch_proofs,
            private_batch_shape,
        )
    }

    /// Convenience constructor from a generated binaries directory.
    ///
    /// Expected files:
    /// - `private_batch_common.bin`             (private-batch common)
    /// - `private_batch_verifier.bin`           (private-batch verifier-only)
    /// - `dummy_private_batch_proof.bin`        (padding template)
    /// - `config.json`
    ///
    /// The public-batch circuit itself is rebuilt from source (see
    /// [`Self::new_from_bytes`]); no `public_batch_prover.bin` or
    /// `public_batch_common.bin` is read.
    #[cfg(feature = "std")]
    pub fn new_from_binaries_dir(bins_dir: &Path) -> Result<Self> {
        let bins_config = crate::config::CircuitBinsConfig::load(bins_dir)?;

        let num_private_batch_proofs = bins_config.num_private_batch_proofs.ok_or_else(|| {
            anyhow!(
                "config is missing num_private_batch_proofs. Regenerate binaries with num_private_batch_proofs set."
            )
        })?;

        Self::new_from_files(
            &bins_dir.join("private_batch_common.bin"),
            &bins_dir.join("private_batch_verifier.bin"),
            &bins_dir.join("dummy_private_batch_proof.bin"),
            num_private_batch_proofs,
            bins_config.private_batch_shape(),
        )
    }

    pub fn num_private_batch_proofs(&self) -> usize {
        self.num_private_batch_proofs
    }

    /// Common circuit data of the private-batch (inner) circuit, e.g. for
    /// deserializing client proof submissions.
    pub fn private_batch_common(&self) -> &CommonCircuitData<F, D> {
        &self.private_batch_verifier.common
    }

    /// Prove one public batch from private-batch aggregated proofs.
    ///
    /// Validates and pads the inputs, then proves the circuit with the backend
    /// selected during initialization.
    /// CPU proving is the default.
    pub fn prove_batch(&self, inputs: PublicBatchInputs) -> Result<ProofWithPublicInputs<F, C, D>> {
        #[cfg(feature = "gpu")]
        let admission = crate::profiling::HostOperation::new("admission");
        let (proofs, aggregator_address) = self.prepare_inputs(inputs)?;
        #[cfg(feature = "gpu")]
        drop(admission);
        self.backend
            .prove(
                &self.circuit_data,
                &self.targets,
                proofs,
                aggregator_address,
            )
            .context("Failed to prove public-batch aggregation circuit")
    }

    /// Prepare and select GPU proving before sharing this prover with workers.
    /// Fixed resources, a witness executor and one reusable workspace are retained
    /// across calls. Witness generation and GPU proving are each serialized.
    /// Witness generation for one call can overlap GPU proving for another call.
    ///
    /// At most one subsequent witness is generated or held while another proof
    /// uses the GPU workspace. Further callers wait before dense witness allocation.
    /// Callers control queued requests and the memory retained by their input data.
    ///
    /// Preparation/proving failures return errors, not CPU fallback.
    /// Validation failures leave the existing backend unchanged. Re-preparation
    /// releases an existing GPU backend first; if rebuilding fails, proving
    /// returns an unavailable error until a later `with_gpu` call succeeds.
    /// The CPU circuit is always retained.
    /// The previous GPU backend is released even when switching adapters;
    /// waiting for its device cleanup can block for up to 30 seconds.
    #[cfg(feature = "gpu")]
    pub fn with_gpu(
        &mut self,
        context: Arc<qp_wormhole_gpu::DeviceContext>,
        options: GpuProvingOptions,
    ) -> Result<()> {
        options.validate()?;
        qp_wormhole_gpu::PreparedCircuit::validate_preparation(
            &context,
            &self.circuit_data,
            options.preparation,
        )?;
        let input_targets =
            super::witness::public_batch_input_targets(&self.targets, &self.dummy_proof_template)?;
        let circuit = Arc::clone(&self.circuit_data);
        self.backend.replace_gpu(&context, || {
            super::backend::GpuBackend::prepare(
                circuit,
                input_targets,
                Arc::clone(&context),
                options,
            )
        })
    }

    /// Fill a fresh partial witness from private-batch aggregated proofs.
    ///
    /// Partial batches are padded with the dummy private-batch proof template.
    /// The circuit exempts dummies (`block_hash == 0`) from metadata consistency
    /// and zeroes their forwarded exit slots and nullifiers.
    ///
    /// Fails fast (milliseconds, before the tens-of-seconds proving run) on inputs
    /// the public-batch circuit could never prove or that could never settle:
    /// each supplied proof is cryptographically verified against the pinned
    /// private-batch verifier, non-dummy proofs must share one (block hash,
    /// asset id, fee) triple — the cross-proof consistency the circuit
    /// enforces — and at least one supplied proof must be real (non-dummy),
    /// since an all-dummy batch produces a proof with zero block references
    /// that settles nothing. Proofs arriving via [`crate::pool::ProofPool`]
    /// already satisfy all of these by construction; this protects services
    /// that feed untrusted proof vectors to the prover directly.
    ///
    /// Non-consuming: each call fills a fresh witness against the circuit
    /// built at construction, so one prover instance can prove any number of
    /// batches without paying the circuit build again.
    ///
    /// Assigns the supplied proofs and aggregator address. The proving backend
    /// still needs to generate the remaining witness values before proving.
    /// Callers using a custom backend should verify its resulting proof with
    /// [`Self::verifier_data`]; this method only prepares the partial witness.
    pub fn build_witness(&self, inputs: PublicBatchInputs) -> Result<PartialWitness<F>> {
        let (proofs, aggregator_address) = self.prepare_inputs(inputs)?;
        let mut partial_witness = PartialWitness::new();
        fill_public_batch_witness(
            &mut partial_witness,
            &self.targets,
            &proofs,
            aggregator_address,
        )?;

        Ok(partial_witness)
    }

    /// Verifier data of the circuit built at construction. Built from source,
    /// so it is canonical by construction — usable for pinning artifact bytes.
    pub fn verifier_data(&self) -> VerifierCircuitData<F, C, D> {
        self.circuit_data.verifier_data()
    }

    fn prepare_inputs(
        &self,
        inputs: PublicBatchInputs,
    ) -> Result<(Vec<ProofWithPublicInputs<F, C, D>>, Digest)> {
        let mut proofs = inputs.proofs;
        let aggregator_address = bytes_to_digest(inputs.aggregator_address);

        preflight_private_batch_proofs(
            &proofs,
            self.num_private_batch_proofs,
            &self.private_batch_verifier,
            self.private_batch_shape,
        )?;

        // Preserve proof order and fill the remaining slots with the dummy template.
        let num_dummies_needed = self.num_private_batch_proofs - proofs.len();
        for _ in 0..num_dummies_needed {
            proofs.push(self.dummy_proof_template.clone());
        }

        Ok((proofs, aggregator_address))
    }
}

/// Admission checks for a caller-supplied private-batch proof vector: count
/// bounds (non-empty, at most `num_private_batch_proofs`), public-input
/// shape, cryptographic verification against the pinned private-batch
/// verifier, and cross-proof batch compatibility.
///
/// Everything here is derived from the verifier data alone — no circuit
/// targets — so it can run before any circuit construction, and a known-bad
/// request costs milliseconds (audit finding: these admission checks used to
/// run only after `PublicBatchProver::new`).
/// [`PublicBatchProver::build_witness`] runs the same checks so direct prover
/// users remain covered.
pub(crate) fn preflight_private_batch_proofs(
    proofs: &[ProofWithPublicInputs<F, C, D>],
    num_private_batch_proofs: usize,
    private_batch_verifier: &VerifierCircuitData<F, C, D>,
    private_batch_shape: PrivateBatchShape,
) -> Result<()> {
    if proofs.is_empty() {
        bail!("no private-batch proofs to aggregate");
    }
    if proofs.len() > num_private_batch_proofs {
        bail!(
            "Expected at most {} private-batch proofs, but got {}",
            num_private_batch_proofs,
            proofs.len()
        );
    }

    // The circuit's proof targets are allocated from this same common data,
    // so this matches the shape the witness filler reads off the targets.
    let expected_pi_len = private_batch_verifier.common.num_public_inputs;
    for (index, proof) in proofs.iter().enumerate() {
        ensure_proof_public_input_len(proof, expected_pi_len, "private-batch proof")
            .with_context(|| format!("private-batch proof {} is malformed", index))?;
        ensure_private_batch_shape(&proof.public_inputs, private_batch_shape)
            .with_context(|| format!("private-batch proof {} is malformed", index))?;
        private_batch_verifier.verify(proof.clone()).map_err(|e| {
            anyhow!(
                "private-batch proof {} failed verification against the pinned \
                 private-batch verifier: {}",
                index,
                e
            )
        })?;
    }

    ensure_private_batch_compatible(proofs)
}

/// Check that a set of private-batch proofs is mutually compatible under the
/// public-batch circuit's cross-proof constraints, so an incompatible batch is
/// rejected at admission time instead of failing after a full proving run:
/// non-dummy proofs (`block_hash != 0`) must share one block hash, asset id,
/// and volume fee; dummy proofs are exempt. At least one proof must be
/// non-dummy: an all-dummy batch carries zero block references and settles
/// nothing on-chain.
///
/// NOTE: keep in lockstep with the circuit's cross-proof constraints
/// (`public_batch::circuit::circuit_logic`). The circuit remains the enforcer;
/// this only improves failure latency and error quality. Mirrors
/// `ensure_leaf_batch_compatible` one layer down.
fn ensure_private_batch_compatible(proofs: &[ProofWithPublicInputs<F, C, D>]) -> Result<()> {
    use crate::public_batch::circuit::constants::{
        PRIVATE_BATCH_ASSET_ID_OFFSET, PRIVATE_BATCH_BLOCK_HASH_OFFSET,
        PRIVATE_BATCH_BLOCK_NUMBER_OFFSET, PRIVATE_BATCH_VOLUME_FEE_BPS_OFFSET,
    };

    struct InnerMeta {
        asset_id: u64,
        volume_fee_bps: u64,
        block_hash: [u64; 4],
        block_number: u64,
    }
    // PI lengths were validated by the caller.
    let metas: Vec<InnerMeta> = proofs
        .iter()
        .map(|proof| InnerMeta {
            asset_id: proof.public_inputs[PRIVATE_BATCH_ASSET_ID_OFFSET].to_canonical_u64(),
            volume_fee_bps: proof.public_inputs[PRIVATE_BATCH_VOLUME_FEE_BPS_OFFSET]
                .to_canonical_u64(),
            block_hash: core::array::from_fn(|i| {
                proof.public_inputs[PRIVATE_BATCH_BLOCK_HASH_OFFSET + i].to_canonical_u64()
            }),
            block_number: proof.public_inputs[PRIVATE_BATCH_BLOCK_NUMBER_OFFSET].to_canonical_u64(),
        })
        .collect();

    let mut reference: Option<(usize, &InnerMeta)> = None;
    for (idx, meta) in metas.iter().enumerate() {
        if meta.block_hash == [0u64; 4] {
            continue; // all-dummy sentinel: exempt from consistency checks
        }
        match reference {
            None => reference = Some((idx, meta)),
            Some((ref_idx, reference)) => {
                if meta.block_hash != reference.block_hash {
                    bail!(
                        "private-batch proof {} is for a different block than proof {}; \
                         all non-dummy proofs in a public batch must share one block hash",
                        idx,
                        ref_idx
                    );
                }
                if meta.block_number != reference.block_number {
                    bail!(
                        "private-batch proof {} has block_number={}, but proof {} has block_number={}; \
                         all non-dummy proofs in a public batch must share one block number",
                        idx,
                        meta.block_number,
                        ref_idx,
                        reference.block_number
                    );
                }
                if meta.asset_id != reference.asset_id {
                    bail!(
                        "private-batch proof {} has asset_id={}, but proof {} has asset_id={}; \
                         all non-dummy proofs in a public batch must share one asset",
                        idx,
                        meta.asset_id,
                        ref_idx,
                        reference.asset_id
                    );
                }
                if meta.volume_fee_bps != reference.volume_fee_bps {
                    bail!(
                        "private-batch proof {} has volume_fee_bps={}, but proof {} has volume_fee_bps={}; \
                         all non-dummy proofs in a public batch must share one fee rate",
                        idx,
                        meta.volume_fee_bps,
                        ref_idx,
                        reference.volume_fee_bps
                    );
                }
            }
        }
    }
    // No non-dummy reference found: an all-dummy batch yields a public proof
    // with zero block references that the chain rejects, so proving it only
    // burns the proving window. The pool enforces this at admission
    // (`ProofPool::push`); this guards the direct prover API against
    // untrusted proof vectors.
    if reference.is_none() {
        bail!(
            "every supplied private-batch proof is all-dummy (block_hash == 0): \
             such a batch settles nothing on-chain; supply at least one real \
             private-batch proof"
        );
    }
    Ok(())
}

/// Check that a private-batch proof's public inputs decode to exactly the
/// configured shape. The PI length alone does not identify the shape (e.g.
/// `(N=1, M=5)` and `(N=6, M=1)` both have 37 felts), so a proof from a
/// same-length private-batch circuit of a different shape would otherwise
/// have its exit slots reinterpreted as nullifiers. The public-batch circuit
/// enforces the same header binding; this rejects the mismatch before proving.
pub(crate) fn ensure_private_batch_shape(
    public_inputs: &[F],
    expected: PrivateBatchShape,
) -> Result<()> {
    let u64s: Vec<u64> = public_inputs.iter().map(|f| f.to_canonical_u64()).collect();
    let actual = qp_wormhole_inputs::private_batch_shape_from_pis(&u64s)
        .context("failed to decode private-batch proof shape")?;
    if actual != expected {
        bail!(
            "private-batch proof has shape {:?}, but the public batch is configured for {:?}",
            actual,
            expected
        );
    }
    Ok(())
}

/// Verify that the dummy private-batch proof template is a valid all-dummy
/// private-batch proof of the configured shape, carrying the zero block-hash
/// sentinel and zero forwarded payouts, so poisoned padding cannot inject real
/// exits into partial public batches (#97026).
///
/// `pub(crate)` so [`crate::aggregator::PublicBatchAggregator`] can validate the
/// template once at construction and pin it for every later `prove_batch`,
/// instead of re-reading a mutable artifact path.
pub(crate) fn verify_dummy_private_batch_template(
    template: &ProofWithPublicInputs<F, C, D>,
    private_batch_verifier: &VerifierCircuitData<F, C, D>,
    private_batch_shape: PrivateBatchShape,
) -> Result<()> {
    // Check the sentinel first (cheap, independently testable, and
    // attributable), mirroring `verify_dummy_leaf_template`; a template is
    // only acceptable if BOTH the sentinel and cryptographic verification
    // pass.
    let u64s: Vec<u64> = template
        .public_inputs
        .iter()
        .map(|f| f.to_canonical_u64())
        .collect();
    let pis = PrivateBatchPublicInputs::try_from_u64_slice(&u64s)
        .context("failed to parse dummy private-batch proof public inputs")?;

    // The template is a genuine proof of the inner circuit, so its decoded
    // shape pins the configured shape to the verifier: the PI length alone
    // cannot (e.g. (N=1, M=5) and (N=6, M=1) are both 37 felts).
    let template_shape = PrivateBatchShape::new(pis.nullifiers.len(), pis.account_data.len());
    if template_shape != private_batch_shape {
        bail!(
            "dummy private-batch proof template has shape {:?}, but the public batch is \
             configured for {:?}",
            template_shape,
            private_batch_shape
        );
    }

    if pis.block_data.block_hash != BytesDigest::default() {
        bail!(
            "dummy private-batch proof template has non-zero block_hash {:?}; \
             padding templates must carry the all-zero block-hash sentinel",
            pis.block_data.block_hash
        );
    }
    for (i, slot) in pis.account_data.iter().enumerate() {
        if slot.output_amount != 0 {
            bail!(
                "dummy private-batch proof template forwards non-zero payout at slot {} ({}); \
                 padding templates must contribute zero to every exit slot",
                i,
                slot.output_amount
            );
        }
        if slot.exit_account != BytesDigest::default() {
            bail!(
                "dummy private-batch proof template has non-zero exit account at slot {}; \
                 padding templates must carry the canonical all-zero exit account so \
                 padded slots stay indistinguishable from unused ones (the private-batch \
                 circuit masks dummy exits to zero, so a canonical-circuit template can \
                 never trip this; it guards templates from variant circuits)",
                i
            );
        }
    }

    private_batch_verifier
        .verify(template.clone())
        .map_err(|e| {
            anyhow!(
                "dummy private-batch proof template failed verification: {}",
                e
            )
        })?;

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::private_batch::circuit::circuit_logic::PrivateBatchCircuit;
    use crate::private_batch::prover::{PrivateBatchInputs, PrivateBatchProver};
    use plonky2::field::types::Field;
    use qp_wormhole_inputs::{
        WithdrawalOutput, MAX_PROOF_COUNT, MAX_PUBLIC_BATCH_ARITY, PUBLIC_INPUTS_FELTS_LEN,
    };
    use test_helpers::fake_leaf::{build_fake_leaf_circuit, prove_fake_leaf};
    use zk_circuits_common::circuit::{wormhole_private_batch_circuit_config, F};

    /// One leaf, one exit slot: the smallest private batch these tests need.
    const SHAPE: PrivateBatchShape = PrivateBatchShape::new(1, 1);

    #[test]
    fn direct_constructors_reject_oversized_counts() {
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let fake_proof = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);

        let err = PrivateBatchProver::new(
            wormhole_private_batch_circuit_config(),
            leaf.common.clone(),
            &leaf.verifier_only,
            PrivateBatchShape::new(MAX_PROOF_COUNT + 1, 1),
            fake_proof.clone(),
        )
        .expect_err("oversized direct private-batch prover count must be rejected");
        assert!(err.to_string().contains("exceeds maximum"));

        let err = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            leaf.common.clone(),
            &leaf.verifier_only,
            MAX_PUBLIC_BATCH_ARITY + 1,
            SHAPE,
            fake_proof,
        )
        .expect_err("oversized direct public-batch prover count must be rejected");
        assert!(err.to_string().contains("exceeds maximum"));

        let err = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            PrivateBatchShape::new(MAX_PROOF_COUNT + 1, 1),
        )
        .err()
        .expect("oversized private-batch count must be rejected");
        assert!(err.to_string().contains("exceeds maximum"));

        let err = PublicBatchCircuit::new(
            wormhole_public_batch_circuit_config(),
            leaf.common.clone(),
            &leaf.verifier_only,
            MAX_PUBLIC_BATCH_ARITY + 1,
            SHAPE,
        )
        .err()
        .expect("oversized public-batch count must be rejected");
        assert!(err.to_string().contains("exceeds maximum"));
    }

    /// A genuine all-dummy private-batch proof over the fake leaf circuit:
    /// the only template the (now-validating) direct constructor accepts.
    ///
    /// Built the way production builds its padding template (the
    /// circuit-build path): fill the witness with explicit dummy leaves and
    /// prove directly. It cannot go through `PrivateBatchProver::aggregate`,
    /// which rejects all-dummy leaf batches.
    fn make_all_dummy_private_batch_template(
        leaf: &plonky2::plonk::circuit_data::CircuitData<F, C, D>,
        fake_leaf_proof: &ProofWithPublicInputs<F, C, D>,
    ) -> ProofWithPublicInputs<F, C, D> {
        make_all_dummy_private_batch_template_of_shape(leaf, fake_leaf_proof, SHAPE)
    }

    fn make_all_dummy_private_batch_template_of_shape(
        leaf: &plonky2::plonk::circuit_data::CircuitData<F, C, D>,
        fake_leaf_proof: &ProofWithPublicInputs<F, C, D>,
        shape: PrivateBatchShape,
    ) -> ProofWithPublicInputs<F, C, D> {
        use plonky2::iop::witness::PartialWitness;
        use zk_circuits_common::utils::bytes_to_digest;

        let circuit = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            shape,
        )
        .unwrap();
        let targets = circuit.targets();
        let circuit_data = circuit.build_circuit();

        let pre_images = (0..shape.num_leaf_proofs)
            .map(|_| bytes_to_digest(crate::dummy_proof::generate_random_nullifier_preimage()))
            .collect::<Vec<_>>();
        let mut pw = PartialWitness::new();
        crate::private_batch::prover::fill_private_batch_witness(
            &mut pw,
            &targets,
            &vec![fake_leaf_proof.clone(); shape.num_leaf_proofs],
            &vec![WithdrawalOutput::default(); shape.num_exit_slots],
            0,
            &pre_images,
        )
        .unwrap();
        circuit_data.prove(pw).unwrap()
    }

    #[test]
    fn commit_rejects_malformed_private_batch_pi_without_panicking() {
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let fake_proof = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();

        let template = make_all_dummy_private_batch_template(&leaf, &fake_proof);
        let prover = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            1,
            SHAPE,
            template,
        )
        .unwrap();

        let mut malformed = fake_proof;
        malformed.public_inputs.pop();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prover.prove_batch(PublicBatchInputs {
                proofs: vec![malformed],
                aggregator_address: BytesDigest::default(),
            })
        }));
        assert!(
            result.is_ok(),
            "prove_batch must not panic on malformed PI length"
        );
        let err = result.unwrap().unwrap_err();
        assert!(err
            .to_string()
            .contains("private-batch proof 0 is malformed"));
    }

    /// A genuine private-batch proof (over the fake leaf circuit) aggregating a
    /// single leaf with the given public inputs.
    fn make_private_batch_proof(
        leaf: &plonky2::plonk::circuit_data::CircuitData<F, C, D>,
        dummy_leaf: &ProofWithPublicInputs<F, C, D>,
        leaf_pis: [F; PUBLIC_INPUTS_FELTS_LEN],
        leaf_targets: &[plonky2::iop::target::Target; PUBLIC_INPUTS_FELTS_LEN],
    ) -> ProofWithPublicInputs<F, C, D> {
        let real_leaf = prove_fake_leaf(leaf, leaf_targets, leaf_pis);
        PrivateBatchProver::new(
            wormhole_private_batch_circuit_config(),
            leaf.common.clone(),
            &leaf.verifier_only,
            SHAPE,
            dummy_leaf.clone(),
        )
        .unwrap()
        .aggregate(PrivateBatchInputs {
            leaf_proofs: vec![real_leaf],
            outputs: vec![],
            volume_fee_bps: 0,
        })
        .unwrap()
    }

    #[cfg(feature = "gpu")]
    pub(crate) fn gpu_fixture() -> (
        PublicBatchProver,
        ProofWithPublicInputs<F, C, D>,
        VerifierCircuitData<F, C, D>,
    ) {
        let (prover, mut inners, verifier) = gpu_fixture_with_arity(1, 1);
        (prover, inners.pop().unwrap(), verifier)
    }

    /// A public-batch prover with `num_private_batch_proofs` slots over the
    /// fake leaf circuit, plus `num_inner_proofs` genuine single-leaf
    /// private-batch proofs sharing one block hash with distinct nullifiers.
    #[cfg(feature = "gpu")]
    pub(crate) fn gpu_fixture_with_arity(
        num_private_batch_proofs: usize,
        num_inner_proofs: usize,
    ) -> (
        PublicBatchProver,
        Vec<ProofWithPublicInputs<F, C, D>>,
        VerifierCircuitData<F, C, D>,
    ) {
        use crate::private_batch::circuit::constants::{BLOCK_HASH_START, NULLIFIER_START};
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();
        let template = make_all_dummy_private_batch_template(&leaf, &dummy_leaf);
        let inners = (0..num_inner_proofs)
            .map(|i| {
                let mut pis = [F::ZERO; PUBLIC_INPUTS_FELTS_LEN];
                pis[BLOCK_HASH_START] = F::ONE;
                pis[NULLIFIER_START] = F::from_canonical_usize(i + 1);
                make_private_batch_proof(&leaf, &dummy_leaf, pis, &leaf_targets)
            })
            .collect();
        let prover = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            num_private_batch_proofs,
            SHAPE,
            template,
        )
        .unwrap();
        assert!(matches!(prover.backend, ProvingBackend::Cpu));
        (prover, inners, private_batch)
    }

    /// Cryptographically invalid (tampered) inner proofs must be rejected at
    /// witness preparation, before the expensive proving run starts.
    #[test]
    fn build_witness_rejects_tampered_private_batch_proof() {
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();

        let template = make_all_dummy_private_batch_template(&leaf, &dummy_leaf);
        let prover = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            1,
            SHAPE,
            template.clone(),
        )
        .unwrap();

        // Right shape, wrong cryptography: mutate one public input so the proof
        // no longer verifies.
        let mut tampered = template;
        tampered.public_inputs
            [crate::private_batch::circuit::constants::aggregated_output::ASSET_ID_OFFSET] =
            F::from_canonical_u64(9);

        let err = prover
            .build_witness(PublicBatchInputs {
                proofs: vec![tampered],
                aggregator_address: BytesDigest::default(),
            })
            .expect_err("tampered private-batch proof must be rejected before proving");
        assert!(
            err.to_string().contains("failed verification"),
            "got: {err}"
        );
    }

    /// A poisoned padding template can be all-dummy in every enforced respect
    /// (zero block hash, zero forwarded amounts) yet carry attacker-chosen
    /// exit accounts in its zero-amount exit slots, marking every padded slot
    /// of a partial public batch (audit finding: incomplete dummy sentinel).
    /// The sentinel check must cover exit accounts and run before
    /// cryptographic verification (mirroring the leaf-template validator) so
    /// the rejection is attributable, not a generic verify failure.
    #[test]
    fn constructor_rejects_dummy_template_with_nonzero_exit_account() {
        use crate::private_batch::circuit::constants::aggregated_output;

        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();

        let mut template = make_all_dummy_private_batch_template(&leaf, &dummy_leaf);
        // First exit slot's first exit-account limb: zero amount, marked exit.
        template.public_inputs[aggregated_output::exit_slots_start() + 1] = F::ONE;

        let err = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            1,
            SHAPE,
            template,
        )
        .expect_err("padding template with a nonzero exit account must be rejected");
        assert!(
            err.to_string().contains("non-zero exit account"),
            "got: {err}"
        );
    }

    /// An all-dummy batch (every proof carries the zero block-hash sentinel)
    /// produces a public-batch proof with zero block references that settles
    /// nothing on-chain; the pool rejects such proofs at admission, and the
    /// direct prover API must equally reject them at commit instead of
    /// spending a full proving run on unusable output (audit finding).
    #[test]
    fn commit_rejects_all_dummy_batch() {
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();

        let template = make_all_dummy_private_batch_template(&leaf, &dummy_leaf);
        let prover = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            2,
            SHAPE,
            template.clone(),
        )
        .unwrap();

        // A cryptographically valid all-dummy proof as the only real input.
        let err = prover
            .prove_batch(PublicBatchInputs {
                proofs: vec![template],
                aggregator_address: BytesDigest::default(),
            })
            .expect_err("an all-dummy public batch must be rejected before proving");
        assert!(err.to_string().contains("all-dummy"), "got: {err}");
    }

    /// Individually valid inner proofs with incompatible batch metadata (here:
    /// different block hashes) can never satisfy the circuit's cross-proof
    /// constraints; commit must reject them fail-fast instead of letting prove
    /// burn a full proving run.
    #[test]
    fn commit_rejects_batch_incompatible_private_batch_proofs() {
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();

        let block_pis = |block: u64| {
            let mut pis = [F::ZERO; PUBLIC_INPUTS_FELTS_LEN];
            pis[crate::private_batch::circuit::constants::BLOCK_HASH_START] =
                F::from_canonical_u64(block);
            pis
        };
        let inner_a = make_private_batch_proof(&leaf, &dummy_leaf, block_pis(1), &leaf_targets);
        let inner_b = make_private_batch_proof(&leaf, &dummy_leaf, block_pis(2), &leaf_targets);

        let template = make_all_dummy_private_batch_template(&leaf, &dummy_leaf);
        let prover = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            2,
            SHAPE,
            template,
        )
        .unwrap();

        let err = prover
            .prove_batch(PublicBatchInputs {
                proofs: vec![inner_a, inner_b],
                aggregator_address: BytesDigest::default(),
            })
            .expect_err("cross-block private-batch proofs must be rejected before proving");
        assert!(err.to_string().contains("different block"), "got: {err}");
    }

    /// `(N=1, M=5)` and `(N=6, M=1)` private batches have the same PI length,
    /// so neither the constructor's length check nor the circuit's PI-count
    /// assertion distinguishes them. Both the padding template at construction
    /// and every submitted proof at commit must be decoded against the
    /// configured shape, before any verification or proving work.
    #[test]
    fn prover_rejects_equal_length_private_batch_shape_mismatch() {
        use crate::private_batch::circuit::constants::aggregated_output;

        const PROVED: PrivateBatchShape = PrivateBatchShape::new(1, 5);
        const DECLARED: PrivateBatchShape = PrivateBatchShape::new(6, 1);
        assert_eq!(
            aggregated_output::pi_len(PROVED),
            aggregated_output::pi_len(DECLARED)
        );

        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let private_batch_prover = PrivateBatchProver::new(
            wormhole_private_batch_circuit_config(),
            leaf.common.clone(),
            &leaf.verifier_only,
            PROVED,
            dummy_leaf.clone(),
        )
        .unwrap();
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            PROVED,
        )
        .unwrap()
        .build_verifier();
        let template = make_all_dummy_private_batch_template_of_shape(&leaf, &dummy_leaf, PROVED);

        let err = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            1,
            DECLARED,
            template.clone(),
        )
        .expect_err("padding template of another equal-length shape must be rejected");
        assert!(err.to_string().contains("shape"), "got: {err}");

        let prover = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            1,
            PROVED,
            template,
        )
        .unwrap();

        let mut real_pis = [F::ZERO; PUBLIC_INPUTS_FELTS_LEN];
        real_pis[crate::private_batch::circuit::constants::BLOCK_HASH_START] = F::ONE;
        let real_leaf = prove_fake_leaf(&leaf, &leaf_targets, real_pis);
        let mut inner = private_batch_prover
            .aggregate(PrivateBatchInputs {
                leaf_proofs: vec![real_leaf],
                outputs: vec![],
                volume_fee_bps: 0,
            })
            .unwrap();
        inner.public_inputs[aggregated_output::NUM_EXIT_SLOTS_OFFSET] =
            F::from_canonical_usize(DECLARED.num_exit_slots);

        let err = prover
            .prove_batch(PublicBatchInputs {
                proofs: vec![inner],
                aggregator_address: BytesDigest::default(),
            })
            .expect_err("proof declaring another equal-length shape must be rejected at commit");
        assert!(format!("{err:#}").contains("shape"), "got: {err:#}");
    }

    #[test]
    fn direct_constructors_reject_non_dummy_padding_templates() {
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);

        // A valid leaf proof with a non-zero block hash: real work, not padding.
        let mut real_pis = [F::ZERO; PUBLIC_INPUTS_FELTS_LEN];
        real_pis[crate::private_batch::circuit::constants::BLOCK_HASH_START] = F::ONE;
        let real_leaf = prove_fake_leaf(&leaf, &leaf_targets, real_pis);

        // Private-batch direct constructor: template must carry the sentinel.
        let err = PrivateBatchProver::new(
            wormhole_private_batch_circuit_config(),
            leaf.common.clone(),
            &leaf.verifier_only,
            SHAPE,
            real_leaf,
        )
        .expect_err("non-dummy leaf template must be rejected by the direct constructor");
        assert!(
            err.to_string().contains("non-zero block_hash"),
            "got: {err}"
        );

        // Public-batch direct constructor: a leaf proof is not even a valid
        // private-batch proof, let alone an all-dummy one.
        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();
        let err = PublicBatchProver::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common.clone(),
            &private_batch.verifier_only,
            1,
            SHAPE,
            dummy_leaf,
        )
        .expect_err("leaf proof as public-batch padding template must be rejected");
        assert!(
            err.to_string().contains("failed verification")
                || err.to_string().contains("failed to parse"),
            "got: {err}"
        );
    }

    // -------------------------------------------------------------------------
    // Witness-fill proof-shape preflight
    //
    // A proof with the expected public-input length can still carry internally
    // inconsistent proof vectors. The pinned qp-plonky2 witness writer assigns
    // those through zip_eq / debug-only length checks, so without a full shape
    // preflight a malformed proof panics inside fill_public_batch_witness
    // (or silently leaves targets unset) instead of returning Err. Mirrors the
    // private-batch witness-fill preflight one layer down.
    // -------------------------------------------------------------------------

    /// Prove one valid all-dummy private-batch proof and build matching
    /// 1-slot public-batch targets.
    fn valid_private_batch_proof_and_targets(
    ) -> (ProofWithPublicInputs<F, C, D>, PublicBatchCircuitTargets) {
        let (leaf, leaf_targets) = build_fake_leaf_circuit();
        let dummy_leaf = prove_fake_leaf(&leaf, &leaf_targets, [F::ZERO; PUBLIC_INPUTS_FELTS_LEN]);
        let proof = make_all_dummy_private_batch_template(&leaf, &dummy_leaf);

        let private_batch = PrivateBatchCircuit::new(
            wormhole_private_batch_circuit_config(),
            &leaf.common,
            &leaf.verifier_only,
            SHAPE,
        )
        .unwrap()
        .build_verifier();

        let targets = PublicBatchCircuit::new(
            wormhole_public_batch_circuit_config(),
            private_batch.common,
            &private_batch.verifier_only,
            1,
            SHAPE,
        )
        .unwrap()
        .targets();

        (proof, targets)
    }

    fn fill_witness_with_proof(
        targets: &PublicBatchCircuitTargets,
        proof: ProofWithPublicInputs<F, C, D>,
    ) -> Result<()> {
        let mut pw = PartialWitness::new();
        fill_public_batch_witness(
            &mut pw,
            targets,
            &[proof],
            bytes_to_digest(BytesDigest::default()),
        )
    }

    /// Control: an untampered proof must still pass the shape preflight.
    #[test]
    fn witness_fill_accepts_well_shaped_proof() {
        let (proof, targets) = valid_private_batch_proof_and_targets();
        fill_witness_with_proof(&targets, proof)
            .expect("a valid, well-shaped proof must fill the witness");
    }

    /// A shortened FRI query-round list panics in plonky2's zip_eq without a
    /// shape preflight; it must instead be rejected with an error.
    #[test]
    fn witness_fill_rejects_truncated_fri_query_rounds() {
        let (mut proof, targets) = valid_private_batch_proof_and_targets();
        proof.proof.opening_proof.query_round_proofs.pop();

        let err = fill_witness_with_proof(&targets, proof)
            .expect_err("proof with truncated FRI query rounds must be rejected");
        assert!(err.to_string().contains("query_round_proofs"), "got: {err}");
    }

    /// A truncated opening set trips a debug-only length check in plonky2's
    /// witness writer (silent partial assignment in release); it must instead
    /// be rejected with an error.
    #[test]
    fn witness_fill_rejects_truncated_openings() {
        let (mut proof, targets) = valid_private_batch_proof_and_targets();
        proof.proof.openings.wires.pop();

        let err = fill_witness_with_proof(&targets, proof)
            .expect_err("proof with truncated openings must be rejected");
        assert!(err.to_string().contains("openings.wires"), "got: {err}");
    }

    /// A shortened wires Merkle cap is assigned through a plain zip, silently
    /// leaving trailing cap targets unset and deferring failure to prove time;
    /// it must instead be rejected with an error.
    #[test]
    fn witness_fill_rejects_truncated_wires_cap() {
        let (mut proof, targets) = valid_private_batch_proof_and_targets();
        proof.proof.wires_cap.0.pop();

        let err = fill_witness_with_proof(&targets, proof)
            .expect_err("proof with truncated wires_cap must be rejected");
        assert!(err.to_string().contains("wires_cap"), "got: {err}");
    }
}
