//! 4-ary Poseidon Merkle proof verification for the ZK tree.
//!
//! This module implements circuit logic for verifying Merkle proofs from the
//! 4-ary sorted Poseidon tree used by pallet-zk-tree.
//!
//! ## Key differences from MPT storage proofs:
//!
//! 1. **Fixed structure**: Each internal node has exactly 4 children (vs variable MPT nodes)
//! 2. **Sorted children**: Children are sorted before hashing, eliminating path indices
//! 3. **Simpler leaf**: Only `(to, transfer_count, asset_id, amount)` - no `from` field
//! 4. **Two hash modes**: Leaves use injective (4 bytes/felt), nodes use compact (8 bytes/felt)
//!
//! ## Verification algorithm:
//!
//! 1. Compute leaf hash using injective Poseidon
//! 2. For each level from leaf to root:
//!    - Combine current hash with 3 siblings
//!    - Sort all 4 hashes
//!    - Hash with compact Poseidon to get parent
//! 3. Compare final hash with expected root

use alloc::vec::Vec;
use core::array;
use plonky2::{
    field::types::Field,
    hash::{
        hash_types::{HashOut, HashOutTarget},
        poseidon2::Poseidon2Hash,
    },
    iop::target::{BoolTarget, Target},
    plonk::{circuit_builder::CircuitBuilder, config::Hasher},
};

use crate::inputs::CircuitInputs;
use crate::substrate_account::AccountTargets;
use zk_circuits_common::{
    circuit::{CircuitFragment, D, F},
    gadget_builder::GadgetBuilder,
    zk_merkle::{Hash256, HASH_NUM_FELTS, MAX_DEPTH, SIBLINGS_PER_LEVEL},
};

// Re-export for convenience
pub use zk_circuits_common::zk_merkle::ZkMerkleProof;

/// Number of field elements in the ZK tree leaf preimage:
/// - 4 (to_account, 8 bytes/felt for compact encoding)
/// - 2 (transfer_count as u64, two 32-bit limbs)
/// - 1 (asset_id as u32)
/// - 1 (amount as quantized u32)
///
/// Total: 8
///
/// Note: This is different from the old MPT leaf which included `from`.
/// The ZK tree leaf is: (to, transfer_count, asset_id, amount)
pub const NUM_LEAF_FELTS: usize = HASH_NUM_FELTS + 2 + 1 + 1;

// ============================================================================
// Circuit Targets
// ============================================================================

/// Targets for the ZK Merkle proof leaf data.
#[derive(Debug, Clone)]
pub struct ZkLeafTargets {
    /// Recipient account (4 felts, 8 bytes/felt)
    pub to_account: AccountTargets,
    /// Transfer count (2 felts for u64)
    pub transfer_count: [Target; 2],
    /// Asset ID (1 felt)
    pub asset_id: Target,
    /// Amount stored in the leaf (quantized). Registered as the last leaf
    /// public input by `CircuitTargets::new`.
    pub input_amount: Target,
}

impl ZkLeafTargets {
    pub fn new(builder: &mut impl GadgetBuilder<F, D>) -> Self {
        // Public input (registered first for consistent ordering)
        let asset_id = builder.add_virtual_public_input();

        // Private inputs
        let to_account = AccountTargets::new(builder);
        let transfer_count = array::from_fn(|_| builder.add_virtual_target());
        let input_amount = builder.add_virtual_target();

        Self {
            to_account,
            transfer_count,
            asset_id,
            input_amount,
        }
    }

    /// Collect targets for leaf hash computation.
    /// Order matches chain: (to, transfer_count, asset_id, amount)
    pub fn collect_for_hash(&self) -> Vec<Target> {
        self.to_account
            .elements
            .iter()
            .copied()
            .chain(self.transfer_count.iter().copied())
            .chain(core::iter::once(self.asset_id))
            .chain(core::iter::once(self.input_amount))
            .collect()
    }

    /// Collect 32-bit targets for range checking.
    pub fn collect_32_bit_targets(&self) -> Vec<Target> {
        self.transfer_count
            .iter()
            .copied()
            .chain(core::iter::once(self.asset_id))
            .chain(core::iter::once(self.input_amount))
            .collect()
    }
}

/// Targets for the ZK Merkle proof verification.
#[derive(Debug, Clone)]
pub struct ZkMerkleProofTargets {
    /// Expected root hash (4 felts)
    pub root_hash: HashOutTarget,
    /// Monotonic per-level active flags (`active[i] => active[i - 1]`),
    /// encoding `depth ∈ 0..=MAX_DEPTH` as `active[level] = (level < depth)`.
    pub active: Vec<BoolTarget>,
    /// All 4 child hashes at each level (each 4 felts), padded to `MAX_DEPTH`.
    /// The circuit constrains `children[level][pos] == current_hash` before
    /// hashing the 4 children.
    pub children: Vec<[HashOutTarget; 4]>,
    /// 2-bit position selector `[lo, hi]` (`pos = lo + 2 * hi ∈ {0, 1, 2, 3}`)
    /// for each level, padded to `MAX_DEPTH`.
    pub pos_bits: Vec<[BoolTarget; 2]>,
    /// Leaf data targets
    pub leaf: ZkLeafTargets,
}

impl ZkMerkleProofTargets {
    pub fn new(builder: &mut impl GadgetBuilder<F, D>) -> Self {
        // Leaf targets (includes public inputs)
        let leaf = ZkLeafTargets::new(builder);

        let root_hash = builder.add_virtual_hash();

        let active: Vec<BoolTarget> = (0..MAX_DEPTH)
            .map(|_| builder.add_virtual_bool_target_safe())
            .collect();

        let children: Vec<[HashOutTarget; 4]> = (0..MAX_DEPTH)
            .map(|_| array::from_fn(|_| builder.add_virtual_hash()))
            .collect();

        let pos_bits: Vec<[BoolTarget; 2]> = (0..MAX_DEPTH)
            .map(|_| array::from_fn(|_| builder.add_virtual_bool_target_safe()))
            .collect();

        Self {
            root_hash,
            active,
            children,
            pos_bits,
            leaf,
        }
    }
}

// ============================================================================
// Runtime Data
// ============================================================================

/// Leaf data for the ZK Merkle proof.
#[derive(Clone)]
pub struct ZkLeafData {
    /// Recipient account (32 bytes)
    pub to_account: [F; HASH_NUM_FELTS],
    /// Transfer count (2 felts for u64)
    pub transfer_count: [F; 2],
    /// Asset ID
    pub asset_id: F,
    /// Input amount (quantized)
    pub input_amount: F,
}

/// Redacting `Debug`: `to_account` (the unspendable deposit account — the
/// direct deposit/withdrawal link), `transfer_count`, and `input_amount` are
/// deposit-identifying even though the input amount is exposed to the local
/// private-batch wrapper as an intermediate leaf public input.
impl core::fmt::Debug for ZkLeafData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZkLeafData")
            .field("to_account", &"[REDACTED]")
            .field("transfer_count", &"[REDACTED]")
            .field("asset_id", &self.asset_id)
            .field("input_amount", &"[REDACTED]")
            .finish()
    }
}

impl ZkLeafData {
    pub fn new(
        to_account: [u8; 32],
        transfer_count: u64,
        asset_id: u32,
        input_amount: u32,
    ) -> Self {
        use zk_circuits_common::serialization::bytes_to_digest;
        use zk_circuits_common::utils::u64_to_felts;

        Self {
            to_account: bytes_to_digest(&to_account),
            transfer_count: u64_to_felts(transfer_count),
            asset_id: F::from_canonical_u32(asset_id),
            input_amount: F::from_canonical_u32(input_amount),
        }
    }

    /// Collect felts for leaf hash computation.
    pub fn collect_for_hash(&self) -> Vec<F> {
        self.to_account
            .iter()
            .copied()
            .chain(self.transfer_count.iter().copied())
            .chain(core::iter::once(self.asset_id))
            .chain(core::iter::once(self.input_amount))
            .collect()
    }
}

/// Runtime data for ZK Merkle proof verification.
#[derive(Clone)]
pub struct ZkMerkleProofData {
    /// Root hash (32 bytes as 4 felts)
    pub root_hash: [F; HASH_NUM_FELTS],
    /// Proof depth
    pub depth: usize,
    /// Sibling hashes at each level (in sorted order, excluding current hash)
    pub siblings: Vec<[[F; HASH_NUM_FELTS]; SIBLINGS_PER_LEVEL]>,
    /// Position hints (0-3) for each level
    pub positions: Vec<u8>,
    /// Leaf data
    pub leaf: ZkLeafData,
    /// Whether this is a real proof (not dummy)
    pub is_not_dummy: bool,
}

/// Redacting `Debug`: `siblings` and `positions` are the merkle-path witness
/// (they identify the deposit leaf and are redacted on
/// `PrivateCircuitInputs`); `leaf` uses `ZkLeafData`'s own redacted `Debug`.
/// `root_hash` (the public zk_tree_root), `depth`, and `is_not_dummy` stay
/// visible for debugging.
impl core::fmt::Debug for ZkMerkleProofData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZkMerkleProofData")
            .field("root_hash", &self.root_hash)
            .field("depth", &self.depth)
            .field("siblings", &"[REDACTED]")
            .field("positions", &"[REDACTED]")
            .field("leaf", &self.leaf)
            .field("is_not_dummy", &self.is_not_dummy)
            .finish()
    }
}

impl ZkMerkleProofData {
    /// Create proof data from raw components with pre-computed positions.
    pub fn new(
        root_hash: [u8; 32],
        siblings: Vec<[[u8; 32]; SIBLINGS_PER_LEVEL]>,
        positions: Vec<u8>,
        leaf: ZkLeafData,
        is_not_dummy: bool,
    ) -> Self {
        use zk_circuits_common::serialization::bytes_to_digest;

        let root_hash = bytes_to_digest(&root_hash);
        let depth = siblings.len();
        let siblings: Vec<[[F; HASH_NUM_FELTS]; SIBLINGS_PER_LEVEL]> = siblings
            .into_iter()
            .map(|level| {
                [
                    bytes_to_digest(&level[0]),
                    bytes_to_digest(&level[1]),
                    bytes_to_digest(&level[2]),
                ]
            })
            .collect();

        Self {
            root_hash,
            depth,
            siblings,
            positions,
            leaf,
            is_not_dummy,
        }
    }

    /// Create proof data from unsorted siblings, computing positions automatically.
    ///
    /// Returns an error if the supplied path is deeper than [`MAX_DEPTH`], or
    /// if the leaf or any sibling is not canonical hash bytes (each 8-byte
    /// little-endian limb below the Goldilocks modulus). Both bounds are
    /// enforced *before* any allocation or hashing so untrusted raw siblings
    /// cannot force per-level Poseidon work on a proof the circuit cannot use
    /// anyway.
    pub fn from_unsorted(
        root_hash: [u8; 32],
        unsorted_siblings: Vec<[[u8; 32]; SIBLINGS_PER_LEVEL]>,
        leaf_hash: [u8; 32],
        leaf: ZkLeafData,
        is_not_dummy: bool,
    ) -> Result<Self, &'static str> {
        use zk_circuits_common::serialization::bytes_to_digest;
        use zk_circuits_common::zk_merkle::{hash_node_presorted, is_canonical_hash};

        if unsorted_siblings.len() > MAX_DEPTH {
            return Err("from_unsorted: proof depth exceeds MAX_DEPTH");
        }
        // The node hash rejects noncanonical limbs (they alias mod p);
        // reject untrusted raw bytes here instead of panicking mid-hash.
        if !is_canonical_hash(&leaf_hash) {
            return Err("from_unsorted: leaf hash bytes are noncanonical");
        }
        if !unsorted_siblings.iter().flatten().all(is_canonical_hash) {
            return Err("from_unsorted: sibling hash bytes are noncanonical");
        }

        let mut current_hash = leaf_hash;
        let mut sorted_siblings_bytes = Vec::with_capacity(unsorted_siblings.len());
        let mut positions = Vec::with_capacity(unsorted_siblings.len());

        for level_siblings in &unsorted_siblings {
            // Combine current hash with siblings
            let mut all_four: [Hash256; 4] = [
                current_hash,
                level_siblings[0],
                level_siblings[1],
                level_siblings[2],
            ];

            // Sort to get the order used by hash_node
            all_four.sort();

            // Find position of current_hash in sorted order
            let pos = all_four.iter().position(|h| *h == current_hash).unwrap() as u8;
            positions.push(pos);

            // Extract the 3 siblings in sorted order (excluding current_hash)
            let sorted_sibs: [Hash256; SIBLINGS_PER_LEVEL] = {
                let mut sibs = [[0u8; 32]; 3];
                let mut sib_idx = 0;
                for (i, h) in all_four.iter().enumerate() {
                    if i as u8 != pos {
                        sibs[sib_idx] = *h;
                        sib_idx += 1;
                    }
                }
                sibs
            };
            sorted_siblings_bytes.push(sorted_sibs);

            // Compute parent hash for next level (the canonicality check
            // above makes an error unreachable, but propagate rather than
            // panic on caller-supplied bytes).
            current_hash = hash_node_presorted(&all_four)?;
        }

        // Convert to felts
        let root_hash = bytes_to_digest(&root_hash);
        let siblings: Vec<[[F; HASH_NUM_FELTS]; SIBLINGS_PER_LEVEL]> = sorted_siblings_bytes
            .into_iter()
            .map(|level| {
                [
                    bytes_to_digest(&level[0]),
                    bytes_to_digest(&level[1]),
                    bytes_to_digest(&level[2]),
                ]
            })
            .collect();

        Ok(Self {
            root_hash,
            depth: siblings.len(),
            siblings,
            positions,
            leaf,
            is_not_dummy,
        })
    }
}

impl TryFrom<&CircuitInputs> for ZkMerkleProofData {
    type Error = anyhow::Error;

    fn try_from(inputs: &CircuitInputs) -> Result<Self, Self::Error> {
        use anyhow::bail;

        // Bound and cross-check the caller-controlled vectors BEFORE cloning
        // them below: the clones are O(len), so deferring these O(1) checks
        // to `fill_targets` would let malformed inputs force allocation and
        // copying proportional to an arbitrarily large positions vector
        // before being rejected (audit finding: validation order).
        let siblings_len = inputs.private.zk_merkle_siblings.len();
        let positions_len = inputs.private.zk_merkle_positions.len();
        if siblings_len > MAX_DEPTH {
            bail!(
                "ZK Merkle proof depth {} exceeds maximum supported depth {}",
                siblings_len,
                MAX_DEPTH
            );
        }
        if positions_len != siblings_len {
            bail!(
                "ZK Merkle proof positions length {} doesn't match siblings length {}",
                positions_len,
                siblings_len
            );
        }

        // Detect dummy proofs (block_hash == 0)
        let is_not_dummy = inputs.public.block_hash.as_ref() != [0u8; 32];

        let leaf = ZkLeafData::new(
            *inputs.private.unspendable_account,
            inputs.private.transfer_count,
            inputs.public.asset_id,
            inputs.public.input_amount,
        );

        Ok(Self::new(
            inputs.private.zk_tree_root,
            inputs.private.zk_merkle_siblings.clone(),
            inputs.private.zk_merkle_positions.clone(),
            leaf,
            is_not_dummy,
        ))
    }
}

// ============================================================================
// Circuit Implementation
// ============================================================================

impl ZkMerkleProofData {
    /// Leaf range checks, leaf hash, monotonic active-level flags, and the
    /// `MAX_DEPTH`-level Merkle walk, returning the reconstructed root hash.
    ///
    /// Does not bind the returned root to `targets.root_hash`; callers must
    /// either connect them unconditionally ([`Self::constraints`]) or gate the
    /// check on `is_not_dummy` ([`Self::conditional_root_binding`]).
    pub fn compute_root(
        targets: &ZkMerkleProofTargets,
        builder: &mut impl GadgetBuilder<F, D>,
    ) -> HashOutTarget {
        // Range check 32-bit targets
        for target in targets.leaf.collect_32_bit_targets() {
            builder.range_check(target, 32);
        }

        // Compute leaf hash using injective Poseidon (matches chain's hash_leaf)
        let leaf_felts = targets.leaf.collect_for_hash();
        let leaf_hash = builder.poseidon2_hash_no_pad(leaf_felts);

        // Monotonic active flags: active[i] => active[i - 1], encoding depth in 0..=MAX_DEPTH.
        for level in 1..MAX_DEPTH {
            let prev_and_curr = builder.and(targets.active[level - 1], targets.active[level]);
            builder.connect(prev_and_curr.target, targets.active[level].target);
        }

        let mut current_hash = leaf_hash;

        for level in 0..MAX_DEPTH {
            let children = &targets.children[level];
            let [pos_lo, pos_hi] = targets.pos_bits[level];

            // Constrain children[pos_lo + 2 * pos_hi] == current_hash for all 4 limbs.
            for e in 0..HASH_NUM_FELTS {
                let chosen_01 =
                    builder.select(pos_lo, children[1].elements[e], children[0].elements[e]);
                let chosen_23 =
                    builder.select(pos_lo, children[3].elements[e], children[2].elements[e]);
                let chosen = builder.select(pos_hi, chosen_23, chosen_01);
                builder.connect(chosen, current_hash.elements[e]);
            }

            let mut parent_preimage = Vec::with_capacity(16);
            for child in children {
                parent_preimage.extend_from_slice(&child.elements);
            }
            let parent_hash = builder.poseidon2_hash_no_pad(parent_preimage);

            current_hash = HashOutTarget {
                elements: array::from_fn(|i| {
                    builder.select(
                        targets.active[level],
                        parent_hash.elements[i],
                        current_hash.elements[i],
                    )
                }),
            };
        }

        current_hash
    }

    /// Enforce `(computed_root - targets.root_hash) * is_not_dummy == 0`.
    pub fn conditional_root_binding(
        targets: &ZkMerkleProofTargets,
        computed_root: HashOutTarget,
        builder: &mut impl GadgetBuilder<F, D>,
        is_not_dummy: Target,
    ) {
        let zero = builder.zero();
        for i in 0..HASH_NUM_FELTS {
            let diff = builder.sub(computed_root.elements[i], targets.root_hash.elements[i]);
            let result = builder.mul(diff, is_not_dummy);
            builder.connect(result, zero);
        }
    }

    /// Unconditional Merkle-proof constraints for standalone fragment use.
    pub fn constraints(targets: &ZkMerkleProofTargets, builder: &mut impl GadgetBuilder<F, D>) {
        let computed_root = Self::compute_root(targets, builder);
        builder.connect_hashes(computed_root, targets.root_hash);
    }
}

impl CircuitFragment for ZkMerkleProofData {
    type Targets = ZkMerkleProofTargets;

    fn circuit(targets: &Self::Targets, builder: &mut CircuitBuilder<F, D>) {
        Self::constraints(targets, builder);
    }

    fn fill_targets(
        &self,
        pw: &mut plonky2::iop::witness::PartialWitness<F>,
        targets: Self::Targets,
    ) -> anyhow::Result<()> {
        use anyhow::bail;
        use plonky2::iop::witness::WitnessWrite;

        // Validate depth
        if self.depth > MAX_DEPTH {
            bail!(
                "ZK Merkle proof depth {} exceeds maximum {}",
                self.depth,
                MAX_DEPTH
            );
        }

        // Validate positions length matches siblings
        if self.positions.len() != self.siblings.len() {
            bail!(
                "ZK Merkle proof positions length {} doesn't match siblings length {}",
                self.positions.len(),
                self.siblings.len()
            );
        }

        // Set root hash
        pw.set_hash_target(
            targets.root_hash,
            HashOut {
                elements: self.root_hash,
            },
        )?;

        let zero_hash = [F::ZERO; HASH_NUM_FELTS];
        let mut current_hash = Poseidon2Hash::hash_no_pad(&self.leaf.collect_for_hash()).elements;

        for level in 0..MAX_DEPTH {
            let is_active = level < self.depth;
            pw.set_bool_target(targets.active[level], is_active)?;

            // Position hint (default to 0 for unused levels)
            let position = self.positions.get(level).copied().unwrap_or(0);
            if position > 3 {
                bail!(
                    "ZK Merkle proof position {} at level {} is invalid (must be 0-3)",
                    position,
                    level
                );
            }
            pw.set_bool_target(targets.pos_bits[level][0], (position & 1) != 0)?;
            pw.set_bool_target(targets.pos_bits[level][1], (position & 2) != 0)?;

            let level_siblings = self.siblings.get(level);
            let mut children = [zero_hash; 4];
            let mut sibling_index = 0;
            for (slot, child) in children.iter_mut().enumerate() {
                if slot == position as usize {
                    *child = current_hash;
                } else {
                    *child = level_siblings
                        .map(|siblings| siblings[sibling_index])
                        .unwrap_or(zero_hash);
                    sibling_index += 1;
                }
                pw.set_hash_target(targets.children[level][slot], HashOut { elements: *child })?;
            }

            if is_active {
                let mut parent_preimage = Vec::with_capacity(16);
                for child in &children {
                    parent_preimage.extend_from_slice(child);
                }
                current_hash = Poseidon2Hash::hash_no_pad(&parent_preimage).elements;
            }
        }

        // Set leaf targets
        pw.set_target_arr(&targets.leaf.to_account.elements, &self.leaf.to_account)?;
        pw.set_target_arr(&targets.leaf.transfer_count, &self.leaf.transfer_count)?;
        pw.set_target(targets.leaf.asset_id, self.leaf.asset_id)?;
        pw.set_target(targets.leaf.input_amount, self.leaf.input_amount)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn leaf_fragment_proves_depth_zero_leaf() {
        use plonky2::{
            hash::poseidon2::Poseidon2Hash,
            iop::witness::PartialWitness,
            plonk::{circuit_builder::CircuitBuilder, circuit_data::CircuitConfig, config::Hasher},
        };
        use zk_circuits_common::{
            circuit::{C, D},
            serialization::digest_to_bytes,
        };

        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let targets = ZkMerkleProofTargets::new(&mut builder);
        ZkMerkleProofData::circuit(&targets, &mut builder);
        let circuit = builder.build::<C>();

        let leaf = ZkLeafData::new([9u8; 32], 0, 0, 1);
        let root = Poseidon2Hash::hash_no_pad(&leaf.collect_for_hash()).elements;
        let data = ZkMerkleProofData::new(digest_to_bytes(&root), vec![], vec![], leaf, true);
        let mut pw = PartialWitness::new();
        data.fill_targets(&mut pw, targets).unwrap();
        let proof = circuit.prove(pw).unwrap();
        circuit.verify(proof).unwrap();
    }

    #[test]
    fn leaf_fragment_proves_max_depth_all_positions() {
        use plonky2::{
            hash::poseidon2::Poseidon2Hash,
            iop::witness::PartialWitness,
            plonk::{circuit_builder::CircuitBuilder, circuit_data::CircuitConfig, config::Hasher},
        };
        use zk_circuits_common::{
            circuit::{C, D},
            serialization::{bytes_to_digest, digest_to_bytes},
        };

        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let targets = ZkMerkleProofTargets::new(&mut builder);
        ZkMerkleProofData::circuit(&targets, &mut builder);
        let circuit = builder.build::<C>();

        let leaf = ZkLeafData::new([7u8; 32], 42, 3, 500);
        let mut current = Poseidon2Hash::hash_no_pad(&leaf.collect_for_hash()).elements;
        let mut siblings = Vec::with_capacity(MAX_DEPTH);
        let mut positions = Vec::with_capacity(MAX_DEPTH);

        for level in 0..MAX_DEPTH {
            let pos = (level % 4) as u8;
            let level_siblings = [
                [(level as u8).wrapping_add(1); 32],
                [(level as u8).wrapping_add(17); 32],
                [(level as u8).wrapping_add(33); 32],
            ];
            let mut preimage = Vec::with_capacity(16);
            let mut sib_idx = 0;
            for slot in 0..4 {
                if slot == pos as usize {
                    preimage.extend_from_slice(&current);
                } else {
                    preimage.extend_from_slice(&bytes_to_digest(&level_siblings[sib_idx]));
                    sib_idx += 1;
                }
            }
            current = Poseidon2Hash::hash_no_pad(&preimage).elements;
            siblings.push(level_siblings);
            positions.push(pos);
        }

        let data =
            ZkMerkleProofData::new(digest_to_bytes(&current), siblings, positions, leaf, true);
        let mut pw = PartialWitness::new();
        data.fill_targets(&mut pw, targets).unwrap();
        let proof = circuit.prove(pw).unwrap();
        circuit.verify(proof).unwrap();
    }

    #[test]
    fn leaf_fragment_rejects_non_monotonic_active_flags() {
        use plonky2::{
            hash::poseidon2::Poseidon2Hash,
            iop::witness::{PartialWitness, WitnessWrite},
            plonk::{circuit_builder::CircuitBuilder, circuit_data::CircuitConfig, config::Hasher},
        };
        use zk_circuits_common::circuit::{C, D};

        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let targets = ZkMerkleProofTargets::new(&mut builder);
        ZkMerkleProofData::circuit(&targets, &mut builder);
        let circuit = builder.build::<C>();

        let leaf = ZkLeafData::new([9u8; 32], 0, 0, 1);
        let leaf_hash = Poseidon2Hash::hash_no_pad(&leaf.collect_for_hash()).elements;
        let zero_hash = [F::ZERO; HASH_NUM_FELTS];
        let mut preimage = Vec::with_capacity(16);
        preimage.extend_from_slice(&leaf_hash);
        for _ in 0..3 {
            preimage.extend_from_slice(&zero_hash);
        }
        let parent_hash = Poseidon2Hash::hash_no_pad(&preimage).elements;

        let mut pw = PartialWitness::new();
        pw.set_hash_target(
            targets.root_hash,
            HashOut {
                elements: parent_hash,
            },
        )
        .unwrap();
        pw.set_target_arr(&targets.leaf.to_account.elements, &leaf.to_account)
            .unwrap();
        pw.set_target_arr(&targets.leaf.transfer_count, &leaf.transfer_count)
            .unwrap();
        pw.set_target(targets.leaf.asset_id, leaf.asset_id).unwrap();
        pw.set_target(targets.leaf.input_amount, leaf.input_amount)
            .unwrap();

        for level in 0..MAX_DEPTH {
            // Non-monotonic: inactive at level 0, active at level 1.
            pw.set_bool_target(targets.active[level], level == 1)
                .unwrap();
            pw.set_bool_target(targets.pos_bits[level][0], false)
                .unwrap();
            pw.set_bool_target(targets.pos_bits[level][1], false)
                .unwrap();
            let current = if level <= 1 { leaf_hash } else { parent_hash };
            pw.set_hash_target(targets.children[level][0], HashOut { elements: current })
                .unwrap();
            for slot in 1..4 {
                pw.set_hash_target(
                    targets.children[level][slot],
                    HashOut {
                        elements: zero_hash,
                    },
                )
                .unwrap();
            }
        }

        assert!(circuit.prove(pw).is_err());
    }

    #[test]
    fn leaf_fragment_rejects_mismatched_child_slot() {
        use plonky2::{
            hash::poseidon2::Poseidon2Hash,
            iop::witness::{PartialWitness, WitnessWrite},
            plonk::{circuit_builder::CircuitBuilder, circuit_data::CircuitConfig, config::Hasher},
        };
        use zk_circuits_common::circuit::{C, D};

        let mut builder = CircuitBuilder::<F, D>::new(CircuitConfig::standard_recursion_config());
        let targets = ZkMerkleProofTargets::new(&mut builder);
        ZkMerkleProofData::circuit(&targets, &mut builder);
        let circuit = builder.build::<C>();

        let leaf = ZkLeafData::new([9u8; 32], 0, 0, 1);
        let leaf_hash = Poseidon2Hash::hash_no_pad(&leaf.collect_for_hash()).elements;
        let zero_hash = [F::ZERO; HASH_NUM_FELTS];
        let mut preimage = Vec::with_capacity(16);
        preimage.extend_from_slice(&zero_hash);
        preimage.extend_from_slice(&leaf_hash);
        preimage.extend_from_slice(&zero_hash);
        preimage.extend_from_slice(&zero_hash);
        let parent_hash = Poseidon2Hash::hash_no_pad(&preimage).elements;

        let mut pw = PartialWitness::new();
        pw.set_hash_target(
            targets.root_hash,
            HashOut {
                elements: parent_hash,
            },
        )
        .unwrap();
        pw.set_target_arr(&targets.leaf.to_account.elements, &leaf.to_account)
            .unwrap();
        pw.set_target_arr(&targets.leaf.transfer_count, &leaf.transfer_count)
            .unwrap();
        pw.set_target(targets.leaf.asset_id, leaf.asset_id).unwrap();
        pw.set_target(targets.leaf.input_amount, leaf.input_amount)
            .unwrap();

        for level in 0..MAX_DEPTH {
            pw.set_bool_target(targets.active[level], level == 0)
                .unwrap();
            // Point pos_bits to slot 0, while placing leaf_hash in slot 1 at level 0.
            pw.set_bool_target(targets.pos_bits[level][0], false)
                .unwrap();
            pw.set_bool_target(targets.pos_bits[level][1], false)
                .unwrap();
            for slot in 0..4 {
                let hash = if level == 0 {
                    if slot == 1 {
                        leaf_hash
                    } else {
                        zero_hash
                    }
                } else if slot == 0 {
                    parent_hash
                } else {
                    zero_hash
                };
                pw.set_hash_target(targets.children[level][slot], HashOut { elements: hash })
                    .unwrap();
            }
        }

        assert!(circuit.prove(pw).is_err());
    }

    /// The leaf data contains deposit-identifying fields. Keep them out of
    /// debug output even though `input_amount` is an intermediate leaf PI.
    #[test]
    fn zk_leaf_data_debug_redacts_private_fields() {
        let leaf = ZkLeafData::new([0xCD; 32], 0x0BAD_CAFE_DEAD_BEEF, 7, 313_131_313);
        let dump = alloc::format!("{:?}", leaf);
        // to_account felts: each 8-byte chunk of [0xCD; 32].
        assert!(!dump.contains("14829735431805717965"));
        // transfer_count limbs (high, low).
        assert!(!dump.contains("195906302"));
        assert!(!dump.contains("3735928559"));
        // input_amount (pre-fee deposit amount).
        assert!(!dump.contains("313131313"));
    }

    /// `from_unsorted` must reject depths beyond MAX_DEPTH before doing
    /// per-level sorting and Poseidon hashing, mirroring the bound enforced
    /// by `ZkMerkleProof::verify_with_positions` (audit finding: missing
    /// depth limit in proof normalization).
    #[test]
    fn from_unsorted_rejects_oversized_depth() {
        let leaf = ZkLeafData::new([0xCD; 32], 1, 0, 100);
        let levels = vec![[[0xABu8; 32]; SIBLINGS_PER_LEVEL]; MAX_DEPTH + 1];
        let err = ZkMerkleProofData::from_unsorted([0x11; 32], levels, [0x42; 32], leaf, true)
            .unwrap_err();
        assert!(err.contains("MAX_DEPTH"), "got: {err}");
    }

    /// Proofs at exactly MAX_DEPTH must still construct.
    #[test]
    fn from_unsorted_accepts_max_depth() {
        let leaf = ZkLeafData::new([0xCD; 32], 1, 0, 100);
        let levels = vec![[[0xABu8; 32]; SIBLINGS_PER_LEVEL]; MAX_DEPTH];
        ZkMerkleProofData::from_unsorted([0x11; 32], levels, [0x42; 32], leaf, true)
            .expect("MAX_DEPTH proof must construct");
    }

    /// `from_unsorted` hashes caller-supplied bytes, so noncanonical limbs
    /// (which the node hash rejects as mod-p aliases) must surface as an
    /// error, not a panic mid-hash.
    #[test]
    fn from_unsorted_rejects_noncanonical_bytes() {
        // Every limb of 0xff..ff exceeds the Goldilocks modulus.
        let leaf = ZkLeafData::new([0xCD; 32], 1, 0, 100);
        let levels = vec![[[0xABu8; 32]; SIBLINGS_PER_LEVEL]];

        let err = ZkMerkleProofData::from_unsorted(
            [0x11; 32],
            levels.clone(),
            [0xff; 32],
            leaf.clone(),
            true,
        )
        .unwrap_err();
        assert!(err.contains("leaf hash"), "got: {err}");

        let bad_levels = vec![[[0xffu8; 32]; SIBLINGS_PER_LEVEL]];
        let err = ZkMerkleProofData::from_unsorted([0x11; 32], bad_levels, [0x42; 32], leaf, true)
            .unwrap_err();
        assert!(err.contains("sibling hash"), "got: {err}");
    }

    /// `TryFrom<&CircuitInputs>` clones the caller-controlled siblings and
    /// positions vectors, so a positions vector that cannot possibly be valid
    /// (length mismatched with siblings, or beyond MAX_DEPTH) must be
    /// rejected at the conversion boundary, BEFORE the O(len) clone — not
    /// deferred to `fill_targets` after the allocation and copying already
    /// happened (audit finding: validation order).
    #[test]
    fn try_from_rejects_bad_position_vectors_before_cloning() {
        use crate::inputs::{CircuitInputs, PrivateCircuitInputs, PublicCircuitInputs};

        let base = CircuitInputs {
            private: PrivateCircuitInputs {
                secret: [0xAB; 32].try_into().unwrap(),
                transfer_count: 0,
                unspendable_account: [0xCD; 32].try_into().unwrap(),
                parent_hash: [5u8; 32].try_into().unwrap(),
                state_root: [3u8; 32].try_into().unwrap(),
                extrinsics_root: [4u8; 32].try_into().unwrap(),
                digest: [0xEE; 110],
                zk_tree_root: [0u8; 32],
                zk_merkle_siblings: vec![],
                zk_merkle_positions: vec![],
            },
            public: PublicCircuitInputs {
                asset_id: 0,
                nullifier: [1u8; 32].try_into().unwrap(),
                block_hash: [0u8; 32].try_into().unwrap(),
                block_number: 1,
                input_amount: 1000,
            },
        };

        // Valid (empty) siblings with an oversized positions vector.
        let mut inputs = base;
        inputs.private.zk_merkle_positions = vec![0u8; MAX_DEPTH + 1];
        let err = ZkMerkleProofData::try_from(&inputs).unwrap_err();
        assert!(err.to_string().contains("positions length"), "got: {err}");

        // Oversized siblings must also be rejected at the conversion, not
        // just at the prover entry point.
        inputs.private.zk_merkle_siblings = vec![[[0u8; 32]; SIBLINGS_PER_LEVEL]; MAX_DEPTH + 1];
        inputs.private.zk_merkle_positions = vec![0u8; MAX_DEPTH + 1];
        let err = ZkMerkleProofData::try_from(&inputs).unwrap_err();
        assert!(err.to_string().contains("depth"), "got: {err}");

        // A consistent in-bounds pair still converts.
        inputs.private.zk_merkle_siblings = vec![[[0u8; 32]; SIBLINGS_PER_LEVEL]; 2];
        inputs.private.zk_merkle_positions = vec![0u8, 1];
        ZkMerkleProofData::try_from(&inputs).expect("valid proof inputs must convert");
    }

    /// Sibling hashes and position hints identify the leaf's location in the
    /// ZK tree (the deposit/withdrawal link); `PrivateCircuitInputs` redacts
    /// them, so the felt-encoded copies here must not be printable.
    #[test]
    fn zk_merkle_proof_data_debug_redacts_path_material() {
        let leaf = ZkLeafData::new([0xCD; 32], 1, 0, 100);
        let siblings = vec![[[0xAB; 32]; SIBLINGS_PER_LEVEL]];
        let proof_data = ZkMerkleProofData::new([0x11; 32], siblings, vec![2], leaf, true);

        let dump = alloc::format!("{:?}", proof_data);
        // Sibling hash felts: each 8-byte chunk of [0xAB; 32].
        assert!(!dump.contains("12370169555311111083"));
        // Position hints must not be printed as a list.
        assert!(!dump.contains("positions: ["));
    }
}
