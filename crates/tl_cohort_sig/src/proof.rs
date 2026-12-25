//! cohortProof (spec §4.1) and the signature-quorum verification (spec §7).
//! This is the heart: the verifier recomputes `root` from content and counts
//! `≥ k` valid signatures from DISTINCT signers (by node or by operator) against
//! the roster active at the receipt's epoch. Closes fabrication-from-scratch.

use crate::roster::{Roster, RosterEntry};
use crate::{verify_root, CoreFields, ALG_ED25519};

/// One node's signature over `root` (spec §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CohortSig {
    pub node_id: String,
    pub alg: u8,
    pub sig: [u8; 64],
}

/// How `k` is counted. Run-in uses ByNode (all keys are ours today); production
/// uses ByOperator with Phase 2 (distinct real operators). Spec §8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuorumMode {
    ByNode,
    ByOperator,
}

/// Result of the signature-quorum check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CohortVerdict {
    pub valid: bool,
    pub distinct_signers: usize,
    pub k: usize,
}

/// Identity of a signature actually checked against the supplied epoch roster.
/// This does not assign an extra quorum vote to another node of the same operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedSigner {
    pub node_id: String,
    pub public_key: [u8; 32],
}

/// Spec §7 (steps 2,4,5,7) at the signature level: recompute `root` FROM CONTENT,
/// then count valid signatures from distinct signers against the roster.
///
/// `root` is ALWAYS recomputed from `fields` — never taken from the receipt — so a
/// real signature cannot be pasted next to fabricated content.
pub fn verify_cohort(
    fields: &CoreFields,
    proof: &[CohortSig],
    roster: &Roster,
    k: usize,
    mode: QuorumMode,
) -> CohortVerdict {
    verify_cohort_observed(fields, proof, roster, k, mode, None, verify_root)
}

/// Collect the valid signer identities during the same cryptographic pass.
/// Extra signatures that cannot add a quorum vote may still carry a later
/// revocation warning; invalid extra signatures never enter this result.
pub fn verify_cohort_with_signers(
    fields: &CoreFields,
    proof: &[CohortSig],
    roster: &Roster,
    k: usize,
    mode: QuorumMode,
) -> (CohortVerdict, Vec<AuthenticatedSigner>) {
    let mut signers = Vec::new();
    let mut identities = std::collections::BTreeSet::new();
    let mut observe = |entry: &RosterEntry| {
        if identities.insert((entry.node_id.clone(), entry.pubkey)) {
            signers.push(AuthenticatedSigner {
                node_id: entry.node_id.clone(), public_key: entry.pubkey,
            });
        }
    };
    let verdict = verify_cohort_observed(
        fields, proof, roster, k, mode, Some(&mut observe), verify_root,
    );
    (verdict, signers)
}

/// The verifier callback is private: public callers always use Ed25519.
/// The observer reuses successful checks, never independently trusts proof bytes.
fn verify_cohort_observed<V>(
    fields: &CoreFields,
    proof: &[CohortSig],
    roster: &Roster,
    k: usize,
    mode: QuorumMode,
    mut observe: Option<&mut dyn FnMut(&RosterEntry)>,
    mut verify_signature: V,
) -> CohortVerdict
where
    V: FnMut(&[u8; 32], &[u8; 32], &[u8; 64]) -> bool,
{
    let root = fields.root();
    let epoch = fields.roster_epoch;
    // A key cannot simultaneously stand for different active node IDs.
    let mut active_keys = std::collections::HashMap::new();
    for entry in &roster.entries {
        if entry.status != crate::roster::NodeStatus::Active
            || entry.valid_from > epoch
            || entry.valid_to.map_or(false, |to| epoch >= to)
        {
            continue;
        }
        if let Some(previous_node) = active_keys.insert(entry.pubkey, entry.node_id.as_str()) {
            if previous_node != entry.node_id.as_str() {
                return CohortVerdict { valid: false, distinct_signers: 0, k };
            }
        }
    }
    let mut seen: Vec<String> = Vec::new();
    for s in proof {
        if s.alg != ALG_ED25519 {
            continue;
        }
        let entry = match roster.active_at(&s.node_id, epoch) {
            Some(e) => e,
            None => continue,
        };
        if entry.alg != ALG_ED25519 {
            continue;
        }
        let id = match mode {
            QuorumMode::ByNode => &entry.node_id,
            QuorumMode::ByOperator => &entry.operator,
        };
        let counted = seen.contains(id);
        if counted && observe.is_none() {
            continue;
        }
        if verify_signature(&entry.pubkey, &root, &s.sig) {
            if !counted {
                seen.push(id.clone());
            }
            if let Some(observer) = observe.as_mut() {
                observer(entry);
            }
        }
    }
    CohortVerdict {
        valid: seen.len() >= k,
        distinct_signers: seen.len(),
        k,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{keygen, sign_root, roster::{NodeStatus, RosterEntry}};

    fn fields(doc: u8) -> CoreFields {
        CoreFields {
            network_id: None,
            doc_digest: [doc; 32],
            prev_digest: [0; 32],
            workflow_id: "wf".into(),
            step_index: 1,
            issuer: "tl-0".into(),
            nonce: [4; 16],
            roster_epoch: 1,
            meta_digest: [5; 32],
            ring_digest: [6; 32],
        }
    }

    // n nodes, each its own operator op-i; returns seeds + roster.
    fn network(n: usize) -> (Vec<[u8; 32]>, Roster) {
        let mut seeds = Vec::new();
        let mut entries = Vec::new();
        for i in 0..n {
            let (seed, pk) = keygen().unwrap();
            seeds.push(seed);
            entries.push(RosterEntry {
                node_id: format!("tl-{}", i),
                pubkey: pk,
                alg: ALG_ED25519,
                operator: format!("op-{}", i),
                region: "EU".into(),
                status: NodeStatus::Active,
                valid_from: 0,
                valid_to: None,
            });
        }
        (seeds, Roster { epoch: 1, entries })
    }

    fn sign_as(seeds: &[[u8; 32]], roster: &Roster, who: &[usize], f: &CoreFields) -> Vec<CohortSig> {
        let root = f.root();
        who.iter()
            .map(|&i| CohortSig {
                node_id: roster.entries[i].node_id.clone(),
                alg: ALG_ED25519,
                sig: sign_root(&seeds[i], &root),
            })
            .collect()
    }

    #[test]
    fn roster_and_proof_algorithms_must_both_be_ed25519() {
        let (seeds, mut roster) = network(2);
        let f = fields(1);
        let mut proof = sign_as(&seeds, &roster, &[0, 1], &f);
        for mode in [QuorumMode::ByNode, QuorumMode::ByOperator] {
            assert!(verify_cohort(&f, &proof, &roster, 2, mode).valid);
            roster.entries[1].alg = 0x02;
            let verdict = verify_cohort(&f, &proof, &roster, 2, mode);
            assert!(!verdict.valid);
            assert_eq!(verdict.distinct_signers, 1);
            roster.entries[1].alg = ALG_ED25519;
            proof[1].alg = 0x02;
            let verdict = verify_cohort(&f, &proof, &roster, 2, mode);
            assert!(!verdict.valid);
            assert_eq!(verdict.distinct_signers, 1);
            proof[1].alg = ALG_ED25519;
            assert!(verify_cohort(&f, &proof, &roster, 2, mode).valid);
        }
    }

    // Test 1: k valid sigs from k distinct operators -> VALID
    #[test]
    fn t1_quorum_reached_is_valid() {
        let (seeds, roster) = network(11);
        let f = fields(1);
        let proof = sign_as(&seeds, &roster, &[0, 1, 2, 3, 4, 5], &f);
        assert!(verify_cohort(&f, &proof, &roster, 6, QuorumMode::ByOperator).valid);
    }

    // Test 2: any tampered content byte -> root changes -> NOT VALID
    #[test]
    fn t2_tampered_content_is_not_valid() {
        let (seeds, roster) = network(11);
        let f = fields(1);
        let proof = sign_as(&seeds, &roster, &[0, 1, 2, 3, 4, 5], &f);
        let mut tampered = f.clone();
        tampered.step_index = 999; // change one core field
        assert!(!verify_cohort(&tampered, &proof, &roster, 6, QuorumMode::ByOperator).valid);
    }

    // Test 3: k-1 sigs -> NOT VALID
    #[test]
    fn t3_below_threshold_is_not_valid() {
        let (seeds, roster) = network(11);
        let f = fields(1);
        let proof = sign_as(&seeds, &roster, &[0, 1, 2, 3, 4], &f); // 5 < 6
        assert!(!verify_cohort(&f, &proof, &roster, 6, QuorumMode::ByOperator).valid);
    }

    #[test]
    fn ambiguous_active_key_rejects_anchor_regardless_of_proof_order() {
        let (mut seeds, mut roster) = network(3);
        let f = fields(1);
        let sufficient = sign_as(&seeds, &roster, &[0, 2], &f);
        for mode in [QuorumMode::ByNode, QuorumMode::ByOperator] {
            assert!(verify_cohort(&f, &sufficient, &roster, 2, mode).valid);
        }
        seeds[1] = seeds[0];
        roster.entries[1].pubkey = roster.entries[0].pubkey;
        let proof = sign_as(&seeds, &roster, &[0, 1, 2], &f);
        let mut reversed = proof.clone();
        reversed.reverse();
        for mode in [QuorumMode::ByNode, QuorumMode::ByOperator] {
            for candidate in [&proof, &reversed, &sufficient] {
                let verdict = verify_cohort(&f, candidate, &roster, 2, mode);
                assert_eq!(verdict, CohortVerdict { valid: false, distinct_signers: 0, k: 2 });
            }
        }
    }

    #[test]
    fn inactive_key_aliases_do_not_invalidate_the_epoch_anchor() {
        let (seeds, mut roster) = network(2);
        let f = fields(1);
        roster.entries[0].valid_from = f.roster_epoch;
        let proof = sign_as(&seeds, &roster, &[0, 1], &f);
        for (status, from, to) in [
            (NodeStatus::Active, 0, Some(f.roster_epoch)),
            (NodeStatus::Active, f.roster_epoch + 1, None),
            (NodeStatus::Revoked, 0, None),
        ] {
            let mut alias = roster.entries[0].clone();
            alias.node_id = "tl-historical-alias".into();
            alias.operator = "op-historical-alias".into();
            alias.status = status;
            alias.valid_from = from;
            alias.valid_to = to;
            roster.entries.push(alias);
            for mode in [QuorumMode::ByNode, QuorumMode::ByOperator] {
                let verdict = verify_cohort(&f, &proof, &roster, 2, mode);
                assert_eq!(verdict, CohortVerdict { valid: true, distinct_signers: 2, k: 2 });
            }
            roster.entries.pop();
        }
    }

    // Test 4: k sigs but < k distinct OPERATORS -> NOT VALID (by_operator);
    // the SAME proof is VALID by_node (the quorum_mode flag in action).
    #[test]
    fn t4_distinct_operators_enforced() {
        let (mut seeds, mut roster) = network(2);
        // add a 3rd node owned by the SAME operator as node 0
        let (seed2, pk2) = keygen().unwrap();
        seeds.push(seed2);
        roster.entries.push(RosterEntry {
            node_id: "tl-2".into(),
            pubkey: pk2,
            alg: ALG_ED25519,
            operator: "op-0".into(), // same operator as tl-0
            region: "EU".into(),
            status: NodeStatus::Active,
            valid_from: 0,
            valid_to: None,
        });
        let f = fields(1);
        // tl-0 and tl-2 => 2 sigs, 2 distinct NODES but only 1 distinct OPERATOR
        let proof = sign_as(&seeds, &roster, &[0, 2], &f);
        assert!(!verify_cohort(&f, &proof, &roster, 2, QuorumMode::ByOperator).valid);
        assert!(verify_cohort(&f, &proof, &roster, 2, QuorumMode::ByNode).valid);
    }

    // Test 5: signature from a revoked / nonexistent node is not counted
    #[test]
    fn t5_revoked_or_unknown_not_counted() {
        let (seeds, mut roster) = network(11);
        let f = fields(1);
        let proof = sign_as(&seeds, &roster, &[0, 1, 2, 3, 4, 5], &f);
        // revoke tl-5 -> only 5 valid -> NOT VALID at k=6
        roster.entries[5].status = NodeStatus::Revoked;
        assert!(!verify_cohort(&f, &proof, &roster, 6, QuorumMode::ByOperator).valid);
        // a sig claiming an unknown node is ignored
        let mut p2 = sign_as(&seeds, &roster, &[0, 1, 2, 3, 4], &f);
        p2.push(CohortSig { node_id: "ghost".into(), alg: ALG_ED25519, sig: [0; 64] });
        assert!(!verify_cohort(&f, &p2, &roster, 6, QuorumMode::ByOperator).valid);
    }

    // Test 6 (THE main one): fabrication from scratch on a machine WITHOUT the
    // nodes' private keys. The attacker has every public key and the full
    // algorithm, builds a receipt for a NEW document, recomputes all hashes/root
    // — but cannot produce k real signatures.
    #[test]
    fn t6_fabrication_from_scratch_is_not_valid() {
        let (_honest_seeds, roster) = network(11);
        // attacker only sees the roster (public keys) + algorithm. New document:
        let forged = fields(0xAA);

        // ---- BEFORE (hash-only world): any party with public inputs reproduces
        // the "proof" hash, so the fabricated receipt passes. This is the hole.
        let before_proof = *blake3::hash(&forged.canonical_bytes()).as_bytes();
        let before_valid = before_proof == *blake3::hash(&forged.canonical_bytes()).as_bytes();
        assert!(before_valid, "hash-only model accepts a fabricated receipt (the hole)");

        // ---- AFTER (signatures): attacker has no private keys. Best it can do is
        // sign with keys IT controls (fresh keypairs not in the roster).
        let mut attacker_proof = Vec::new();
        for i in 0..11 {
            let (atk_seed, _atk_pk) = keygen().unwrap();
            attacker_proof.push(CohortSig {
                node_id: format!("tl-{}", i), // claims a real node...
                alg: ALG_ED25519,
                sig: sign_root(&atk_seed, &forged.root()), // ...but signs with a key not on the roster
            });
        }
        let verdict = verify_cohort(&forged, &attacker_proof, &roster, 6, QuorumMode::ByOperator);
        assert!(!verdict.valid, "signatures: fabrication-from-scratch is NOT VALID");
        assert_eq!(verdict.distinct_signers, 0, "no signature matches a roster key");
    }

    fn checked_once(
        fields: &CoreFields, proof: &[CohortSig], roster: &Roster, collect: bool,
    ) -> (CohortVerdict, usize, Vec<String>) {
        let mut calls = 0;
        let mut observed = Vec::new();
        let mut callback = |entry: &RosterEntry| observed.push(entry.node_id.clone());
        let observer: Option<&mut dyn FnMut(&RosterEntry)> =
            if collect { Some(&mut callback) } else { None };
        let verdict = verify_cohort_observed(
            fields, proof, roster, 2, QuorumMode::ByOperator, observer,
            |key, root, signature| {
                calls += 1;
                verify_root(key, root, signature)
            },
        );
        (verdict, calls, observed)
    }

    #[test]
    fn collected_signers_reuse_one_crypto_check_per_eligible_proof() {
        let (seeds, mut roster) = network(4);
        roster.entries[1].operator = roster.entries[0].operator.clone();
        roster.entries[3].status = NodeStatus::Revoked;
        let f = fields(1);
        let mut proof = sign_as(&seeds, &roster, &[0, 2, 1], &f);
        let mut invalid = proof[2].clone(); invalid.sig[0] ^= 1; proof.push(invalid);
        proof.extend(sign_as(&seeds, &roster, &[3], &f)); // inactive key: no crypto
        let mut unknown = proof[0].clone(); unknown.node_id = "absent".into(); proof.push(unknown);
        let mut wrong_alg = proof[0].clone(); wrong_alg.alg = 99; proof.push(wrong_alg);

        let (verdict, calls, observed) = checked_once(&f, &proof, &roster, true);
        assert!(verdict.valid); assert_eq!(verdict.distinct_signers, 2);
        assert_eq!(calls, 4); // three good eligible proofs plus one bad eligible proof
        assert_eq!(observed, vec!["tl-0", "tl-2", "tl-1"]);
        let (same, authenticated) = verify_cohort_with_signers(
            &f, &proof, &roster, 2, QuorumMode::ByOperator,
        );
        assert_eq!(same, verdict);
        assert_eq!(authenticated.iter().map(|s| s.node_id.as_str()).collect::<Vec<_>>(),
            vec!["tl-0", "tl-2", "tl-1"]);
    }

    #[test]
    fn boolean_quorum_does_not_authenticate_unused_operator_duplicates() {
        let (seeds, mut roster) = network(3);
        roster.entries[1].operator = roster.entries[0].operator.clone();
        let f = fields(1); let proof = sign_as(&seeds, &roster, &[0, 1, 2], &f);
        let (plain, plain_calls, _) = checked_once(&f, &proof, &roster, false);
        let (detailed, detailed_calls, observed) = checked_once(&f, &proof, &roster, true);
        assert_eq!(plain, detailed); assert!(plain.valid);
        assert_eq!(plain_calls, 2); assert_eq!(detailed_calls, 3);
        assert_eq!(observed.len(), 3);
    }

    #[test]
    fn collected_signers_deduplicate_identity_and_ignore_invalid_extra_proof() {
        let (seeds, roster) = network(3); let f = fields(1);
        let mut proof = sign_as(&seeds, &roster, &[0, 1, 2, 0], &f);
        proof[2].sig[0] ^= 1;
        let (verdict, calls, _) = checked_once(&f, &proof, &roster, true);
        assert!(verdict.valid); assert_eq!(calls, 4);
        let (same, signers) = verify_cohort_with_signers(
            &f, &proof, &roster, 2, QuorumMode::ByOperator,
        );
        assert_eq!(same, verdict); assert_eq!(signers.len(), 2);
        assert_eq!(signers[0].node_id, "tl-0"); assert_eq!(signers[1].node_id, "tl-1");

        let mut below = proof; below[1].sig[0] ^= 1;
        let (refused, _, _) = checked_once(&f, &below, &roster, true);
        assert!(!refused.valid); assert_eq!(refused.distinct_signers, 1);
    }

}
