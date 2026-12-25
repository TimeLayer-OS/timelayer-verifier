//! Additional signatures for a V4 receipt. The caller authenticates the interval
//! and selects the latest policy from trusted history before using this module.

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tl_cohort_sig::{
    policy::{encode_policy, policy_hash, Limits, Policy},
    receipt::SignedReceipt,
    verify_root, CoreFields, ALG_ED25519,
};

const ROSTER_DOMAIN: &[u8] = b"TimeLayer-pq-network/roster/ml-dsa-65/v1\0";
const SIGN_DOMAIN: &[u8] = b"TimeLayer-pq-network/receipt/ed25519+ml-dsa-65/v1\0";
const KEY_LEN: usize = 1952;
const INVALID: &str = "invalid PQ receipt or roster";

pub(crate) fn pin(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

// The canonical policy commits to the sorted member IDs, Ed keys, permissions,
// validity windows and revocations. Each slot below follows that same ID order.
fn layout(policy: &Policy) -> Result<(Vec<u8>, Vec<&str>), String> {
    let bytes = encode_policy(policy, &Limits::default()).map_err(|_| INVALID)?;
    let mut ed = BTreeSet::new();
    if policy.roster.entries.iter().any(|e| !ed.insert(e.pubkey)) {
        return Err(INVALID.into());
    }
    let mut out = ROSTER_DOMAIN.to_vec();
    out.extend_from_slice(&policy.epoch.to_be_bytes());
    out.extend_from_slice(&policy_hash(&bytes));
    out.extend_from_slice(&(policy.roster.entries.len() as u32).to_be_bytes());
    let mut ids: Vec<_> = policy
        .roster
        .entries
        .iter()
        .map(|e| e.node_id.as_str())
        .collect();
    ids.sort_unstable();
    Ok((out, ids))
}

fn check_key<'a>(seen: &mut BTreeSet<&'a [u8]>, key: &'a [u8]) -> Result<(), String> {
    if key.len() != KEY_LEN || key.iter().all(|&b| b == 0) || !seen.insert(key) {
        return Err(INVALID.into());
    }
    Ok(())
}

fn checked_keys<'a>(
    policy: &'a Policy,
    roster: &'a [u8],
    trusted: [u8; 32],
    core: &CoreFields,
) -> Result<BTreeMap<&'a str, &'a [u8]>, String> {
    if core.network_id != Some(policy.network)
        || core.roster_epoch != policy.epoch
        || core.workflow_id != policy.touch.cohort_id
        || policy
            .roster
            .active_at(&core.issuer, policy.epoch)
            .is_none()
    {
        return Err(INVALID.into());
    }
    roster_keys(policy, roster, trusted)
}

fn roster_keys<'a>(
    policy: &'a Policy,
    roster: &'a [u8],
    trusted: [u8; 32],
) -> Result<BTreeMap<&'a str, &'a [u8]>, String> {
    let (prefix, ids) = layout(policy)?;
    let body = roster.strip_prefix(prefix.as_slice()).ok_or(INVALID)?;
    if body.len() != ids.len() * KEY_LEN || pin(roster) != trusted {
        return Err(INVALID.into());
    }
    let mut keys = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (id, key) in ids.into_iter().zip(body.chunks_exact(KEY_LEN)) {
        check_key(&mut seen, key)?;
        keys.insert(id, key);
    }
    Ok(keys)
}

fn message(
    policy: &Policy,
    trusted: [u8; 32],
    root: &[u8; 32],
    member: &str,
    ed: &[u8; 64],
) -> Result<Vec<u8>, String> {
    let entry = policy
        .roster
        .active_at(member, policy.epoch)
        .ok_or(INVALID)?;
    if !verify_root(&entry.pubkey, root, ed) {
        return Err(INVALID.into());
    }
    let mut bytes = SIGN_DOMAIN.to_vec();
    bytes.extend_from_slice(&trusted);
    bytes.extend_from_slice(root);
    bytes.extend_from_slice(&(member.len() as u16).to_be_bytes());
    bytes.extend_from_slice(member.as_bytes());
    bytes.extend_from_slice(&entry.pubkey);
    bytes.extend_from_slice(ed);
    Ok(bytes)
}

/// Require a matching pair for every proof entry, even beyond the Ed quorum.
pub(crate) fn verify(
    policy: &Policy,
    roster: &[u8],
    trusted: [u8; 32],
    receipt: &SignedReceipt,
    signatures: &[Vec<u8>],
) -> Result<(), String> {
    let proof = &receipt.cohort_proof;
    if proof.len() != signatures.len()
        || proof.len() < policy.receipt_k as usize
        || proof.len() > policy.roster.entries.len()
        || signatures.iter().any(|s| s.len() != 3309)
    {
        return Err(INVALID.into());
    }
    let keys = checked_keys(policy, roster, trusted, &receipt.core)?;
    let mut seen = BTreeSet::new();
    if proof
        .iter()
        .any(|vote| vote.alg != ALG_ED25519 || !seen.insert(&vote.node_id))
        || !receipt
            .verify(
                &policy.roster,
                policy.receipt_k as usize,
                policy.receipt_mode,
            )
            .valid
    {
        return Err(INVALID.into());
    }
    let root = receipt.root();
    for (vote, raw) in proof.iter().zip(signatures) {
        let bytes = message(policy, trusted, &root, &vote.node_id, &vote.sig)?;
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(
            *keys.get(vote.node_id.as_str()).ok_or(INVALID)?,
        )
        .map_err(|_| INVALID)?;
        let signature = Signature::<MlDsa65>::try_from(raw.as_slice()).map_err(|_| INVALID)?;
        VerifyingKey::decode(&encoded)
            .verify(&bytes, &signature)
            .map_err(|_| INVALID)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roster_requires_distinct_nonzero_keys_of_exact_length() {
        let mut seen = BTreeSet::new();
        let first = [1; KEY_LEN];
        assert!(check_key(&mut seen, &[0; KEY_LEN]).is_err());
        assert!(check_key(&mut seen, &first[..KEY_LEN - 1]).is_err());
        assert!(check_key(&mut seen, &[1; KEY_LEN + 1]).is_err());
        assert!(check_key(&mut seen, &first).is_ok());
        assert!(check_key(&mut seen, &first).is_err());
        assert!(check_key(&mut seen, &[2; KEY_LEN]).is_ok());
    }
}
