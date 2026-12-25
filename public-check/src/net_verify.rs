//! Offline verification against the latest epoch in the caller's trusted history.
use crate::network;
use tl_cohort_sig::{policy::History, receipt::SignedReceipt};
use tl_finality::decode_tlbundle;
use tl_receipts::ReceiptStatus;
use tl_verify_authn::verify_bytes_with_history;
use tl_verify_public::PublicVerdict;

const MAGIC: &[u8; 7] = b"TLNET01";
const SIGNATURE_BYTES: usize = 3309;

fn signatures(proof: &[u8], pin: [u8; 32], signers: usize) -> Result<Vec<Vec<u8>>, String> {
    let (count, body) = proof
        .strip_prefix(MAGIC)
        .and_then(|bytes| bytes.strip_prefix(&pin))
        .and_then(|bytes| bytes.split_first_chunk::<4>())
        .ok_or("invalid network proof header")?;
    let count = u32::from_be_bytes(*count) as usize;
    if count == 0 || count != signers || count.checked_mul(SIGNATURE_BYTES) != Some(body.len()) {
        return Err("invalid network proof".into());
    }
    Ok(body
        .chunks_exact(SIGNATURE_BYTES)
        .map(<[u8]>::to_vec)
        .collect())
}

/// Both trust anchors come from the caller. Pass the original action bytes as expected.
pub(crate) fn check(
    history: &History,
    roster: &[u8],
    pin: [u8; 32],
    cert: &[u8],
    bundle: &[u8],
    expected: &[u8],
    proof: &[u8],
) -> Result<(), String> {
    if !matches!(
        verify_bytes_with_history(cert, Some(bundle), history, Some(expected)),
        PublicVerdict::VALID(ReceiptStatus::FINAL)
    ) {
        return Err("receipt verification failed".into());
    }
    let bundle = decode_tlbundle(bundle).map_err(|_| "invalid bundle")?;
    let receipt = SignedReceipt::decode(&bundle.signed_receipt).ok_or("invalid signed receipt")?;
    let policy = history.latest().policy();
    if receipt.core.roster_epoch != policy.epoch {
        return Err("receipt outside latest epoch".into());
    }
    if network::pin(roster) != pin {
        return Err("untrusted roster".into());
    }
    let ordered = signatures(proof, pin, receipt.cohort_proof.len())?;
    network::verify(policy, roster, pin, &receipt, &ordered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_requires_exact_ordered_blocks_and_external_pin() {
        let pin = [7; 32];
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&pin);
        bytes.extend_from_slice(&2u32.to_be_bytes());
        bytes.extend_from_slice(&[1; SIGNATURE_BYTES]);
        bytes.extend_from_slice(&[2; SIGNATURE_BYTES]);
        assert_eq!(
            signatures(&bytes, pin, 2).unwrap(),
            [vec![1; SIGNATURE_BYTES], vec![2; SIGNATURE_BYTES]]
        );
        assert!(signatures(&bytes, [8; 32], 2).is_err());
        assert!(signatures(&bytes, pin, 1).is_err());
        for end in [0, 42, 43, bytes.len() - 1] {
            assert!(signatures(&bytes[..end], pin, 2).is_err());
        }
        bytes.push(0);
        assert!(signatures(&bytes, pin, 2).is_err());
        bytes.pop();
        bytes[0] ^= 1;
        assert!(signatures(&bytes, pin, 2).is_err());
        bytes[0] ^= 1;
        bytes[39..43].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(signatures(&bytes, pin, 2).is_err());
        bytes.truncate(43);
        bytes[39..].fill(0);
        assert!(signatures(&bytes, pin, 0).is_err());
    }
}
