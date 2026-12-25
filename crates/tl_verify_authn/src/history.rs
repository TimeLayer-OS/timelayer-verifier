//! Offline historical verification with stable, public failure categories.
//! Trust is external. Missing network binding never falls back to legacy.
use super::{MAX_BUNDLE_BYTES,MAX_CERT_BYTES,expected_subject_matches,signature_check_decoded};
use tl_cohort_sig::policy::History;
use tl_cohort_sig::receipt::SignedReceipt;
use tl_finality::{decode_tlbundle,decode_tlcert};
use tl_verify_public::PublicVerdict;
use tl_receipts::ReceiptStatus;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum HistoryFailure {
    InputTooLarge, MalformedCertificate, MissingBundle, MalformedBundle,
    MalformedSignedReceipt, UnknownEpoch, MissingNetworkId, NetworkMismatch,
    HistoricalProfileMismatch, EpochSignaturePolicyMismatch, ContentMismatch,
    MissingMaterial,
}
impl HistoryFailure {
    pub fn code(self)->&'static str {
        match self {
            Self::InputTooLarge=>"INPUT_TOO_LARGE",
            Self::MalformedCertificate=>"MALFORMED_CERTIFICATE",
            Self::MissingBundle=>"MISSING_BUNDLE",
            Self::MalformedBundle=>"MALFORMED_BUNDLE",
            Self::MalformedSignedReceipt=>"MALFORMED_SIGNED_RECEIPT",
            Self::UnknownEpoch=>"UNKNOWN_EPOCH",
            Self::MissingNetworkId=>"MISSING_SIGNED_NETWORK_ID",
            Self::NetworkMismatch=>"SIGNED_NETWORK_MISMATCH",
            Self::HistoricalProfileMismatch=>"HISTORICAL_PROFILE_MISMATCH",
            Self::EpochSignaturePolicyMismatch=>"EPOCH_SIGNATURE_POLICY_MISMATCH",
            Self::ContentMismatch=>"RECEIPT_CONTENT_MISMATCH",
            Self::MissingMaterial=>"MISSING_VERIFICATION_MATERIAL",
        }
    }
    pub fn is_unverifiable(self)->bool {
        matches!(self,Self::UnknownEpoch|Self::MissingBundle|Self::MissingMaterial|Self::InputTooLarge|Self::MalformedCertificate|Self::MalformedBundle|Self::MalformedSignedReceipt)
    }
    fn verdict(self)->PublicVerdict {
        if self.is_unverifiable() {
            PublicVerdict::UNVERIFIABLE{missing:self.code().into()}
        } else {
            PublicVerdict::DIVERGENT{reason:self.code().into(),location:"historical verification".into()}
        }
    }
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct HistoryVerification {
    pub epoch:u64,
    pub network:[u8;32],
    pub warnings:Vec<LaterRevocation>,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct LaterRevocation {
    pub node_id:String,
    pub public_key:[u8;32],
    pub revoked_in_epoch:u64,
}

/// Verify ONLY against the signed epoch's immutable authenticated policy.
/// No real-world execution, wall clock, latest revocation or global
/// non-equivocation is inferred from a successful result.
pub fn verify_history_detailed(
    cert_bytes:&[u8],bundle_bytes:Option<&[u8]>,history:&History,expected:Option<&[u8]>,
)->Result<HistoryVerification,HistoryFailure> {
    verify_history_impl(cert_bytes,bundle_bytes,history,expected,true)
}

fn verify_history_impl(
    cert_bytes:&[u8],bundle_bytes:Option<&[u8]>,history:&History,expected:Option<&[u8]>,
    include_warnings:bool,
)->Result<HistoryVerification,HistoryFailure> {
    if cert_bytes.len()>MAX_CERT_BYTES || bundle_bytes.map_or(false,|b|b.len()>MAX_BUNDLE_BYTES) {
        return Err(HistoryFailure::InputTooLarge);
    }
    let cert=decode_tlcert(cert_bytes).map_err(|_|HistoryFailure::MalformedCertificate)?;
    let raw=bundle_bytes.ok_or(HistoryFailure::MissingBundle)?;
    let bundle=decode_tlbundle(raw).map_err(|_|HistoryFailure::MalformedBundle)?;
    let receipt=SignedReceipt::decode(&bundle.signed_receipt).ok_or(HistoryFailure::MalformedSignedReceipt)?;
    let epoch=receipt.core.roster_epoch;
    let p=history.resolve(epoch).ok_or(HistoryFailure::UnknownEpoch)?.policy();
    let network=receipt.core.network_id.ok_or(HistoryFailure::MissingNetworkId)?;
    if network!=p.network {return Err(HistoryFailure::NetworkMismatch);}
    let count=cert.peers.len();
    if receipt.core.workflow_id!=p.touch.cohort_id || cert.cohort_id.0!=p.touch.cohort_id ||
        count<(p.touch.witness_min as usize) || count>(p.touch.witness_limit as usize) {
        return Err(HistoryFailure::HistoricalProfileMismatch);
    }
    // Preserve the typed gate order, but authenticate each eligible proof only
    // once. A latest-epoch receipt cannot have a later supplied revocation.
    let collect_signers=include_warnings && history.latest().policy().epoch>epoch;
    let signers=signature_check_decoded(
        &cert,&receipt,&p.roster,p.receipt_k as usize,p.receipt_mode,collect_signers,
    ).map_err(|_|HistoryFailure::EpochSignaturePolicyMismatch)?;
    if expected.map_or(false,|subject|!expected_subject_matches(&cert,subject)) {
        return Err(HistoryFailure::ContentMismatch);
    }
    // Signature and subject checks above supplement, never replace, Layer A.
    // Reuse decoded bytes and do not re-enter the signature-bearing wrapper.
    match tl_verify_public::verify(&cert,Some(&bundle)) {
        PublicVerdict::VALID(ReceiptStatus::FINAL)=>{
            let mut warnings=Vec::new();
            for signer in signers {
                if let Some(revoked_in_epoch)=history.revocation_after(&signer.node_id,&signer.public_key,epoch) {
                    warnings.push(LaterRevocation{
                        node_id:signer.node_id,public_key:signer.public_key,revoked_in_epoch,
                    });
                }
            }
            warnings.sort_by(|a,b|a.node_id.cmp(&b.node_id).then(a.public_key.cmp(&b.public_key)));
            Ok(HistoryVerification{epoch,network,warnings})
        },
        PublicVerdict::UNVERIFIABLE{..}=>Err(HistoryFailure::MissingMaterial),
        _=>Err(HistoryFailure::ContentMismatch),
    }
}
pub fn verify_bytes_with_history(
    cert_bytes:&[u8],bundle_bytes:Option<&[u8]>,history:&History,expected:Option<&[u8]>,
)->PublicVerdict {
    match verify_history_impl(cert_bytes,bundle_bytes,history,expected,false) {
        Ok(_)=>PublicVerdict::VALID(ReceiptStatus::FINAL),
        Err(error)=>error.verdict(),
    }
}
