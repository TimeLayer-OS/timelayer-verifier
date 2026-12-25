//! Authenticated history of V2 signer policies; no runtime activation or I/O.
//! Trust begins only at an explicitly supplied genesis hash and network ID.
//! Fork refusal here is LOCAL. Global non-equivocation also needs durable voting
//! and the declared operator-fault assumptions, neither provided by this module.
use crate::proof::QuorumMode;
use crate::roster::{NodeStatus, Roster, RosterEntry};
use crate::ALG_ED25519;
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};

const POLICY_DOMAIN: &[u8] = b"TimeLayer-policy-v1\x00";
const UPDATE_DOMAIN: &[u8] = b"TimeLayer-policy-update-v1\x00";
const APPROVAL_DOMAIN: &[u8] = b"TimeLayer-policy-approval-v1\x00";
const ID_MAX: usize = 128;
const REGION_MAX: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    Invalid(&'static str), Limit(&'static str), WrongPin, WrongNetwork,
    WrongParent, WrongEpoch, Fork, UnsupportedChange, BadApproval, BelowGovernance,
}
type Result<T> = std::result::Result<T, PolicyError>;

/// Local resource limits, supplied by the embedding application. Increasing a
/// local storage quota does not change any network policy or authorize a node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub policy_bytes: usize,
    pub update_bytes: usize,
    pub nodes: usize,
    pub governance_keys: usize,
    pub history_bytes: usize,
    pub history_epochs: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self { policy_bytes: 4*1024*1024, update_bytes: 8*1024*1024,
            nodes: 50_000, governance_keys: 10_000,
            history_bytes: 64*1024*1024, history_epochs: 256 }
    }
}

/// The fixed V2 ring preimage/profile, NOT the roster of physical signers.
/// Member order is significant to the existing V2 touch digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V2TouchProfile {
    pub cohort_id: String,
    pub ring_members: Vec<String>,
    pub witness_min: u32,
    pub witness_limit: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceKey {
    pub operator: String,
    pub pubkey: [u8;32],
}
/// Untrusted policy description. Creating/decoding this object assigns no trust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub network: [u8;32],
    pub epoch: u64,
    pub parent_hash: [u8;32],
    pub roster: Roster,
    pub receipt_k: u32,
    pub receipt_mode: QuorumMode,
    pub touch: V2TouchProfile,
    pub governance: Vec<GovernanceKey>,
    pub governance_f: u32,
    pub governance_g: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub operator: String,
    pub signature: [u8;64],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Update {
    pub policy: Policy,
    pub approvals: Vec<Approval>,
}
#[derive(Clone, Debug)]
pub struct TrustedPolicy {
    policy: Policy,
    hash: [u8;32],
    authorization: Vec<u8>,
}
impl TrustedPolicy {
    pub fn policy(&self) -> &Policy { &self.policy }
    pub fn hash(&self) -> [u8;32] { self.hash }
    /// Genesis canonical policy, or the authenticated canonical update.
    pub fn authorization_bytes(&self) -> &[u8] { &self.authorization }
}
/// An owned, immutable transition checked against one trusted parent snapshot.
/// This is not an approval certificate and does not establish durable voting.
#[derive(Clone, Debug)]
pub struct CheckedProposal {
    policy: Policy,
    parent_policy: Policy,
    network: [u8;32],
    genesis_pin: [u8;32],
    parent_hash: [u8;32],
    canonical: Vec<u8>,
    hash: [u8;32],
    message: [u8;32],
}
impl CheckedProposal {
    pub fn policy(&self)->&Policy { &self.policy }
    pub fn parent_policy(&self)->&Policy { &self.parent_policy }
    pub fn network(&self)->[u8;32] { self.network }
    pub fn genesis_pin(&self)->[u8;32] { self.genesis_pin }
    pub fn parent_hash(&self)->[u8;32] { self.parent_hash }
    pub fn canonical_bytes(&self)->&[u8] { &self.canonical }
    pub fn hash(&self)->[u8;32] { self.hash }
    pub fn approval_message(&self)->[u8;32] { self.message }
}
#[derive(Clone, Debug)]
pub struct History {
    network: [u8;32],
    genesis_pin: [u8;32],
    entries: BTreeMap<u64,TrustedPolicy>,
    latest_epoch: u64,
    encoded_bytes: usize,
    limits: Limits,
}
fn id(value: &str) -> bool {
    !value.is_empty() && value.len()<=ID_MAX &&
        value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'|b'.'|b':'))
}
fn valid_key(bytes: &[u8;32]) -> bool {
    VerifyingKey::from_bytes(bytes).map(|key| !key.is_weak()).unwrap_or(false)
}
fn valid_limits(l: &Limits) -> Result<()> {
    if [l.policy_bytes,l.update_bytes,l.nodes,l.governance_keys,l.history_bytes,l.history_epochs]
        .contains(&0) { return Err(PolicyError::Limit("zero local limit")); }
    Ok(())
}
fn validate(p: &Policy, l: &Limits) -> Result<()> {
    valid_limits(l)?;
    if p.epoch==0 || p.roster.epoch!=p.epoch || p.network==[0;32] {
        return Err(PolicyError::Invalid("network or epoch"));
    }
    if p.roster.entries.is_empty() || p.roster.entries.len()>l.nodes {
        return Err(PolicyError::Limit("roster count"));
    }
    if !id(&p.touch.cohort_id) || p.touch.ring_members.is_empty() ||
        p.touch.ring_members.len()>l.nodes || p.touch.witness_min==0 ||
        p.touch.witness_min>p.touch.witness_limit ||
        p.touch.witness_limit as usize!=p.touch.ring_members.len() {
        return Err(PolicyError::Invalid("V2 touch profile"));
    }
    let mut ring_ids=BTreeSet::new();
    for n in &p.touch.ring_members {
        if !id(n) || !ring_ids.insert(n) { return Err(PolicyError::Invalid("ring member")); }
    }
    let mut nodes=BTreeSet::new();
    let mut all_receipt_keys=BTreeSet::new();
    let mut active_keys=BTreeSet::new();
    let mut operators=BTreeSet::new();
    let mut active_count=0usize;
    for e in &p.roster.entries {
        if !id(&e.node_id) || !id(&e.operator) || !nodes.insert(e.node_id.as_str()) ||
            e.alg!=ALG_ED25519 || !valid_key(&e.pubkey) || e.region.len()>REGION_MAX ||
            !e.region.bytes().all(|b| b.is_ascii_graphic()) ||
            e.valid_to.map_or(false,|to| to<=e.valid_from) {
            return Err(PolicyError::Invalid("roster entry"));
        }
        all_receipt_keys.insert(e.pubkey);
        if e.status==NodeStatus::Active && e.valid_from<=p.epoch &&
            e.valid_to.map_or(true,|to| p.epoch<to) {
            if !active_keys.insert(e.pubkey) { return Err(PolicyError::Invalid("aliased active key")); }
            operators.insert(e.operator.as_str()); active_count+=1;
        }
    }
    let receipt_count=match p.receipt_mode {
        QuorumMode::ByNode=>active_count, QuorumMode::ByOperator=>operators.len(),
    };
    if p.receipt_k==0 || p.receipt_k as usize>receipt_count ||
        p.receipt_k>p.touch.witness_limit ||
        active_count<(p.touch.witness_min as usize) {
        return Err(PolicyError::Invalid("receipt threshold"));
    }
    if p.governance.is_empty() || p.governance.len()>l.governance_keys {
        return Err(PolicyError::Limit("governance count"));
    }
    let mut gov_ids=BTreeSet::new(); let mut gov_keys=BTreeSet::new();
    for e in &p.governance {
        if !id(&e.operator) || !gov_ids.insert(e.operator.as_str()) ||
            !gov_keys.insert(e.pubkey) || !valid_key(&e.pubkey) ||
            all_receipt_keys.contains(&e.pubkey) || !operators.contains(e.operator.as_str()) {
            return Err(PolicyError::Invalid("governance identity"));
        }
    }
    let n=p.governance.len() as u64; let f=p.governance_f as u64; let g=p.governance_g as u64;
    // Safety intersection and availability are separate conditions.
    if f>=n || g==0 || g>n || 2*g<=n+f || g>n-f {
        return Err(PolicyError::Invalid("governance safety or availability"));
    }
    Ok(())
}
struct Writer { bytes: Vec<u8>, cap: usize }
impl Writer {
    fn put(&mut self,b: &[u8]) -> Result<()> {
        if self.bytes.len().checked_add(b.len()).filter(|n| *n<=self.cap).is_none() {
            return Err(PolicyError::Limit("encoded bytes"));
        }
        self.bytes.extend_from_slice(b); Ok(())
    }
    fn u8(&mut self,n:u8)->Result<()> {self.put(&[n])}
    fn u32(&mut self,n:u32)->Result<()> {self.put(&n.to_be_bytes())}
    fn u64(&mut self,n:u64)->Result<()> {self.put(&n.to_be_bytes())}
    fn count(&mut self,n:usize)->Result<()> {
        self.u32(u32::try_from(n).map_err(|_| PolicyError::Limit("count encoding"))?)
    }
    fn text(&mut self,s:&str)->Result<()> {
        let n=u16::try_from(s.len()).map_err(|_| PolicyError::Limit("text encoding"))?;
        self.put(&n.to_be_bytes())?; self.put(s.as_bytes())
    }
}
struct Reader<'a> { bytes:&'a [u8], pos:usize }
impl<'a> Reader<'a> {
    fn take(&mut self,n:usize)->Result<&'a [u8]> {
        let end=self.pos.checked_add(n).filter(|v| *v<=self.bytes.len())
            .ok_or(PolicyError::Invalid("truncated encoding"))?;
        let b=&self.bytes[self.pos..end]; self.pos=end; Ok(b)
    }
    fn array<const N:usize>(&mut self)->Result<[u8;N]> {
        self.take(N)?.try_into().map_err(|_| PolicyError::Invalid("fixed field"))
    }
    fn u8(&mut self)->Result<u8> {Ok(self.array::<1>()?[0])}
    fn u32(&mut self)->Result<u32> {Ok(u32::from_be_bytes(self.array()?))}
    fn u64(&mut self)->Result<u64> {Ok(u64::from_be_bytes(self.array()?))}
    fn count(&mut self,max:usize)->Result<usize> {
        let n=self.u32()? as usize;
        if n>max {return Err(PolicyError::Limit("decoded count"));} Ok(n)
    }
    fn text(&mut self,max:usize)->Result<String> {
        let n=u16::from_be_bytes(self.array()?) as usize;
        if n>max {return Err(PolicyError::Limit("decoded string"));}
        Ok(std::str::from_utf8(self.take(n)?).map_err(|_|PolicyError::Invalid("UTF-8"))?.to_owned())
    }
    fn domain(&mut self,expected:&[u8])->Result<()> {
        if self.take(expected.len())?!=expected {return Err(PolicyError::Invalid("domain"));}
        Ok(())
    }
    fn end(&self)->Result<()> {
        if self.pos!=self.bytes.len() {Err(PolicyError::Invalid("trailing bytes"))} else {Ok(())}
    }
}
pub fn encode_policy(p:&Policy,l:&Limits)->Result<Vec<u8>> {
    validate(p,l)?;
    let mut w=Writer{bytes:Vec::new(),cap:l.policy_bytes};
    w.put(POLICY_DOMAIN)?; w.put(&p.network)?; w.u64(p.epoch)?; w.put(&p.parent_hash)?;
    w.u32(p.receipt_k)?;
    w.u8(match p.receipt_mode {QuorumMode::ByNode=>0,QuorumMode::ByOperator=>1})?;
    w.text(&p.touch.cohort_id)?; w.u32(p.touch.witness_min)?; w.u32(p.touch.witness_limit)?;
    w.count(p.touch.ring_members.len())?;
    for member in &p.touch.ring_members {w.text(member)?;}
    w.u32(p.governance_f)?; w.u32(p.governance_g)?;
    let mut gov:Vec<_>=p.governance.iter().collect(); gov.sort_by(|a,b|a.operator.cmp(&b.operator));
    w.count(gov.len())?;
    for e in gov {w.text(&e.operator)?;w.put(&e.pubkey)?;}
    let mut nodes:Vec<_>=p.roster.entries.iter().collect(); nodes.sort_by(|a,b|a.node_id.cmp(&b.node_id));
    w.count(nodes.len())?;
    for e in nodes {
        w.text(&e.node_id)?;w.put(&e.pubkey)?;w.u8(e.alg)?;w.text(&e.operator)?;w.text(&e.region)?;
        w.u8(match e.status {NodeStatus::Active=>0,NodeStatus::Revoked=>1})?;
        w.u64(e.valid_from)?;
        match e.valid_to {None=>w.u8(0)?,Some(to)=>{w.u8(1)?;w.u64(to)?;}}
    }
    Ok(w.bytes)
}
pub fn decode_policy(bytes:&[u8],l:&Limits)->Result<Policy> {
    valid_limits(l)?;
    if bytes.len()>l.policy_bytes {return Err(PolicyError::Limit("policy bytes"));}
    let mut r=Reader{bytes,pos:0}; r.domain(POLICY_DOMAIN)?;
    let network=r.array()?; let epoch=r.u64()?;let parent_hash=r.array()?;let receipt_k=r.u32()?;
    let receipt_mode=match r.u8()? {0=>QuorumMode::ByNode,1=>QuorumMode::ByOperator,
        _=>return Err(PolicyError::Invalid("quorum mode"))};
    let cohort_id=r.text(ID_MAX)?;let witness_min=r.u32()?;let witness_limit=r.u32()?;
    let count=r.count(l.nodes)?;let mut ring_members=Vec::new();
    for _ in 0..count {ring_members.push(r.text(ID_MAX)?);}
    let governance_f=r.u32()?;let governance_g=r.u32()?;
    let count=r.count(l.governance_keys)?;let mut governance=Vec::new();
    for _ in 0..count {governance.push(GovernanceKey{operator:r.text(ID_MAX)?,pubkey:r.array()?});}
    let count=r.count(l.nodes)?;let mut entries=Vec::new();
    for _ in 0..count {
        let node_id=r.text(ID_MAX)?;let pubkey=r.array()?;let alg=r.u8()?;
        let operator=r.text(ID_MAX)?;let region=r.text(REGION_MAX)?;
        let status=match r.u8()? {0=>NodeStatus::Active,1=>NodeStatus::Revoked,
            _=>return Err(PolicyError::Invalid("node status"))};
        let valid_from=r.u64()?;
        let valid_to=match r.u8()? {0=>None,1=>Some(r.u64()?),
            _=>return Err(PolicyError::Invalid("valid_to tag"))};
        entries.push(RosterEntry{node_id,pubkey,alg,operator,region,status,valid_from,valid_to});
    }
    r.end()?;
    let p=Policy{network,epoch,parent_hash,roster:Roster{epoch,entries},receipt_k,receipt_mode,
        touch:V2TouchProfile{cohort_id,ring_members,witness_min,witness_limit},
        governance,governance_f,governance_g};
    // Reject alternate ordering/representations: exactly one encoding per policy.
    if encode_policy(&p,l)?!=bytes {return Err(PolicyError::Invalid("noncanonical policy"));}
    Ok(p)
}
pub fn policy_hash(canonical_policy:&[u8])->[u8;32] {
    *blake3::hash(canonical_policy).as_bytes()
}
/// Domain-separated approval message. The canonical policy hash includes its
/// network, predecessor, full membership and both distinct threshold policies.
/// This low-level function checks shape only. A voter must use
/// History::check_proposal and sign its CheckedProposal::approval_message.
pub fn approval_message(canonical_policy:&[u8],l:&Limits)->Result<[u8;32]> {
    decode_policy(canonical_policy,l)?;
    let mut h=blake3::Hasher::new();h.update(APPROVAL_DOMAIN);h.update(&policy_hash(canonical_policy));
    Ok(*h.finalize().as_bytes())
}
/// Strict signature primitive only; this does not assign an operator role.
/// Callers obtain authorized keys/message from a CheckedProposal's parent.
pub fn verify_approval_signature(key:&[u8;32],message:&[u8;32],signature:&[u8;64])->bool {
    let Ok(verifying)=VerifyingKey::from_bytes(key) else {return false;};
    !verifying.is_weak() && verifying.verify_strict(message,&Signature::from_bytes(signature)).is_ok()
}
pub fn encode_update(u:&Update,l:&Limits)->Result<Vec<u8>> {
    let body=encode_policy(&u.policy,l)?;
    if u.approvals.len()>l.governance_keys {return Err(PolicyError::Limit("approvals"));}
    let mut approvals:Vec<_>=u.approvals.iter().collect();
    approvals.sort_by(|a,b|a.operator.cmp(&b.operator));
    let mut last=None;
    for a in &approvals {
        if !id(&a.operator) || last==Some(a.operator.as_str()) {
            return Err(PolicyError::Invalid("duplicate or invalid approver"));
        }
        last=Some(a.operator.as_str());
    }
    let mut w=Writer{bytes:Vec::new(),cap:l.update_bytes};
    w.put(UPDATE_DOMAIN)?;w.count(body.len())?;w.put(&body)?;w.count(approvals.len())?;
    for a in approvals {w.text(&a.operator)?;w.put(&a.signature)?;} Ok(w.bytes)
}
pub fn decode_update(bytes:&[u8],l:&Limits)->Result<Update> {
    valid_limits(l)?;
    if bytes.len()>l.update_bytes {return Err(PolicyError::Limit("update bytes"));}
    let mut r=Reader{bytes,pos:0};r.domain(UPDATE_DOMAIN)?;
    let n=r.count(l.policy_bytes)?;let policy=decode_policy(r.take(n)?,l)?;
    let n=r.count(l.governance_keys)?;let mut approvals=Vec::new();
    for _ in 0..n {approvals.push(Approval{operator:r.text(ID_MAX)?,signature:r.array()?});}
    r.end()?;let u=Update{policy,approvals};
    if encode_update(&u,l)?!=bytes {return Err(PolicyError::Invalid("noncanonical update"));}
    Ok(u)
}
fn additive(parent:&Policy,child:&Policy)->Result<()> {
    if parent.receipt_k!=child.receipt_k || parent.receipt_mode!=child.receipt_mode ||
        parent.touch!=child.touch {return Err(PolicyError::UnsupportedChange);}
    let child_nodes:BTreeMap<_,_>=child.roster.entries.iter().map(|e|(e.node_id.as_str(),e)).collect();
    for old in &parent.roster.entries {
        let next=child_nodes.get(old.node_id.as_str()).copied().ok_or(PolicyError::UnsupportedChange)?;
        if next==old {
            // Expiry cannot silently deactivate an old member in an admission.
            if parent.roster.active_at(&old.node_id,parent.epoch).is_some() &&
                child.roster.active_at(&old.node_id,child.epoch).is_none() {
                return Err(PolicyError::UnsupportedChange);
            }
            continue;
        }
        // A receipt-key revocation is effective only in THIS successor epoch.
        // Preserve the identity/key/operator and all earlier signed snapshots.
        let mut revoked=old.clone();
        revoked.status=NodeStatus::Revoked;revoked.valid_to=Some(child.epoch);
        if old.status!=NodeStatus::Active ||
            parent.roster.active_at(&old.node_id,parent.epoch).is_none() || next!=&revoked {
            return Err(PolicyError::UnsupportedChange);
        }
    }
    let old_ids:BTreeSet<_>=parent.roster.entries.iter().map(|e|e.node_id.as_str()).collect();
    let old_keys:BTreeSet<_>=parent.roster.entries.iter().map(|e|e.pubkey).collect();
    for new in &child.roster.entries {
        if !old_ids.contains(new.node_id.as_str()) &&
            (new.status!=NodeStatus::Active || new.valid_from!=child.epoch || new.valid_to.is_some() ||
             old_keys.contains(&new.pubkey)) {
            return Err(PolicyError::UnsupportedChange);
        }
    }
    let child_gov:BTreeMap<_,_>=child.governance.iter().map(|e|(e.operator.as_str(),e)).collect();
    for old in &parent.governance {
        if child_gov.get(old.operator.as_str()).copied()!=Some(old) {
            return Err(PolicyError::UnsupportedChange);
        }
    }
    // Joining cannot silently reduce the preceding operator-fault assumptions
    // or the number of approvals required for a subsequent change.
    if child.governance_f<parent.governance_f || child.governance_g<parent.governance_g {
        return Err(PolicyError::UnsupportedChange);
    }
    Ok(())
}
impl History {
    pub fn bootstrap(bytes:&[u8],expected_network:[u8;32],external_pin:[u8;32],limits:Limits)->Result<Self> {
        let policy=decode_policy(bytes,&limits)?;
        if policy.network!=expected_network {return Err(PolicyError::WrongNetwork);}
        let hash=policy_hash(bytes);
        if hash!=external_pin {return Err(PolicyError::WrongPin);}
        if policy.parent_hash!=[0;32] {return Err(PolicyError::WrongParent);}
        if bytes.len()>limits.history_bytes {return Err(PolicyError::Limit("history bytes"));}
        let latest_epoch=policy.epoch;
        let entry=TrustedPolicy{policy,hash,authorization:bytes.to_vec()};
        let mut entries=BTreeMap::new();entries.insert(latest_epoch,entry);
        Ok(Self{network:expected_network,genesis_pin:external_pin,entries,latest_epoch,
            encoded_bytes:bytes.len(),limits})
    }
    pub fn resolve(&self,epoch:u64)->Option<&TrustedPolicy> {self.entries.get(&epoch)}
    /// Only observations present in this authenticated supplied history.
    /// Does not claim freshness, UTC issuance time or retrospective compromise.
    pub fn revocation_after(&self,node_id:&str,key:&[u8;32],epoch:u64)->Option<u64> {
        self.entries.range((std::ops::Bound::Excluded(epoch),std::ops::Bound::Unbounded))
            .find_map(|(_,trusted)|{
                let entry=trusted.policy.roster.lookup(node_id)?;
                if entry.pubkey!=*key || entry.status!=NodeStatus::Revoked {return None;}
                entry.valid_to.filter(|at|*at>epoch && *at<=trusted.policy.epoch)
            })
    }

    pub fn latest(&self)->&TrustedPolicy {
        // Construction is private and bootstrap always inserts the first entry.
        self.entries.get(&self.latest_epoch).expect("private nonempty history invariant")
    }
    pub fn genesis_pin(&self)->[u8;32] {self.genesis_pin}
    pub fn encoded_bytes(&self)->usize {self.encoded_bytes}
    pub fn len(&self)->usize {self.entries.len()}
    /// Validate a proposal before any signing. No approvals are required here.
    /// The returned object owns its exact canonical bytes and trusted parent
    /// snapshot, so callers cannot replace fields after validation.
    pub fn check_proposal(&self,canonical_policy:&[u8])->Result<CheckedProposal> {
        let child=decode_policy(canonical_policy,&self.limits)?;
        if child.network!=self.network {return Err(PolicyError::WrongNetwork);}
        if self.entries.contains_key(&child.epoch) {return Err(PolicyError::Fork);}
        let parent=self.latest();
        if child.parent_hash!=parent.hash {return Err(PolicyError::WrongParent);}
        if parent.policy.epoch.checked_add(1)!=Some(child.epoch) {return Err(PolicyError::WrongEpoch);}
        additive(&parent.policy,&child)?;
        Ok(CheckedProposal{policy:child,parent_policy:parent.policy.clone(),
            network:self.network,genesis_pin:self.genesis_pin,parent_hash:parent.hash,
            canonical:canonical_policy.to_vec(),hash:policy_hash(canonical_policy),
            message:approval_message(canonical_policy,&self.limits)?})
    }
    /// Returns a NEW history. On every error the previous snapshots stay intact.
    /// No file/network access, automatic receipt trust or key signing occurs.
    pub fn extend(&self,bytes:&[u8])->Result<Self> {
        let update=decode_update(bytes,&self.limits)?;
        let canonical=encode_policy(&update.policy,&self.limits)?;
        let checked=self.check_proposal(&canonical)?;
        let child=checked.policy();
        let parent=self.latest();
        let message=checked.approval_message();
        let keys:BTreeMap<_,_>=parent.policy.governance.iter()
            .map(|e|(e.operator.as_str(),e.pubkey)).collect();
        for a in &update.approvals {
            let key=keys.get(a.operator.as_str()).ok_or(PolicyError::BadApproval)?;
            if !verify_approval_signature(key,&message,&a.signature) {
                return Err(PolicyError::BadApproval);
            }
        }
        if update.approvals.len()<(parent.policy.governance_g as usize) {
            return Err(PolicyError::BelowGovernance);
        }
        let encoded_bytes=self.encoded_bytes.checked_add(bytes.len())
            .filter(|n|*n<=self.limits.history_bytes).ok_or(PolicyError::Limit("history bytes"))?;
        if self.entries.len()>=self.limits.history_epochs {return Err(PolicyError::Limit("history epochs"));}
        let mut next=self.clone();
        next.latest_epoch=child.epoch;next.encoded_bytes=encoded_bytes;
        next.entries.insert(child.epoch,TrustedPolicy{policy:update.policy,
            hash:policy_hash(&canonical),authorization:bytes.to_vec()});
        Ok(next)
    }
}
#[cfg(test)]
#[path="policy_tests.rs"]
mod tests;
