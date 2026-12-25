use super::*;
use crate::{public_key,sign_root};

fn node(i:u8,epoch:u64)->RosterEntry {
    RosterEntry{node_id:format!("node-{i}"),pubkey:public_key(&[i+1;32]),alg:ALG_ED25519,
        operator:format!("op-{i}"),region:"EU".into(),status:NodeStatus::Active,
        valid_from:epoch,valid_to:None}
}
fn gov(i:u8)->GovernanceKey {
    GovernanceKey{operator:format!("op-{i}"),pubkey:public_key(&[100+i;32])}
}
fn genesis()->Policy {
    Policy{network:[17;32],epoch:2,parent_hash:[0;32],
        roster:Roster{epoch:2,entries:(0..3).map(|i|node(i,1)).collect()},
        receipt_k:2,receipt_mode:QuorumMode::ByOperator,
        touch:V2TouchProfile{cohort_id:"local3-cohort".into(),
            ring_members:(0..3).map(|i|format!("local3-node-{i}")).collect(),
            witness_min:2,witness_limit:3},
        governance:(0..3).map(gov).collect(),governance_f:0,governance_g:2}
}
fn bootstrap_with(p:&Policy,l:Limits)->History {
    let b=encode_policy(p,&l).unwrap();
    History::bootstrap(&b,p.network,policy_hash(&b),l).unwrap()
}
fn bootstrap()->History {bootstrap_with(&genesis(),Limits::default())}
fn next(parent:&TrustedPolicy,i:u8)->Policy {
    let mut p=parent.policy().clone();
    p.epoch+=1;p.roster.epoch=p.epoch;p.parent_hash=parent.hash();
    p.roster.entries.push(node(i,p.epoch));
    p.governance.push(gov(i));
    p.governance_g=(p.governance.len()/2+1) as u32;
    p
}
fn approved(p:Policy,ops:&[u8])->Vec<u8> {
    let l=Limits::default();let body=encode_policy(&p,&l).unwrap();
    let message=approval_message(&body,&l).unwrap();
    let approvals=ops.iter().map(|i|Approval{operator:format!("op-{i}"),
        signature:sign_root(&[100+i;32],&message)}).collect();
    encode_update(&Update{policy:p,approvals},&l).unwrap()
}
fn must_fail(h:&History,b:&[u8]) {
    let pin=h.latest().hash();let len=h.len();let size=h.encoded_bytes();
    assert!(h.extend(b).is_err());
    assert_eq!(h.latest().hash(),pin);assert_eq!(h.len(),len);assert_eq!(h.encoded_bytes(),size);
}

#[test]
fn explicit_pin_and_network_are_required() {
    let p=genesis();let l=Limits::default();let b=encode_policy(&p,&l).unwrap();
    assert!(matches!(History::bootstrap(&b,p.network,[1;32],l.clone()),Err(PolicyError::WrongPin)));
    assert!(matches!(History::bootstrap(&b,[2;32],policy_hash(&b),l),Err(PolicyError::WrongNetwork)));
    let h=bootstrap();assert_eq!(h.genesis_pin(),policy_hash(&b));
    assert!(h.resolve(1).is_none());assert!(h.resolve(3).is_none());
}
#[test]
fn transition_uses_prior_governance_not_receipt_k_or_new_g() {
    let h=bootstrap();let mut p=next(h.latest(),3);
    p.governance_f=1; // n=4 f=1 g=3: both declared conditions hold.
    assert_eq!(p.governance_g,3);
    let bytes=approved(p.clone(),&[0,1]); // previous g=2 is authoritative.
    let h2=h.extend(&bytes).unwrap();
    assert_eq!(h2.latest().policy().roster.entries.len(),4);
    assert_eq!(h2.latest().policy().receipt_k,2);
    assert_eq!(h2.latest().policy().governance_g,3);
    assert_eq!(h2.resolve(2).unwrap().hash(),h.latest().hash());
    assert_eq!(h.len(),1,"immutable prior snapshot");
    must_fail(&h,&approved(p,&[0]));
}
#[test]
fn historical_snapshots_survive_multiple_admissions() {
    let h=bootstrap();let h2=h.extend(&approved(next(h.latest(),3),&[0,1])).unwrap();
    let h3=h2.extend(&approved(next(h2.latest(),4),&[0,1,2])).unwrap();
    assert_eq!(h3.len(),3);
    for epoch in 2..=4 {
        let trusted=h3.resolve(epoch).unwrap();
        assert_eq!(trusted.policy().epoch,epoch);
        assert!(!trusted.authorization_bytes().is_empty());
    }
    assert_eq!(h3.resolve(2).unwrap().hash(),h.latest().hash());
    assert!(h3.resolve(500).is_none(),"never substitute current policy");
}
#[test]
fn joining_operator_cannot_approve_its_own_admission() {
    let h=bootstrap();let p=next(h.latest(),3);
    assert!(matches!(h.extend(&approved(p,&[0,3])),Err(PolicyError::BadApproval)));
}
#[test]
fn duplicate_operator_votes_are_not_extra_approvals() {
    let h=bootstrap();let p=next(h.latest(),3);let l=Limits::default();
    let message=approval_message(&encode_policy(&p,&l).unwrap(),&l).unwrap();
    let a=Approval{operator:"op-0".into(),signature:sign_root(&[100;32],&message)};
    assert!(encode_update(&Update{policy:p,approvals:vec![a.clone(),a]},&l).is_err());
    let mut p=genesis();p.governance.push(gov(0));p.governance_g=3;
    assert!(encode_policy(&p,&l).is_err());
}
#[test]
fn signatures_bind_full_policy_and_approval_domain() {
    let h=bootstrap();let p=next(h.latest(),3);let l=Limits::default();
    let bytes=approved(p,&[0,1]);
    let mut u=decode_update(&bytes,&l).unwrap();
    u.policy.roster.entries.last_mut().unwrap().region="US".into();
    must_fail(&h,&encode_update(&u,&l).unwrap());
    let body=encode_policy(&u.policy,&l).unwrap();
    for a in &mut u.approvals {
        let i=a.operator.rsplit('-').next().unwrap().parse::<u8>().unwrap();
        a.signature=sign_root(&[100+i;32],&policy_hash(&body)); // Wrong domain.
    }
    must_fail(&h,&encode_update(&u,&l).unwrap());
}
#[test]
fn invalid_or_receipt_key_approval_is_not_governance() {
    let h=bootstrap();let p=next(h.latest(),3);let l=Limits::default();
    let mut u=decode_update(&approved(p,&[0,1]),&l).unwrap();
    u.approvals[0].signature[7]^=1;must_fail(&h,&encode_update(&u,&l).unwrap());
    let msg=approval_message(&encode_policy(&u.policy,&l).unwrap(),&l).unwrap();
    u.approvals[0].signature=sign_root(&[1;32],&msg); // node-0 key, not op-0 vote key.
    must_fail(&h,&encode_update(&u,&l).unwrap());
}
#[test]
fn wrong_parent_network_and_epoch_never_replace_head() {
    let h=bootstrap();
    let mut p=next(h.latest(),3);p.parent_hash=[88;32];must_fail(&h,&approved(p,&[0,1]));
    let mut p=next(h.latest(),3);p.network=[99;32];must_fail(&h,&approved(p,&[0,1]));
    let mut p=next(h.latest(),3);p.epoch+=1;p.roster.epoch=p.epoch;
    p.roster.entries.last_mut().unwrap().valid_from=p.epoch;
    must_fail(&h,&approved(p,&[0,1]));
}
#[test]
fn additive_profile_rejects_key_policy_and_profile_rewrites() {
    let h=bootstrap();
    for mutation in 0..6 {
        let mut p=next(h.latest(),3);
        match mutation {
            0=>p.receipt_k=3,
            1=>p.receipt_mode=QuorumMode::ByNode,
            2=>p.touch.ring_members.swap(0,1),
            3=>p.roster.entries[0].pubkey=public_key(&[44;32]),
            4=>p.governance[0].pubkey=public_key(&[55;32]),
            _=>{
                p.roster.entries.remove(0);p.governance.remove(0);
            }
        }
        assert!(matches!(h.extend(&approved(p,&[0,1])),Err(PolicyError::UnsupportedChange)));
    }
}
#[test]
fn scheduled_expiry_is_not_hidden_in_an_add_only_transition() {
    let mut p=genesis();p.roster.entries[0].valid_to=Some(3);
    let h=bootstrap_with(&p,Limits::default());
    let mut child=next(h.latest(),3);
    // Keep op-0 represented so validation itself does not mask the expiry check.
    let mut extra=node(4,3);extra.operator="op-0".into();child.roster.entries.push(extra);
    assert!(matches!(h.extend(&approved(child,&[0,1])),Err(PolicyError::UnsupportedChange)));
}
#[test]
fn governance_safety_and_unavailability_are_distinct_rejections() {
    let l=Limits::default();let mut p=genesis();
    p.governance_f=1;assert!(encode_policy(&p,&l).is_err(),"2g <= n+f");
    let h=bootstrap();let mut p=next(h.latest(),3);
    p.governance_f=1;p.governance_g=4;
    assert!(encode_policy(&p,&l).is_err(),"g > n-f despite safe intersection");
    p.governance_g=3;assert!(encode_policy(&p,&l).is_ok());
    let original=bootstrap();let h=original.extend(&approved(p,&[0,1])).unwrap();
    let mut child=next(h.latest(),4);
    child.governance_f=0;child.governance_g=4;
    assert!(matches!(h.extend(&approved(child,&[0,1,2])),Err(PolicyError::UnsupportedChange)));
}
#[test]
fn duplicate_ids_active_keys_and_weak_keys_are_not_trust_anchors() {
    let l=Limits::default();
    for mutation in 0..5 {
        let mut p=genesis();
        match mutation {
            0=>p.roster.entries[1].node_id=p.roster.entries[0].node_id.clone(),
            1=>p.roster.entries[1].pubkey=p.roster.entries[0].pubkey,
            2=>p.governance[1].pubkey=p.governance[0].pubkey,
            3=>{p.roster.entries[0].pubkey=[0;32];p.roster.entries[0].pubkey[0]=1;}
            _=>{p.governance[0].pubkey=[0;32];p.governance[0].pubkey[0]=1;}
        }
        assert!(encode_policy(&p,&l).is_err(),"mutation={mutation}");
    }
}
#[test]
fn receipt_operator_count_is_separate_from_physical_nodes() {
    let mut p=genesis();p.roster.entries[2].operator="op-1".into();
    p.governance.pop(); // n=2 g=2 f=0 is a declared unanimity profile.
    p.receipt_k=2;let l=Limits::default();
    assert!(encode_policy(&p,&l).is_ok());
    p.receipt_k=3;assert!(encode_policy(&p,&l).is_err(),"only two operators");
    p.receipt_mode=QuorumMode::ByNode;assert!(encode_policy(&p,&l).is_ok(),"explicit lab counting");
}
#[test]
fn canonical_bytes_reject_reordered_wire_fields() {
    let l=Limits::default();let p=genesis();let b=encode_policy(&p,&l).unwrap();
    assert_eq!(encode_policy(&decode_policy(&b,&l).unwrap(),&l).unwrap(),b);
    let mut draft=p.clone();draft.roster.entries.reverse();draft.governance.reverse();
    assert_eq!(encode_policy(&draft,&l).unwrap(),b,"builder has one canonical ordering");
    let key_block=|i:u8| {
        let s=format!("op-{i}");let mut v=(s.len() as u16).to_be_bytes().to_vec();
        v.extend_from_slice(s.as_bytes());v.extend_from_slice(&gov(i).pubkey);v
    };
    let a=key_block(0);let c=key_block(1);
    let ia=b.windows(a.len()).position(|w|w==a).unwrap();
    let ic=b.windows(c.len()).position(|w|w==c).unwrap();
    let mut wrong=b.clone();wrong[ia..ia+a.len()].copy_from_slice(&c);
    wrong[ic..ic+c.len()].copy_from_slice(&a);
    assert!(decode_policy(&wrong,&l).is_err(),"alternate wire ordering is not canonical");
}
#[test]
fn malformed_truncated_trailing_and_limited_inputs_are_rejected() {
    let l=Limits::default();let p=genesis();let b=encode_policy(&p,&l).unwrap();
    for len in 0..b.len() {assert!(decode_policy(&b[..len],&l).is_err(),"len={len}");}
    let mut wrong=b.clone();wrong.push(0);assert!(decode_policy(&wrong,&l).is_err());
    let mut wrong=b.clone();wrong[0]^=1;assert!(decode_policy(&wrong,&l).is_err());
    let mode=POLICY_DOMAIN.len()+32+8+32+4;
    let mut wrong=b.clone();wrong[mode]=9;assert!(decode_policy(&wrong,&l).is_err());
    let mut small=l.clone();small.policy_bytes=b.len()-1;
    assert!(decode_policy(&b,&small).is_err());assert!(encode_policy(&p,&small).is_err());
    small=l.clone();small.nodes=2;assert!(decode_policy(&b,&small).is_err());
    small=l.clone();small.governance_keys=2;assert!(decode_policy(&b,&small).is_err());
    let h=bootstrap();let u=approved(next(h.latest(),3),&[0,1]);
    let mut tail=u.clone();tail.push(0);must_fail(&h,&tail);
    for len in 0..u.len() {assert!(decode_update(&u[..len],&l).is_err());}
    small=l.clone();small.update_bytes=u.len()-1;assert!(decode_update(&u,&small).is_err());
}
#[test]
fn local_history_quotas_never_delete_old_policy() {
    let p=genesis();let l=Limits::default();let b=encode_policy(&p,&l).unwrap();
    let mut one=l.clone();one.history_epochs=1;
    let h=bootstrap_with(&p,one);must_fail(&h,&approved(next(h.latest(),3),&[0,1]));
    let mut small=l;small.history_bytes=b.len();
    let h=bootstrap_with(&p,small);must_fail(&h,&approved(next(h.latest(),3),&[0,1]));
    assert_eq!(h.resolve(2).unwrap().hash(),policy_hash(&b));
}
#[test]
fn local_fork_refusal_is_not_global_equivocation_prevention() {
    let h=bootstrap();let a=next(h.latest(),3);let mut b=a.clone();
    b.roster.entries.last_mut().unwrap().region="US".into();
    let ua=approved(a,&[0,1]);let ub=approved(b,&[0,1]);
    let ha=h.extend(&ua).unwrap();let hb=h.extend(&ub).unwrap();
    // The test deliberately double-signs with the same fixture operators.
    // Separate observers can accept different branches without durable voting.
    assert_ne!(ha.latest().hash(),hb.latest().hash());
    assert!(matches!(ha.extend(&ub),Err(PolicyError::Fork)));
    assert!(matches!(ha.extend(&ua),Err(PolicyError::Fork)),"no duplicate append");
    assert_eq!(h.len(),1);assert_eq!(ha.len(),2);
}

#[test]
fn epoch_exhaustion_never_wraps_to_a_new_history() {
    let mut p=genesis();p.epoch=u64::MAX;p.roster.epoch=p.epoch;
    let h=bootstrap_with(&p,Limits::default());
    let mut child=genesis();child.parent_hash=h.latest().hash();
    child.roster.entries.push(node(3,child.epoch));child.governance.push(gov(3));
    child.governance_g=3;
    assert!(matches!(h.extend(&approved(child,&[0,1])),Err(PolicyError::WrongEpoch)));
}

#[test]
fn governance_keys_are_disjoint_from_all_receipt_keys() {
    let l=Limits::default();
    let mut p=genesis();
    p.governance[0].pubkey=p.roster.entries[0].pubkey;
    assert!(encode_policy(&p,&l).is_err(),"active receipt key reused for governance");
    for status in [NodeStatus::Active,NodeStatus::Revoked] {
        let mut p=genesis();
        let mut extra=node(4,99);extra.status=status;
        extra.pubkey=p.governance[0].pubkey;
        p.roster.entries.push(extra);
        assert!(encode_policy(&p,&l).is_err(),"future/revoked key also remains a receipt key");
    }
}
#[test]
fn checked_proposal_is_owned_and_requires_no_collected_approvals() {
    let h=bootstrap();let mut p=next(h.latest(),3);let l=Limits::default();
    let mut bytes=encode_policy(&p,&l).unwrap();
    let checked=h.check_proposal(&bytes).unwrap();
    let original=bytes.clone();let message=approval_message(&original,&l).unwrap();
    bytes.fill(0);p.receipt_k=1;
    assert_eq!(checked.canonical_bytes(),original);
    assert_eq!(checked.hash(),policy_hash(&original));
    assert_eq!(checked.approval_message(),message);
    assert_eq!(checked.parent_hash(),h.latest().hash());
    assert_eq!(checked.parent_policy(),h.latest().policy());
    assert_eq!(checked.genesis_pin(),h.genesis_pin());
    assert_eq!(checked.network(),genesis().network);
    assert_eq!(checked.policy().receipt_k,2);
    assert_eq!(h.len(),1);
    let empty=encode_update(&Update{policy:checked.policy().clone(),approvals:vec![]},&l).unwrap();
    assert!(matches!(h.extend(&empty),Err(PolicyError::BelowGovernance)),
        "checked proposal is not an approved transition");
}
#[test]
fn proposal_checks_parent_network_epoch_and_additive_before_signing() {
    let h=bootstrap();let l=Limits::default();
    for mutation in 0..5 {
        let mut p=next(h.latest(),3);
        match mutation {
            0=>p.parent_hash=[88;32],
            1=>p.network=[99;32],
            2=>{p.epoch+=1;p.roster.epoch=p.epoch;
                p.roster.entries.last_mut().unwrap().valid_from=p.epoch;}
            3=>p.receipt_k=3,
            _=>p.touch.ring_members.swap(0,1),
        }
        let b=encode_policy(&p,&l).unwrap();
        assert!(approval_message(&b,&l).is_ok(),"shape alone is insufficient");
        assert!(h.check_proposal(&b).is_err(),"mutation={mutation}");
        assert!(h.extend(&approved(p,&[0,1])).is_err(),"same transition checks in extend");
    }
    assert!(matches!(h.check_proposal(&encode_policy(&genesis(),&l).unwrap()),Err(PolicyError::Fork)));
    let mut b=encode_policy(&next(h.latest(),3),&l).unwrap();b.push(0);
    assert!(h.check_proposal(&b).is_err());
}

#[test]
fn approval_signature_helper_matches_strict_governance_verification() {
    let h=bootstrap();let p=next(h.latest(),3);let l=Limits::default();
    let checked=h.check_proposal(&encode_policy(&p,&l).unwrap()).unwrap();
    let message=checked.approval_message();let key=public_key(&[100;32]);
    let signature=sign_root(&[100;32],&message);
    assert!(verify_approval_signature(&key,&message,&signature));
    let mut bad=signature;bad[5]^=1;
    assert!(!verify_approval_signature(&key,&message,&bad));
    assert!(!verify_approval_signature(&public_key(&[101;32]),&message,&signature));
    assert!(!verify_approval_signature(&key,&checked.hash(),&signature),"wrong signing domain");
    let mut weak=[0u8;32];weak[0]=1;
    assert!(!verify_approval_signature(&weak,&message,&signature));
    assert!(!verify_approval_signature(&[0xff;32],&message,&signature));
    assert!(h.extend(&approved(p,&[0,1])).is_ok(),"same strict path inside history");
}

fn revoked_successor(h:&History)->Policy {
    let mut p=h.latest().policy().clone();p.epoch+=1;p.roster.epoch=p.epoch;p.parent_hash=h.latest().hash();
    p.roster.entries[0].status=NodeStatus::Revoked;p.roster.entries[0].valid_to=Some(p.epoch);
    let mut replacement=node(9,p.epoch);replacement.operator=p.roster.entries[0].operator.clone();
    p.roster.entries.push(replacement);p
}
#[test]
fn future_receipt_key_revocation_preserves_historical_identity_and_governance() {
    let h=bootstrap();let old=h.latest().policy().clone();let p=revoked_successor(&h);
    let h2=h.extend(&approved(p,&[0,1])).unwrap();
    assert_eq!(h2.resolve(2).unwrap().policy(),&old);
    assert_eq!(h2.latest().policy().governance,old.governance);
    assert_eq!(h2.latest().policy().governance_g,old.governance_g);
    assert_eq!(h2.latest().policy().receipt_k,old.receipt_k);
    assert!(h2.latest().policy().roster.active_at("node-0",3).is_none());
    assert!(h2.latest().policy().roster.active_at("node-9",3).is_some());
    assert_eq!(h2.revocation_after("node-0",&old.roster.entries[0].pubkey,2),Some(3));
    assert_eq!(h.revocation_after("node-0",&old.roster.entries[0].pubkey,2),None);
}
#[test]
fn revocation_requires_prior_authority_and_atomic_last_key_replacement() {
    let h=bootstrap();let p=revoked_successor(&h);
    assert!(matches!(h.extend(&approved(p.clone(),&[0])),Err(PolicyError::BelowGovernance)));
    let mut no_replacement=p.clone();no_replacement.roster.entries.pop();
    assert!(encode_policy(&no_replacement,&Limits::default()).is_err());
    let mut weaker=p.clone();weaker.receipt_k=1;
    assert!(matches!(h.extend(&approved(weaker,&[0,1])),Err(PolicyError::UnsupportedChange)));
    let mut takeover=p;takeover.governance[0].pubkey=public_key(&[77;32]);
    assert!(matches!(h.extend(&approved(takeover,&[0,1])),Err(PolicyError::UnsupportedChange)));
}
#[test]
fn revocation_cannot_rewrite_reactivate_backdate_or_alias_an_old_key() {
    let h=bootstrap();let p=revoked_successor(&h);
    for field in 0..4 {
        let mut wrong=p.clone();
        match field {
            0=>wrong.roster.entries[0].operator="op-1".into(),
            1=>wrong.roster.entries[0].pubkey=public_key(&[66;32]),
            2=>wrong.roster.entries[0].valid_to=Some(2),
            _=>wrong.roster.entries.last_mut().unwrap().pubkey=wrong.roster.entries[0].pubkey,
        }
        assert!(matches!(h.extend(&approved(wrong,&[0,1])),Err(PolicyError::UnsupportedChange)));
    }
    let h2=h.extend(&approved(p,&[0,1])).unwrap();
    let mut restore=h2.latest().policy().clone();restore.epoch=4;restore.roster.epoch=4;restore.parent_hash=h2.latest().hash();
    restore.roster.entries[0].status=NodeStatus::Active;restore.roster.entries[0].valid_to=None;
    assert!(matches!(h2.extend(&approved(restore,&[0,1])),Err(PolicyError::UnsupportedChange)));
}
