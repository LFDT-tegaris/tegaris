#[path = "module_binding.rs"]
mod module_binding;

use super::{release::*, transaction_access::*, viewer_proof::*};
use base64ct::{Base64UrlUnpadded, Encoding};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;
use std::num::{NonZeroU64, NonZeroUsize};
use uuid::Uuid;

const NOW: u64 = 1_893_456_000;
const CORE_FINGERPRINT: [u8; 32] = [8; 32];
const BINDING: [u8; 32] = [7; 32];

fn viewer() -> ExplorerViewer {
    ExplorerViewer {
        human_id: Uuid::from_u128(21),
        principal_id: Uuid::from_u128(24),
        participant_id: Uuid::from_u128(11),
        privacy_domain_id: Uuid::from_u128(12),
        authorization_id: Uuid::from_u128(22),
        proof_id: Uuid::from_u128(23),
        installation_binding: BINDING,
        expires_at: NOW + 45,
    }
}

fn signed_proof(key: &Ed25519KeyPair, claims: &serde_json::Value) -> String {
    let header = json!({"alg":"EdDSA","typ":"openpc-explorer-viewer+jwt","kid":"fixture"});
    let payload = |data: &serde_json::Value| {
        Base64UrlUnpadded::encode_string(&serde_json::to_vec(data).unwrap())
    };
    let content = format!("{}.{}", payload(&header), payload(claims));
    let signature = key.sign(content.as_bytes());
    format!(
        "{content}.{}",
        Base64UrlUnpadded::encode_string(signature.as_ref())
    )
}

#[test]
fn explorer_proof_requires_the_exact_scope_type_peer_and_window() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[5; 32]).unwrap();
    let trust = ViewerProofTrust {
        issuer: "https://login.example.test",
        audience: "reader",
        client_id: "openos",
        scope_id: "wat",
        chain_id: NonZeroU64::new(31337).unwrap(),
        key_id: "fixture",
        public_key: key.public_key().as_ref().try_into().unwrap(),
        core_peer: "urn:openos:workload:core",
        core_leaf_fingerprint: &CORE_FINGERPRINT,
    };
    let actual = AuthenticatedCoreLeaf {
        peer: trust.core_peer,
        fingerprint: trust.core_leaf_fingerprint,
    };
    let expected = viewer();
    let claims = json!({
        "iss":trust.issuer,"aud":trust.audience,"azp":trust.client_id,"scope_id":trust.scope_id,
        "chain_id":"31337","operation":"explorer-read.v3","sub":expected.human_id.to_string(),
        "principal_id":expected.principal_id.to_string(),"participant_id":expected.participant_id.to_string(),
        "privacy_domain_id":expected.privacy_domain_id.to_string(),"sid":expected.authorization_id.to_string(),
        "jti":expected.proof_id.to_string(),"iat":NOW,"exp":NOW+45,
        "cnf":{"x5t#S256":Base64UrlUnpadded::encode_string(&CORE_FINGERPRINT)},
        "explorer_binding":Base64UrlUnpadded::encode_string(&BINDING),
    });
    let proof = signed_proof(&key, &claims);
    assert_eq!(
        verify_viewer_proof(&trust, &actual, &proof, NOW),
        Ok(expected)
    );
    assert_eq!(
        verify_viewer_proof(&trust, &actual, &proof, NOW + 45)
            .unwrap()
            .check_expiry(NOW + 45),
        Err(ExplorerProofError::Expired)
    );
    assert_eq!(
        verify_viewer_proof(&trust, &actual, &proof, NOW - 3),
        Err(ExplorerProofError::Invalid)
    );
    let other = AuthenticatedCoreLeaf {
        peer: trust.core_peer,
        fingerprint: &[9; 32],
    };
    assert_eq!(
        verify_viewer_proof(&trust, &other, &proof, NOW),
        Err(ExplorerProofError::WrongPeer)
    );
    for (field, replacement) in [
        ("scope_id", json!("other")),
        ("exp", json!(NOW + 46)),
        ("operation", json!("explorer-read.v2")),
        ("roles", json!(["administrator"])),
        ("explorer_binding", json!("invalid")),
    ] {
        let mut changed = claims.clone();
        changed[field] = replacement;
        assert_eq!(
            verify_viewer_proof(&trust, &actual, &signed_proof(&key, &changed), NOW),
            Err(ExplorerProofError::Invalid)
        );
    }
}

#[test]
fn explorer_release_uses_same_leaf_and_proof_once_and_rechecks_versions() {
    let store = ExplorerReleaseStore::new(NonZeroUsize::new(1).unwrap());
    let viewer = viewer();
    let context = ReleaseContext {
        viewer: &viewer,
        core_leaf_fingerprint: &CORE_FINGERPRINT,
        exact_proof: "synthetic-proof",
        target_id: Uuid::from_u128(15),
    };
    let source = ReadVersions {
        active_permission_digest: [1; 32],
        source_digest: [2; 32],
        anchor_digest: Some([3; 32]),
    };
    let build = |page| BufferedDecision {
        subject: if page {
            ReleaseSubject::Contracts
        } else {
            ReleaseSubject::Contract {
                address: String::new(),
                purpose: super::release::ContractPurpose::View,
            }
        },
        request_digest: [4; 32],
        event_facts: Vec::new(),
        result_digest: [5; 32],
        versions: source,
    };
    let deadline = (NOW + 20) * 1000;
    let token = store
        .issue(&context, build(true), deadline, NOW * 1000)
        .unwrap();
    assert!(matches!(
        store.issue(&context, build(true), deadline, NOW * 1000),
        Err(ReleaseError::Unavailable)
    ));
    let replacement = ReleaseContext {
        exact_proof: "renewed-proof",
        ..context
    };
    assert!(matches!(
        store.consume(&replacement, &token),
        Err(ReleaseError::Invalid)
    ));
    let consumed = std::thread::scope(|threads| {
        let first = threads.spawn(|| store.consume(&context, &token));
        let second = threads.spawn(|| store.consume(&context, &token));
        let survivors = [first.join().unwrap(), second.join().unwrap()]
            .into_iter()
            .filter_map(Result::ok)
            .collect::<Vec<_>>();
        assert_eq!(survivors.len(), 1);
        survivors.into_iter().next().unwrap()
    });
    let changed = ReadVersions {
        active_permission_digest: [6; 32],
        ..source
    };
    assert_eq!(
        consumed.verify_current_versions(changed),
        Err(ReleaseError::RestartPage)
    );
    assert_eq!(
        build(false).verify_current_versions(changed),
        Err(ReleaseError::Unavailable)
    );
    assert!(matches!(
        store.issue(&context, build(true), deadline, deadline),
        Err(ReleaseError::Unavailable)
    ));
}

#[test]
fn explorer_transaction_summary_uses_canonical_top_level_wallets_and_requires_authority() {
    let sender = [1; 20];
    let recipient = [2; 20];
    let canonical = CanonicalTransaction {
        participant_id: "participant",
        privacy_domain_id: "domain",
        chain_id: "31337",
        genesis_hash: "verified genesis",
        network_id: "test-network",
        block_height: 505,
        block_hash: "verified block",
        transaction_hash: "verified transaction",
        transaction_index: 1,
        sender,
        destination: Some(recipient),
    };
    for wallet in [sender, recipient] {
        assert_eq!(
            authorize_transaction(
                &canonical,
                TransactionClassification::NoNamedGrant,
                SummaryPermission::Allowed,
                "human",
                &[wallet],
                &[wallet],
            ),
            TransactionAccess::Allowed
        );
    }
    assert_eq!(
        authorize_transaction(
            &canonical,
            TransactionClassification::NoNamedGrant,
            SummaryPermission::Allowed,
            "human",
            &[[3; 20]],
            &[[3; 20]],
        ),
        TransactionAccess::Hidden
    );
    assert_eq!(
        authorize_transaction(
            &canonical,
            TransactionClassification::Unavailable,
            SummaryPermission::Allowed,
            "human",
            &[sender],
            &[sender],
        ),
        TransactionAccess::Unavailable
    );
    assert_eq!(
        authorize_transaction(
            &canonical,
            TransactionClassification::NoNamedGrant,
            SummaryPermission::Denied,
            "human",
            &[sender],
            &[sender],
        ),
        TransactionAccess::Hidden
    );
    assert_eq!(
        authorize_transaction(
            &canonical,
            TransactionClassification::NoNamedGrant,
            SummaryPermission::Allowed,
            "human",
            &[],
            &[],
        ),
        TransactionAccess::WalletRequired
    );
}

#[test]
fn explorer_reader_rejects_duplicate_and_missing_fields_and_bad_exact_candidates() {
    use super::read_request::{ExplorerReadRequest, ReadOperation};
    let body = |value: serde_json::Value| serde_json::to_vec(&value).unwrap();
    assert!(matches!(
        ExplorerReadRequest::decode(ReadOperation::Contracts, br#"{"limit":20,"cursor":null}"#),
        Ok(ExplorerReadRequest::Contracts(_))
    ));
    for invalid in [
        br#"{"limit":20}"#.as_slice(),
        br#"{"limit":0,"cursor":null}"#.as_slice(),
        br#"{"limit":1,"limit":20,"cursor":null}"#.as_slice(),
        br#"{"limit":20,"cursor":null,"other":null}"#.as_slice(),
    ] {
        assert!(ExplorerReadRequest::decode(ReadOperation::Contracts, invalid).is_err());
    }
    let hash = |byte: &str| format!("0x{}", byte.repeat(32));
    let address = |byte: &str| format!("0x{}", byte.repeat(20));
    let mut exact = json!({
        "kind":"exact","hash":hash("11"),"anchor":{"block_number":"505","block_hash":hash("aa")},
        "candidates":[{"hash":hash("11"),"block_number":"505","block_hash":hash("aa"),
            "tx_index":"0","from":address("22"),"to":null}]
    });
    assert!(ExplorerReadRequest::decode(ReadOperation::Transactions, &body(exact.clone())).is_ok());
    exact["candidates"][0]["hash"] = json!(hash("ff"));
    assert!(ExplorerReadRequest::decode(ReadOperation::Transactions, &body(exact)).is_err());
    let events = json!({"hash":hash("11"),"anchor":{"block_number":"505","block_hash":hash("aa")},
        "candidates":[],"limit":20,"cursor":null});
    assert!(ExplorerReadRequest::decode(ReadOperation::VisibleEvents, &body(events)).is_ok());
}

#[test]
fn explorer_abi_projection_uses_exact_operation_and_omits_private_abi_fields() {
    use pc_policy_core::contract_policy::explorer_abi::{
        explorer_abi_event, explorer_abi_function,
    };
    use pc_runtime_types::RequestClass;
    let abi = json!([
        {"name":"transfer","type":"function","stateMutability":"nonpayable",
         "inputs":[{"type":"address","internalType":"address payable"}],"outputs":[]},
        {"name":"transfer","type":"function","stateMutability":"pure",
         "inputs":[{"name":"count","type":"uint256"}],"outputs":[]},
        {"name":"Transfer","type":"event","anonymous":false,
         "inputs":[{"name":"to","type":"address","indexed":true,"internalType":"address"}]}
    ]);
    let write = explorer_abi_function(&abi, "transfer(address)", RequestClass::Write).unwrap();
    assert_eq!(
        serde_json::to_value(write).unwrap(),
        json!({"type":"function","name":"transfer","stateMutability":"nonpayable",
               "inputs":[{"type":"address","name":""}],"outputs":[]})
    );
    assert!(explorer_abi_function(&abi, "transfer(address)", RequestClass::Read).is_err());
    let event = explorer_abi_event(&abi, "Transfer(address)").unwrap();
    assert_eq!(
        serde_json::to_value(event).unwrap(),
        json!({"type":"event","name":"Transfer","anonymous":false,
               "inputs":[{"type":"address","name":"to","indexed":true}]})
    );
    assert!(explorer_abi_event(&abi, "Transfer(uint256)").is_err());
}
