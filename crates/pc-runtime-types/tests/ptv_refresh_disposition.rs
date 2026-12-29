//! Focused regression for the PTV refresh-to-policy handoff comparison.
//! Isolated keys and identifiers never represent live serving authority.
use pc_runtime_types::{Digest, PurposeSigner, canonical_bytes, target_disposition::*};

fn id(value: u32) -> String {
    format!("018f0000-0000-7000-8000-{value:012x}")
}

#[test]
fn confirmation_accepts_only_the_exact_host_verified_refresh_pair() {
    let signer =
        PurposeSigner::from_secret_bytes(TARGET_DISPOSITION_DELIVERY_PURPOSE, [21; 32]).unwrap();
    let agent = PurposeSigner::from_secret_bytes(TARGET_DISPOSITION_ACK_PURPOSE, [22; 32]).unwrap();
    let target = TargetDispositionIdentity {
        participant_id: id(1),
        privacy_domain_id: id(2),
        target_id: id(3),
        credential_id: id(4),
        principal_id: id(5),
        credential_epoch: 1,
        principal_epoch: 1,
        certificate_digest: Digest::of(b"certificate"),
    };
    let verifier = TargetDispositionVerifier::from_host_keys(
        target.clone(),
        &signer.verifier().sec1_bytes(),
        &agent.verifier().sec1_bytes(),
    )
    .unwrap();
    let base = Digest::of(b"approved base");
    let refreshed = Digest::of(b"installed refreshed predecessor");
    let source = TargetDispositionSource {
        runtime_configuration_input_id: id(6),
        configuration_digest: Digest::of(b"configuration"),
        module_installation_id: id(7),
        module_configuration_generation_id: id(8),
        runtime_configuration_generation_id: id(9),
        capsule_digest: base.clone(),
        xds_version_digest: Digest::of(b"old xds"),
        predecessor_capsule_digest: None,
        original_work_id: id(10),
        original_operation_id: id(11),
        original_execution_attempt_id: id(12),
    };
    let withdrawal = TargetDispositionDelivery {
        version: 1,
        target,
        source,
        cause: TargetDispositionCause::Activation {
            work_id: id(20),
            operation_id: id(21),
            execution_attempt_id: None,
        },
        action: TargetDispositionAction::Withdraw,
        revision: 1,
        previous_revision: 0,
        previous_delivery_digest: None,
        committed_admission_digest: Digest::of(b"withdrawal admission"),
    };
    let verify = |claims: TargetDispositionDelivery| {
        let wire = canonical_bytes(&signer.sign(claims.clone()).unwrap()).unwrap();
        verifier.verify_delivery(&wire, &claims.source).unwrap()
    };
    let previous = verify(withdrawal.clone());
    let mut confirmation = withdrawal;
    confirmation.action = TargetDispositionAction::ConfirmActivation;
    confirmation.previous_revision = 1;
    confirmation.revision = 2;
    confirmation.previous_delivery_digest = Some(previous.signed_digest().clone());
    confirmation.committed_admission_digest = Digest::of(b"confirmation admission");
    confirmation.source.capsule_digest = Digest::of(b"new policy capsule");
    confirmation.source.predecessor_capsule_digest = Some(refreshed.clone());
    confirmation.source.original_work_id = id(20);
    confirmation.source.original_operation_id = id(21);
    confirmation.source.original_execution_attempt_id = id(22);
    confirmation.source.runtime_configuration_generation_id = id(23);
    confirmation.source.xds_version_digest = Digest::of(b"new xds");
    confirmation.cause = TargetDispositionCause::Activation {
        work_id: id(20),
        operation_id: id(21),
        execution_attempt_id: Some(id(22)),
    };
    let next = verify(confirmation);
    assert!(next.compare_previous(Some(&previous)).is_err());
    assert_eq!(
        next.compare_previous_with_refresh(Some(&previous), Some((&refreshed, &base)))
            .unwrap(),
        TargetDispositionOrder::Successor
    );
    let unrelated = Digest::of(b"unrelated");
    assert!(
        next.compare_previous_with_refresh(Some(&previous), Some((&unrelated, &base)))
            .is_err()
    );
    assert!(
        next.compare_previous_with_refresh(Some(&previous), Some((&refreshed, &unrelated)))
            .is_err()
    );
    assert_eq!(
        next.compare_previous(Some(&next)).unwrap(),
        TargetDispositionOrder::ExactReplay
    );
}
