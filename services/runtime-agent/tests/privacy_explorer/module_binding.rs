use super::super::module_binding::{PublishedInstallation, VerifiedPublishedInstallation};
use pc_runtime_types::Digest;
use serde::Deserialize;

#[derive(Deserialize)]
struct Registration {
    registration_id: String,
    scope_id: String,
    chain_id: String,
    genesis_hash: String,
}

#[derive(Deserialize)]
struct Scope {
    participant_id: String,
    privacy_domain_id: String,
    target_id: String,
}

#[derive(Deserialize)]
struct Fixture {
    registration: Registration,
    scope: Scope,
    members: Vec<(String, String, String, String, String)>,
    expected_digest: String,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("module_binding.json")).unwrap()
}

fn verify(input: &Fixture) -> pc_runtime_types::RuntimeResult<VerifiedPublishedInstallation> {
    let payload: PublishedInstallation = serde_json::from_value(serde_json::json!({
        "registration_id": input.registration.registration_id,
        "scope_id": input.registration.scope_id,
        "genesis_hash": input.registration.genesis_hash,
        "members": input.members,
        "features": {},
    }))
    .unwrap();
    payload.verify(
        &input.scope.participant_id,
        &input.scope.privacy_domain_id,
        &input.scope.target_id,
        input.registration.chain_id.parse().unwrap(),
    )
}

#[test]
fn module_binding_matches_identity_fixture_and_requires_every_dependency() {
    let mut input = fixture();
    let genesis =
        Digest::parse(input.registration.genesis_hash.strip_prefix("0x").unwrap()).unwrap();
    let read_binding = |value: VerifiedPublishedInstallation| {
        value
            .binding(
                &input.registration.registration_id,
                &input.registration.scope_id,
                &genesis,
            )
            .unwrap()
    };
    let fixed = read_binding(verify(&input).unwrap());
    let hex = fixed
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(hex, input.expected_digest);
    assert!(
        verify(&input)
            .unwrap()
            .binding(
                "another-registration",
                &input.registration.scope_id,
                &genesis
            )
            .is_err()
    );

    input.members.reverse();
    let refreshed = verify(&input).unwrap();
    let read_binding = |value: VerifiedPublishedInstallation| {
        value
            .binding(
                &input.registration.registration_id,
                &input.registration.scope_id,
                &genesis,
            )
            .unwrap()
    };
    assert_eq!(read_binding(refreshed), fixed);
    input.members[0].2 = "2".to_owned();
    let replaced = verify(&input).unwrap();
    assert_ne!(
        replaced
            .binding(
                &input.registration.registration_id,
                &input.registration.scope_id,
                &genesis
            )
            .unwrap(),
        fixed
    );
    input.members.pop();
    assert!(verify(&input).is_err());
}
