//! Replay the exact configuration inputs selected by the activation owner.
//! An unrelated READY projection is not a prerequisite or a substitute.
use super::{ClaimedWork, WorkerResult, receipt_bytes};
use pc_policy_core::invocation::{
    ConfigurationArtifactKind, decode_active_invocation_configuration,
};
use pc_runtime_types::Digest;

pub(super) fn listener_budget(profile: pc_provider_api::ProviderProfileV1) -> u64 {
    if profile.idempotency == pc_provider_api::IdempotencyClass::GovernedWrite
        || profile.method_data_classes.iter().any(|m| m.method == "eth_call") {
        profile.timeout_budget_millis.saturating_add(1_000).min(60_000)
    } else { profile.timeout_budget_millis }
}

/// One listener envelope for initial activation, retained replay and refresh.
/// This does not change the exact per-request provider execution deadline.
pub(super) fn request_timeout_configuration(
    configuration: &pc_policy_core::invocation::ActiveInvocationConfigurationV1,
) -> WorkerResult<u64> {
    let budgets = configuration.resource_artifacts.iter()
        .filter(|artifact| artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile)
        .map(|artifact| {
            openpc_multi_rpc::qualify_provider_profile(
                &artifact.payload_cbor,
                &format!("sha256:{}", artifact.artifact_digest.as_str()),
            )
            .map(listener_budget)
            .map_err(|_| "listener provider profile rejected".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    pc_runtime_types::event::budget::transport_envelope_ms(budgets)
        .map_err(|_| "listener request envelope rejected".into())
}

pub(super) fn request_timeout(work: &ClaimedWork) -> WorkerResult<u64> {
    let configuration = decode_active_invocation_configuration(
        &work.configuration_cbor, &work.configuration_digest,
    ).map_err(|_| "listener configuration rejected")?;
    request_timeout_configuration(&configuration)
}

pub struct ProjectionInputs {
    pub profile_cbor: Vec<u8>,
    pub plan_cbor: Vec<u8>,
}
/// The shared target uses a separately qualified read artifact, selected only
/// from its exact consumed configuration. Ambiguous class selection denies.
pub fn read_provider(
    work: &ClaimedWork,
    read_bindings: &[String],
    visibility: &[pc_policy_core::visibility_policy::AdmittedVisibilityResource],
) -> WorkerResult<Option<pc_policy_core::invocation::ConfigurationArtifactV1>> {
    if read_bindings.is_empty() && visibility.is_empty() {
        return Ok(None);
    }
    let configuration = decode_active_invocation_configuration(
        &work.configuration_cbor,
        &work.configuration_digest,
    )
    .map_err(|_| "activation configuration rejected")?;
    let fact_only =
        openpc_multi_rpc::cigl::configuration_transition::fact_only_reader(&configuration)
            .map_err(|_| "PTV observation binding rejected")?;
    let mut reads = Vec::new();
    let mut writes = 0;
    for artifact in configuration
        .resource_artifacts
        .iter()
        .filter(|a| a.artifact_kind == ConfigurationArtifactKind::ProviderProfile)
    {
        let profile = openpc_multi_rpc::qualify_provider_profile(
            &artifact.payload_cbor,
            &format!("sha256:{}", artifact.artifact_digest.as_str()),
        )
        .map_err(|_| "activation provider artifact rejected")?;
        match profile.idempotency {
            pc_provider_api::IdempotencyClass::IdempotentRead => {
                if fact_only != Some(artifact.artifact_id.as_str())
                    && openpc_fleet_controller::routing_publication::supports_read_requirements(
                        &profile,
                        !read_bindings.is_empty(),
                        visibility,
                    )
                {
                    reads.push(artifact.clone());
                }
            }
            pc_provider_api::IdempotencyClass::GovernedWrite => writes += 1,
            // Stateful WSS is selected by the event source owner, never as a
            // replacement for the HTTP read companion of a governed write.
            pc_provider_api::IdempotencyClass::StatefulSession => {}
        }
    }
    if writes == 0 {
        return Ok(None);
    }
    if reads.len() == 1 && writes == 1 {
        return Ok(reads.pop());
    }
    if visibility.iter().any(|resource| {
        matches!(
            resource.selector,
            pc_policy_core::visibility_policy::VisibilitySelector::Transaction { .. }
                | pc_policy_core::visibility_policy::VisibilitySelector::Receipt { .. }
        )
    }) || configuration
        .assets
        .iter()
        .any(|a| a.ptv_recipient_policy.is_some())
    {
        return Err(
            "PTV requires one exact qualified read profile alongside its write profile".into(),
        );
    }
    // Existing single write/call installations retain their historical path.
    if reads.is_empty() && writes == 1 {
        return Ok(None);
    }
    Err("activation read/write provider selection ambiguous".into())
}

/// Select WSS only from the exact consumed configuration, independently of HTTP.
pub fn event_provider(
    work: &ClaimedWork,
    visibility: &[pc_policy_core::visibility_policy::AdmittedVisibilityResource],
) -> WorkerResult<Option<pc_policy_core::invocation::ConfigurationArtifactV1>> {
    let configuration = decode_active_invocation_configuration(
        &work.configuration_cbor,
        &work.configuration_digest,
    )
    .map_err(|_| "event activation configuration rejected")?;
    if !visibility.iter().any(|resource| {
        matches!(
            resource.selector,
            pc_policy_core::visibility_policy::VisibilitySelector::Event { .. }
        )
    }) {
        return Ok(None);
    }
    let mut selected = Vec::new();
    for artifact in configuration
        .resource_artifacts
        .iter()
        .filter(|artifact| artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile)
    {
        let profile = openpc_multi_rpc::qualify_provider_profile(
            &artifact.payload_cbor,
            &format!("sha256:{}", artifact.artifact_digest.as_str()),
        )
        .map_err(|_| "event provider artifact rejected")?;
        if profile.idempotency == pc_provider_api::IdempotencyClass::StatefulSession {
            selected.push(artifact.clone());
        }
    }
    if selected.len() != 1 {
        return Err("one exact qualified event provider required".into());
    }
    Ok(selected.pop())
}

/// Transport enabling follows the exact consumed event configuration. Native
/// socket assembly must be present before this source is deployed.
pub fn event_socket_lifetime(work: &ClaimedWork) -> WorkerResult<Option<u64>> {
    let configuration = decode_active_invocation_configuration(
        &work.configuration_cbor,
        &work.configuration_digest,
    )
    .map_err(|_| "event listener configuration rejected")?;
    event_socket_lifetime_configuration(&configuration)
}

pub fn event_socket_lifetime_configuration(
    configuration: &pc_policy_core::invocation::ActiveInvocationConfigurationV1,
) -> WorkerResult<Option<u64>> {
    let mut count = 0;
    for artifact in configuration
        .resource_artifacts
        .iter()
        .filter(|artifact| artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile)
    {
        let profile = openpc_multi_rpc::qualify_provider_profile(
            &artifact.payload_cbor,
            &format!("sha256:{}", artifact.artifact_digest.as_str()),
        )
        .map_err(|_| "event listener profile rejected")?;
        if profile.idempotency == pc_provider_api::IdempotencyClass::StatefulSession {
            count += 1;
        }
    }
    if count == 0 {
        return Ok(None);
    }
    if count != 1 {
        return Err("event listener source selection ambiguous".into());
    }
    // A qualified WSS source enables transport only. Event selectors are owned
    // by the signed policy, not this provider configuration. Route publication
    // and per-record authorization still require that policy independently.
    Ok(Some(
        pc_policy_core::wallet_rpc::socket_authentication::MAX_WALLET_SOCKET_LIFETIME_MS,
    ))
}

pub fn provider(work: &ClaimedWork, bytes: &[u8]) -> WorkerResult<()> {
    let configuration = decode_active_invocation_configuration(
        &work.configuration_cbor,
        &work.configuration_digest,
    )
    .map_err(|_| "activation configuration rejected")?;
    if configuration
        .resource_artifacts
        .iter()
        .filter(|entry| {
            entry.artifact_kind == ConfigurationArtifactKind::ProviderProfile
                && entry.artifact_digest == Digest::of(bytes)
                && entry.payload_cbor == bytes
        })
        .count()
        != 1
    {
        return Err("activation provider does not match consumed configuration".into());
    }
    Ok(())
}

pub fn projection(work: &ClaimedWork) -> WorkerResult<Option<ProjectionInputs>> {
    let configuration = decode_active_invocation_configuration(
        &work.configuration_cbor,
        &work.configuration_digest,
    )
    .map_err(|_| "activation configuration rejected")?;
    let required = configuration.resource_artifacts.iter().any(|artifact| {
        matches!(
            artifact.artifact_kind,
            ConfigurationArtifactKind::ProjectionPlan
                | ConfigurationArtifactKind::ClientIndexerProfile
                | ConfigurationArtifactKind::IndexerFinalityRule
                | ConfigurationArtifactKind::IndexerAcquisitionConfiguration
        )
    });
    let Some(receipt) = work.projection_receipt.as_ref() else {
        return if required {
            Err("validated projection receipt unavailable".into())
        } else {
            Ok(None)
        };
    };
    if !required {
        return Err("unselected activation projection receipt".into());
    }
    let profile_cbor = receipt_bytes(receipt, "profileArtifactCbor")?;
    let plan_cbor = receipt_bytes(receipt, "artifactCbor")?;
    let expected = receipt
        .get("artifactDigest")
        .and_then(serde_json::Value::as_str)
        .ok_or("validated projection digest unavailable")?;
    openpc_indexer_adapter::validate_projection_admission(&profile_cbor, &plan_cbor, expected)
        .map_err(|_| "validated projection replay rejected")?;
    for (kind, bytes) in [
        (
            ConfigurationArtifactKind::ClientIndexerProfile,
            &profile_cbor,
        ),
        (ConfigurationArtifactKind::ProjectionPlan, &plan_cbor),
    ] {
        if configuration
            .resource_artifacts
            .iter()
            .filter(|entry| {
                entry.artifact_kind == kind
                    && entry.artifact_digest == Digest::of(bytes)
                    && entry.payload_cbor == *bytes
            })
            .count()
            != 1
        {
            return Err("activation projection does not match consumed configuration".into());
        }
    }
    Ok(Some(ProjectionInputs {
        profile_cbor,
        plan_cbor,
    }))
}
