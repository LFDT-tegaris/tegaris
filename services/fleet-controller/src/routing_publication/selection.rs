//! Compose the exact qualified request owners into the existing signed sources.
//! A split selection changes routing; it never relaxes profile idempotency.
use super::*;

fn supports_mining_observation(owner: &CurrentOwner) -> Result<bool, String> {
    let profile = qualify_provider_profile(
        &owner.provider_artifact_cbor,
        &owner.provider_artifact_digest,
    )
    .map_err(|_| "observation provider profile rejected")?;
    Ok([
        ("eth_chainId", "CHAIN_METADATA"),
        ("eth_getBlockByNumber", "BLOCK_HEADER"),
        ("eth_getTransactionByHash", "TRANSACTION"),
        ("eth_getTransactionReceipt", "RECEIPT"),
    ]
    .iter()
    .all(|(method, class)| {
        profile.method_data_classes.iter()
            .any(|pair| pair.method == *method && pair.data_class == *class)
    }))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sources(
    input: &GovernedRoutingPublicationInput,
    primary: &CurrentOwner,
    read: Option<&CurrentOwner>,
    event: Option<&CurrentOwner>,
    historical: &[String],
    environment: &str,
    participant: &str,
    privacy: &str,
    mrpc_digest: &Digest,
    now_ns: u64,
) -> Result<(RoutingSnapshotSource, ProviderCertificationSource, u64), String> {
    let expiry = |owner: &CurrentOwner| {
        owner
            .observation_valid_until_ms
            .checked_mul(1_000_000)
            .ok_or_else(|| "routing publication validity overflow".to_owned())
    };
    let mut valid_until_ns = match read {
        Some(read) => expiry(primary)?.min(expiry(read)?),
        None => expiry(primary)?,
    };
    if let Some(event) = event {
        valid_until_ns = valid_until_ns.min(expiry(event)?);
    }
    if now_ns >= valid_until_ns {
        return Err("routing publication observation expired".into());
    }
    let mut primary_routes = selected_assignments(input, primary.governed_write);
    let mut read_routes = Vec::new();
    if let Some(read) = read {
        primary_routes.retain(|route| matches!(route.3, 3 | 4));
        read_routes = selected_assignments(input, false);
        primary_routes = observation_assignments(primary_routes, historical)?;
        // A companion qualified only for contract calls cannot own mining
        // evidence. Keep the qualified submission owner in that case.
        if primary_routes.iter().any(|route| route.3 == 4) && supports_mining_observation(read)? {
            primary_routes.retain(|(binding, method, _, purpose)| {
                if *purpose != 4 {
                    return true;
                }
                read_routes.push((binding.clone(), *method, 1, *purpose));
                false
            });
        }
    } else {
        primary_routes = observation_assignments(primary_routes, historical)?;
    }
    let event_routes = input
        .visibility_resources
        .iter()
        .filter_map(|resource| {
            if let pc_policy_core::visibility_policy::VisibilitySelector::Event {
                runtime_binding_id,
                ..
            } = &resource.selector
            {
                Some(runtime_binding_id.clone())
            } else {
                None
            }
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .flat_map(|binding| {
            [
                (
                    binding.clone(),
                    pc_runtime_types::event::SUBSCRIBE_METHOD,
                    1,
                    1,
                ),
                (binding, pc_runtime_types::event::UNSUBSCRIBE_METHOD, 1, 1),
            ]
        })
        .collect::<Vec<_>>();
    if !event_routes.is_empty() && event.is_none() {
        return Err("qualified event source missing".into());
    }
    if primary_routes.len() + read_routes.len() + event_routes.len() > 256 {
        return Err("routing publication assignment capacity rejected".into());
    }
    let mut assignments = Vec::new();
    let mut certifications = Vec::new();
    for (owner, routes) in std::iter::once((primary, primary_routes))
        .chain(read.map(|owner| (owner, read_routes)))
        .chain(event.map(|owner| (owner, event_routes)))
    {
        // Observation uses this exact owner, which can differ from submission.
        // Check its complete mining-observation contract before signing routes.
        if routes.iter().any(|route| route.3 == 4) && !supports_mining_observation(owner)? {
            return Err("qualified observation provider methods unavailable".into());
        }
        let coherence = Digest::of(
            serde_json::to_vec(&(
                &owner.provider_profile_id,
                &owner.connection.endpoint_id,
                &owner.connection.configuration_digest,
                &input.generation_digest,
                mrpc_digest,
            ))
            .map_err(|_| "routing publication coherence rejected")?,
        );
        for (binding, method, role, purpose) in routes {
            assignments.push(RoutingAssignment {
                runtime_binding_id: binding,
                method: method.into(),
                risk_class: owner
                    .assignment_risk(method)
                    .ok_or("runtime route risk class unavailable")?
                    .into(),
                provider_profile_id: owner.provider_profile_id.clone(),
                endpoint_id: owner.connection.endpoint_id.clone(),
                endpoint_role: role,
                purpose,
                chain_environment_id: environment.into(),
                canonical_generation: input.runtime_generation,
                invalidation_generation: input.runtime_generation,
                coherence_group_digest: coherence.clone(),
                valid_until_ns,
                required_facts: input.required_facts.clone(),
            });
        }
        certifications.push(ProviderCertification {
            provider_profile_id: owner.provider_profile_id.clone(),
            provider_artifact_digest: parse_stored_digest(&owner.provider_artifact_digest)?,
            provider_profile_cbor: owner.provider_artifact_cbor.clone(),
            endpoint_id: owner.connection.endpoint_id.clone(),
            connection_configuration_digest: owner.connection.configuration_digest.clone(),
            valid_from_ns: now_ns,
            valid_until_ns,
            required_facts: input.required_facts.clone(),
        });
    }
    Ok((
        RoutingSnapshotSource {
            version: 1,
            participant_id: participant.into(),
            privacy_domain_id: privacy.into(),
            target_id: input.runtime_target_id.clone(),
            runtime_generation: input.runtime_generation,
            policy_generation_digest: input.policy_generation_digest.clone(),
            mrpc_runtime_profile_digest: mrpc_digest.clone(),
            assignments,
        },
        ProviderCertificationSource {
            version: 1,
            participant_id: participant.into(),
            privacy_domain_id: privacy.into(),
            target_id: input.runtime_target_id.clone(),
            runtime_generation: input.runtime_generation,
            policy_generation_digest: input.policy_generation_digest.clone(),
            mrpc_runtime_profile_digest: mrpc_digest.clone(),
            certifications,
        },
        valid_until_ns,
    ))
}

pub(super) fn validate_replay(
    retained: &PublishedRoutingArtifacts,
    routing: &RoutingSnapshotSource,
    certification: &ProviderCertificationSource,
    now_ns: u64,
) -> Result<(), String> {
    let actual_routing = decode_canonical::<RoutingSnapshotSource>(&retained.routing_source)?;
    let mut actual =
        decode_canonical::<ProviderCertificationSource>(&retained.certification_source)?;
    if actual.certifications.len() != certification.certifications.len() {
        return Err("routing publication replay substitution rejected".into());
    }
    // Retain original issuance. Rebuilding a candidate later must neither demand
    // a new signature nor silently extend its qualified source bounds.
    for (actual, expected) in actual
        .certifications
        .iter_mut()
        .zip(&certification.certifications)
    {
        if actual.valid_from_ns == 0 || actual.valid_from_ns > now_ns {
            return Err("routing publication replay issuance rejected".into());
        }
        actual.valid_from_ns = expected.valid_from_ns;
    }
    if pc_cbor_1(&actual_routing) != pc_cbor_1(routing)
        || pc_cbor_1(&actual) != pc_cbor_1(certification)
    {
        return Err("routing publication replay substitution rejected".into());
    }
    Ok(())
}
