//! A governed provider-source or bounded settings-budget replacement. The
//! caller separately proves the current input, qualification and signed lineage.
use pc_policy_core::invocation::{
    ConfigurationArtifactKind, decode_active_invocation_configuration,
};
use pc_provider_api::{IdempotencyClass, RoutePlanDraftV1};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};

/// Split a serving mixed provider into equivalent READ and governed WRITE
/// profiles on the same endpoint. Only WRITE's qualified budget may increase.
pub fn validate_write_budget_transition(
    previous_bytes: &[u8],
    previous_digest: &Digest,
    next_bytes: &[u8],
    next_digest: &Digest,
    provider_resource_id: &str,
    next_provider_digest: &Digest,
) -> RuntimeResult<()> {
    let mut previous = decode_active_invocation_configuration(previous_bytes, previous_digest)?;
    let mut next = decode_active_invocation_configuration(next_bytes, next_digest)?;
    let providers = |input: &mut pc_policy_core::invocation::ActiveInvocationConfigurationV1| {
        let mut selected = Vec::new();
        input.resource_artifacts.retain(|artifact| {
            if artifact.artifact_kind != ConfigurationArtifactKind::ProviderProfile {
                return true;
            }
            selected.push(artifact.clone());
            false
        });
        selected
    };
    let before = providers(&mut previous);
    let after = providers(&mut next);
    let [old] = before.as_slice() else {
        return Err(RuntimeError::InvalidAuthorization);
    };
    let [first, second] = after.as_slice() else {
        return Err(RuntimeError::InvalidAuthorization);
    };
    let (writer, reader) = if first.artifact_id == provider_resource_id {
        (first, second)
    } else {
        (second, first)
    };
    if previous != next || writer.artifact_id != provider_resource_id
        || writer.artifact_id == old.artifact_id || &writer.artifact_digest != next_provider_digest
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let qualify = |artifact: &pc_policy_core::invocation::ConfigurationArtifactV1| {
        crate::qualify_provider_profile(
            &artifact.payload_cbor,
            &format!("sha256:{}", artifact.artifact_digest.as_str()),
        ).map_err(|_| RuntimeError::InvalidInput)
    };
    let old = qualify(old)?;
    let writer = qualify(writer)?;
    let reader = qualify(reader)?;
    if old.idempotency != IdempotencyClass::GovernedWrite
        || writer.timeout_budget_millis <= old.timeout_budget_millis
        || writer.timeout_budget_millis > pc_policy_core::transaction_policy::MAX_TRANSACTION_DEADLINE_MS
        || reader.idempotency != IdempotencyClass::IdempotentRead
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let mut expected_writer = old.clone();
    expected_writer.profile_id.clone_from(&writer.profile_id);
    expected_writer.profile_digest.clone_from(&writer.profile_digest);
    expected_writer.timeout_budget_millis = writer.timeout_budget_millis;
    let mut expected_reader = old;
    expected_reader.idempotency = IdempotencyClass::IdempotentRead;
    expected_reader.profile_id.clone_from(&reader.profile_id);
    expected_reader.profile_digest.clone_from(&reader.profile_digest);
    expected_reader.capability_profile_digest.clone_from(&reader.capability_profile_digest);
    expected_reader.method_data_classes.retain(|entry| {
        !matches!(entry.method.as_str(),
            "eth_sendRawTransaction" | "eth_getTransactionByHash" | "eth_getTransactionReceipt")
    });
    if writer != expected_writer || reader != expected_reader {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}

/// Authenticate both complete inputs. Permit the established provider-source
/// replacement, or one independently published settings source that increases
/// only its supported trace deadline. Neither path changes business authority.
pub fn validate_provider_configuration_transition(
    previous_bytes: &[u8],
    previous_digest: &Digest,
    next_bytes: &[u8],
    next_digest: &Digest,
    provider_resource_id: &str,
    next_provider_digest: &Digest,
) -> RuntimeResult<()> {
    if previous_digest == next_digest || provider_resource_id.is_empty() {
        return Err(RuntimeError::GenerationMismatch);
    }
    let mut previous = decode_active_invocation_configuration(previous_bytes, previous_digest)?;
    let next = decode_active_invocation_configuration(next_bytes, next_digest)?;
    let select = |configuration: &pc_policy_core::invocation::ActiveInvocationConfigurationV1| {
        let matches: Vec<_> = configuration
            .resource_artifacts
            .iter()
            .enumerate()
            .filter(|(_, artifact)| {
                artifact.artifact_id == provider_resource_id
                    && artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile
            })
            .map(|(index, _)| index)
            .collect();
        if matches.len() != 1 {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(matches[0])
    };
    let before_index = select(&previous)?;
    let after_index = select(&next)?;
    let before = &previous.resource_artifacts[before_index];
    let after = &next.resource_artifacts[after_index];
    if after.artifact_digest != *next_provider_digest {
        return Err(RuntimeError::GenerationMismatch);
    }
    if before == after {
        return validate_settings_budget_transition(previous, next);
    }
    let qualify = |artifact: &pc_policy_core::invocation::ConfigurationArtifactV1| {
        crate::qualify_provider_profile(
            &artifact.payload_cbor,
            &format!("sha256:{}", artifact.artifact_digest.as_str()),
        )
        .map_err(|_| RuntimeError::InvalidInput)
    };
    let mut old_profile = qualify(before)?;
    let new_profile = qualify(after)?;
    if !matches!(new_profile.route_plan, RoutePlanDraftV1::SingleExact)
        || new_profile.read_retry_budget != 0
        || old_profile.configuration_digest == new_profile.configuration_digest
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    // These are the only derived identities permitted to change. Comparing the
    // typed remainder also preserves future fields by default.
    old_profile
        .configuration_digest
        .clone_from(&new_profile.configuration_digest);
    old_profile
        .profile_digest
        .clone_from(&new_profile.profile_digest);
    if old_profile != new_profile {
        return Err(RuntimeError::InvalidAuthorization);
    }
    previous.resource_artifacts[before_index] = after.clone();
    if previous != next {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}

/// The original PTV observation provider stays inside the approved Fact profile.
/// When a complete Event reader is present this narrower reader is not a second
/// request route. Never classify a writer, session or unpinned reader this way.
pub fn fact_only_reader(
    configuration: &pc_policy_core::invocation::ActiveInvocationConfigurationV1,
) -> RuntimeResult<Option<&str>> {
    use ConfigurationArtifactKind::{ProviderProfile, PtvFactAdmissionProfile};
    let artifacts = &configuration.resource_artifacts;
    if !artifacts
        .iter()
        .any(|a| a.artifact_kind == PtvFactAdmissionProfile)
        || artifacts
            .iter()
            .filter(|a| a.artifact_kind == ProviderProfile)
            .count()
            != 4
    {
        return Ok(None);
    }
    let mut ordinary = None;
    let mut logs = None;
    let mut session = false;
    let mut writer = false;
    for item in artifacts
        .iter()
        .filter(|a| a.artifact_kind == ProviderProfile)
    {
        let profile = crate::qualify_provider_profile(
            &item.payload_cbor,
            &format!("sha256:{}", item.artifact_digest.as_str()),
        )
        .map_err(|_| RuntimeError::InvalidInput)?;
        match profile.idempotency {
            IdempotencyClass::IdempotentRead
                if profile
                    .method_data_classes
                    .iter()
                    .any(|m| m.method == "eth_getLogs" && m.data_class == "EVENT_LOG") =>
            {
                logs = Some(profile)
            }
            IdempotencyClass::IdempotentRead => ordinary = Some((item, profile)),
            IdempotencyClass::StatefulSession => session = true,
            IdempotencyClass::GovernedWrite => writer = true,
        }
    }
    let (Some((item, reader)), Some(events), true, true) = (ordinary, logs, session, writer) else {
        return Ok(None);
    };
    if reader.chain_id != events.chain_id
        || reader.network_id != events.network_id
        || reader.genesis_hash != events.genesis_hash
        || !reader
            .method_data_classes
            .iter()
            .all(|m| events.method_data_classes.contains(m))
    {
        return Ok(None);
    }
    for fact in artifacts
        .iter()
        .filter(|a| a.artifact_kind == PtvFactAdmissionProfile)
    {
        let profile = pc_policy_core::ptv::PtvFactAdmissionProfile::resolve(
            configuration,
            &fact.artifact_id,
        )?;
        if profile
            .providers
            .iter()
            .any(|p| p.provider_profile_id == item.artifact_id)
        {
            return Ok(Some(&item.artifact_id));
        }
    }
    Ok(None)
}

/// Policy renewal may requalify an equivalent writer when adding lookups or Event routes.
/// The endpoint, budgets, submission behavior and every
/// unrelated resource must survive the transition.
pub fn validate_policy_transition(
    previous_bytes: &[u8],
    previous_digest: &Digest,
    next_bytes: &[u8],
    next_digest: &Digest,
    provider_resource_id: &str,
    next_provider_digest: &Digest,
) -> RuntimeResult<()> {
    use ConfigurationArtifactKind::{ProviderProfile, PtvFactAdmissionProfile};
    use pc_policy_core::invocation::{ActiveInvocationConfigurationV1, ConfigurationArtifactV1};
    if previous_digest == next_digest {
        return Err(RuntimeError::GenerationMismatch);
    }
    let mut old = decode_active_invocation_configuration(previous_bytes, previous_digest)?;
    let mut next = decode_active_invocation_configuration(next_bytes, next_digest)?;
    let primary = |item: &ConfigurationArtifactV1| {
        item.artifact_kind == ProviderProfile && item.artifact_id == provider_resource_id
    };
    let writer = next
        .resource_artifacts
        .iter()
        .find(|item| primary(item))
        .ok_or(RuntimeError::InvalidAuthorization)?;
    let decode = |item: &ConfigurationArtifactV1| {
        crate::qualify_provider_profile(
            &item.payload_cbor,
            &format!("sha256:{}", item.artifact_digest.as_str()),
        )
        .map_err(|_| RuntimeError::InvalidInput)
    };
    if &writer.artifact_digest != next_provider_digest {
        return Err(RuntimeError::GenerationMismatch);
    }
    let base = decode(writer)?;
    if base.idempotency != IdempotencyClass::GovernedWrite {
        return Err(RuntimeError::InvalidAuthorization);
    }
    // A covered Fact successor retains every route byte. Qualification is
    // configuration-bound, so only the registration IDs may be reassigned.
    for prior in old.resource_artifacts.iter_mut().filter(|a| a.artifact_kind == PtvFactAdmissionProfile) {
        let Some(after) = next.resource_artifacts.iter().find(|a| a.artifact_id == prior.artifact_id
            && a.artifact_kind == PtvFactAdmissionProfile && *a != prior) else { continue };
        let mut profile = pc_policy_core::ptv::PtvFactAdmissionProfile::from_cbor(&prior.payload_cbor)?;
        if profile.version != 1 {
            return Err(RuntimeError::InvalidAuthorization);
        }
        profile.version = 2;
        if profile.artifact()? != *after {
            return Err(RuntimeError::InvalidAuthorization);
        }
        *prior = after.clone();
        for route in old.resource_artifacts.iter_mut().filter(|a| a.artifact_kind == ProviderProfile) {
            let mut matches = next.resource_artifacts.iter().filter(|a| a.artifact_kind == ProviderProfile
                && a.artifact_digest == route.artifact_digest && a.payload_cbor == route.payload_cbor);
            route.artifact_id.clone_from(&matches.next().ok_or(RuntimeError::InvalidAuthorization)?.artifact_id);
            if matches.next().is_some() {
                return Err(RuntimeError::InvalidAuthorization);
            }
        }
        old.resource_artifacts.sort_by(|a, b| a.artifact_id.cmp(&b.artifact_id));
        return if old == next { Ok(()) } else { Err(RuntimeError::InvalidAuthorization) };
    }
    // Evidence is configuration-bound. A fresh registration may change only
    // the ID and declared digest, never the qualified route or its limits.
    let mut adding_writer = true;
    for item in &mut old.resource_artifacts {
        if item.artifact_kind != ProviderProfile {
            continue;
        }
        let mut before = decode(item)?;
        if before.idempotency != IdempotencyClass::GovernedWrite {
            if primary(item) {
                return Err(RuntimeError::InvalidAuthorization);
            }
            continue;
        }
        if !adding_writer {
            return Err(RuntimeError::InvalidAuthorization);
        }
        before.profile_id.clone_from(&base.profile_id);
        before.profile_digest.clone_from(&base.profile_digest);
        if before != base || (primary(item) && item != writer) {
            return Err(RuntimeError::InvalidAuthorization);
        }
        *item = writer.clone();
        adding_writer = false;
    }
    old.resource_artifacts
        .sort_by(|a, b| a.artifact_id.cmp(&b.artifact_id));
    let companions = |cfg: &ActiveInvocationConfigurationV1| -> RuntimeResult<_> {
        let fact = fact_only_reader(cfg)?;
        let mut reader = None;
        let mut session = None;
        for item in &cfg.resource_artifacts {
            if item.artifact_kind != ProviderProfile
                || primary(item)
                || fact == Some(item.artifact_id.as_str())
            {
                continue;
            }
            let profile = decode(item)?;
            match profile.idempotency {
                IdempotencyClass::IdempotentRead if reader.is_none() => reader = Some(profile),
                IdempotencyClass::StatefulSession if session.is_none() => {
                    session = Some((item.clone(), profile));
                }
                _ => return Err(RuntimeError::InvalidAuthorization),
            }
        }
        Ok((reader, session, fact.map(str::to_owned)))
    };
    let (prior, old_session, old_fact) = companions(&old)?;
    let (candidate, new_session, retained) = companions(&next)?;
    let adding_events = old_session.is_none() && new_session.is_some();
    if adding_events {
        // The provider codec enforces the exact stateful method set, no retries
        // and SingleExact. Qualification and route ownership remain separate.
        let (_, ws) = new_session
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        let http = candidate
            .as_ref()
            .ok_or(RuntimeError::InvalidAuthorization)?;
        if adding_writer
            || prior.is_none()
            || !http
                .method_data_classes
                .iter()
                .any(|m| m.method == "eth_getLogs" && m.data_class == "EVENT_LOG")
            || ws.chain_id != base.chain_id
            || ws.network_id != base.network_id
            || ws.genesis_hash != base.genesis_hash
            || ws.trust_epoch != base.trust_epoch
            || ws.lifecycle != base.lifecycle
            || ws.provider_instance_id == base.provider_instance_id
            || ws.provider_instance_id == http.provider_instance_id
            || ws.tls_credential_identity == http.tls_credential_identity
            || ws.tls_credential_identity == base.tls_credential_identity
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
    } else if old_session != new_session || old_fact != retained {
        return Err(RuntimeError::InvalidAuthorization);
    }
    // An existing Fact binding is immutable across an Event addition, including
    // its exact provider bytes. Do not drop that artifact in the comparison.
    if adding_events
        && old
            .resource_artifacts
            .iter()
            .any(|a| a.artifact_kind == PtvFactAdmissionProfile)
        && retained.is_none()
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let keep_primary = |item: &ConfigurationArtifactV1| {
        item.artifact_kind != ProviderProfile
            || primary(item)
            || retained.as_ref() == Some(&item.artifact_id)
    };
    if !adding_writer {
        old.resource_artifacts.retain(keep_primary);
    }
    next.resource_artifacts.retain(keep_primary);
    if prior != candidate && !(adding_writer && candidate.is_none()) {
        let new = candidate.ok_or(RuntimeError::InvalidAuthorization)?;
        let mut expected = prior.unwrap_or_else(|| {
            let mut copy = base.clone();
            copy.idempotency = IdempotencyClass::IdempotentRead;
            copy.method_data_classes
                .retain(|m| m.method != "eth_sendRawTransaction");
            copy
        });
        if !expected
            .method_data_classes
            .iter()
            .all(|m| new.method_data_classes.contains(m))
            || new.method_data_classes.iter().any(|m| {
                if expected.method_data_classes.contains(m) {
                    return false;
                }
                if adding_events {
                    return m.method != "eth_getLogs" || m.data_class != "EVENT_LOG";
                }
                !matches!(
                    (m.method.as_str(), m.data_class.as_str()),
                    ("eth_call", "STATE_CALL")
                        | ("eth_getTransactionByHash", "TRANSACTION")
                        | ("eth_getTransactionReceipt", "RECEIPT")
                )
            })
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        if adding_events
            && !expected
                .method_data_classes
                .iter()
                .any(|m| m.method == "eth_getLogs")
        {
            // A new pinned HTTP probe includes a canonical non-empty log sample.
            // Preserve the adapter, TLS fingerprint, chain, privacy and budgets.
            expected
                .configuration_digest
                .clone_from(&new.configuration_digest);
            expected
                .tls_credential_identity
                .clone_from(&new.tls_credential_identity);
            expected.corpus_digest.clone_from(&new.corpus_digest);
            expected
                .conformance_receipt_digest
                .clone_from(&new.conformance_receipt_digest);
            expected.evidence_refs.clone_from(&new.evidence_refs);
        }
        expected.profile_id.clone_from(&new.profile_id);
        expected.profile_digest.clone_from(&new.profile_digest);
        expected
            .capability_profile_digest
            .clone_from(&new.capability_profile_digest);
        expected
            .method_data_classes
            .clone_from(&new.method_data_classes);
        if expected != new {
            return Err(RuntimeError::InvalidAuthorization);
        }
    }
    if adding_events && old != next {
        return Err(RuntimeError::InvalidAuthorization);
    }
    next.resource_artifacts.retain(|item| {
        item.artifact_kind != PtvFactAdmissionProfile
            || old
                .resource_artifacts
                .iter()
                .any(|a| a.artifact_id == item.artifact_id)
    });
    if adding_writer {
        return validate_write_route_addition(
            old,
            next,
            provider_resource_id,
            next_provider_digest,
        );
    }
    if old != next {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}

/// Compare inputs for an approved addition of ordinary WRITE to the existing
/// single Watr read route. Serving authority and current evidence are checked by
/// the activation owner. This comparison cannot authorize a provider switch.
fn validate_write_route_addition(
    mut previous: pc_policy_core::invocation::ActiveInvocationConfigurationV1,
    next: pc_policy_core::invocation::ActiveInvocationConfigurationV1,
    provider_resource_id: &str,
    next_provider_digest: &Digest,
) -> RuntimeResult<()> {
    let provider = |input: &pc_policy_core::invocation::ActiveInvocationConfigurationV1| {
        let mut items = input.resource_artifacts.iter().enumerate().filter(|(_, artifact)| {
            artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile
        });
        let (index, artifact) = items.next().ok_or(RuntimeError::GenerationMismatch)?;
        if items.next().is_some() {
            return Err(RuntimeError::GenerationMismatch);
        }
        let profile = crate::qualify_provider_profile(
            &artifact.payload_cbor,
            &format!("sha256:{}", artifact.artifact_digest.as_str()),
        )
        .map_err(|_| RuntimeError::InvalidInput)?;
        Ok((index, profile))
    };
    let (old_index, mut old_profile) = provider(&previous)?;
    let (new_index, mut new_profile) = provider(&next)?;
    let artifact = &next.resource_artifacts[new_index];
    if previous.resource_artifacts[old_index].artifact_id == provider_resource_id
        || artifact.artifact_id != provider_resource_id
        || artifact.artifact_digest != *next_provider_digest
        || old_profile.idempotency != IdempotencyClass::IdempotentRead
        || new_profile.idempotency != IdempotencyClass::GovernedWrite
        || old_profile.route_plan != RoutePlanDraftV1::SingleExact
        || old_profile.read_retry_budget != 0
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    for (method, class) in [
        ("eth_call", "STATE_CALL"),
        ("eth_chainId", "CHAIN_METADATA"),
        ("eth_getBlockByNumber", "BLOCK_HEADER"),
        ("eth_sendRawTransaction", "transaction"),
        ("eth_getTransactionByHash", "TRANSACTION"),
        ("eth_getTransactionReceipt", "RECEIPT"),
    ] {
        if !new_profile.method_data_classes.iter().any(|entry| {
            entry.method == method && entry.data_class == class
        }) {
            return Err(RuntimeError::InvalidAuthorization);
        }
    }
    new_profile.method_data_classes.retain(|entry| {
        old_profile.method_data_classes.contains(entry)
            || !matches!(
                (entry.method.as_str(), entry.data_class.as_str()),
                ("eth_sendRawTransaction", "transaction")
                    | ("eth_getTransactionByHash", "TRANSACTION")
                    | ("eth_getTransactionReceipt", "RECEIPT")
            )
    });
    old_profile.idempotency = new_profile.idempotency;
    old_profile.profile_id.clone_from(&new_profile.profile_id);
    old_profile.profile_digest.clone_from(&new_profile.profile_digest);
    old_profile.capability_profile_digest.clone_from(&new_profile.capability_profile_digest);
    if old_profile != new_profile {
        return Err(RuntimeError::InvalidAuthorization);
    }
    previous.resource_artifacts[old_index] = artifact.clone();
    previous.resource_artifacts.sort_by(|a, b| a.artifact_id.cmp(&b.artifact_id));
    if previous != next {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}

fn validate_settings_budget_transition(
    mut previous: pc_policy_core::invocation::ActiveInvocationConfigurationV1,
    next: pc_policy_core::invocation::ActiveInvocationConfigurationV1,
) -> RuntimeResult<()> {
    use pc_policy_core::cigl::settings::ConfiguredCiglSettings;
    if previous.resource_artifacts.len() != next.resource_artifacts.len() {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let changes: Vec<_> = previous
        .resource_artifacts
        .iter()
        .zip(&next.resource_artifacts)
        .enumerate()
        .filter(|(_, (before, after))| before != after)
        .map(|(index, _)| index)
        .collect();
    let [index] = changes.as_slice() else {
        return Err(RuntimeError::InvalidAuthorization);
    };
    let before = &previous.resource_artifacts[*index];
    let after = &next.resource_artifacts[*index];
    if before.artifact_kind != ConfigurationArtifactKind::CiglSettings
        || after.artifact_kind != ConfigurationArtifactKind::CiglSettings
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let old = ConfiguredCiglSettings::from_cbor(&before.payload_cbor)?;
    let new = ConfiguredCiglSettings::from_cbor(&after.payload_cbor)?;
    let mut definition = old.definition.clone();
    definition.trace_limits.timeout_ms = new.definition.trace_limits.timeout_ms;
    if old.settings_id != before.artifact_id
        || new.settings_id != after.artifact_id
        || old.settings_id == new.settings_id
        || old.publication_operation_id == new.publication_operation_id
        || old.participant_id != new.participant_id
        || old.privacy_domain_id != new.privacy_domain_id
        || new.definition.trace_limits.timeout_ms <= old.definition.trace_limits.timeout_ms
        || definition != new.definition
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    // Bounds/semantics and exact public provenance are also checked by the
    // ordinary settings owner and Fleet's verify_settings_sources. These bytes
    // alone never establish publication, provider qualification or activation.
    new.definition.validate()?;
    previous.resource_artifacts[*index] = after.clone();
    if previous != next {
        return Err(RuntimeError::InvalidAuthorization);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
