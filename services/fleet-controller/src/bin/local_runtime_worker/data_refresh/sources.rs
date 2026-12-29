//! Assemble only changed authoritative data, retaining approved policy sources.
use super::*;
use openpc_fleet_controller::runtime_target::GovernedJournalAdmission;
use openpc_runtime_agent::routing_custody::{ProviderCertificationSource, RoutingSnapshotSource};

pub(super) struct Candidate {
    pub capsule: RuntimeCapsule,
    pub artifacts: BTreeMap<Digest, Vec<u8>>,
    pub lineage: DataRefreshLineage,
    pub request_timeout_ms: u64,
    pub event_socket_lifetime_ms: Option<u64>,
    pub provider_evidence: Option<Value>,
}

pub(super) fn configuration(
    config: &Config,
    native: &VerifiedDataSnapshot,
    verifier: &RuntimeWireVerifier,
) -> WorkerResult<pc_policy_core::invocation::ActiveInvocationConfigurationV1> {
    configuration_from_capsule(config, native.capsule(), native.artifacts(), verifier)
}

pub(super) fn configuration_from_capsule(
    config: &Config,
    capsule: &RuntimeCapsule,
    artifacts: &BTreeMap<Digest, Vec<u8>>,
    verifier: &RuntimeWireVerifier,
) -> WorkerResult<pc_policy_core::invocation::ActiveInvocationConfigurationV1> {
    let binding = AuthoritySourceBinding {
        artifact_id: "openpc.invocation.configuration".into(),
        artifact_class: 1,
        source_media_type: "application/cbor".into(),
        definition_digest: Digest::of(b"openpc.invocation.configuration-source.v1"),
        signer_id: config.worker_id.clone(),
        maximum_source_bytes: 4 * 1024 * 1024,
    };
    let (_, _, bytes) = binding
        .in_capsule(verifier, capsule, artifacts)
        .map_err(|_| "data refresh listener source rejected")?;
    decode_active_invocation_configuration(bytes, &Digest::of(bytes))
        .map_err(|_| "data refresh listener configuration rejected".into())
}

fn source<T: serde::de::DeserializeOwned + serde::Serialize>(
    native: &VerifiedDataSnapshot,
    verifier: &RuntimeWireVerifier,
    signer: &str,
    artifact_id: &str,
    definition: &[u8],
) -> WorkerResult<T> {
    let binding = AuthoritySourceBinding {
        artifact_id: artifact_id.into(),
        artifact_class: 1,
        source_media_type: "application/cbor".into(),
        definition_digest: Digest::of(definition),
        signer_id: signer.into(),
        maximum_source_bytes: 4 * 1024 * 1024,
    };
    let (_, _, bytes) = binding
        .in_capsule(verifier, native.capsule(), native.artifacts())
        .map_err(|_| "data refresh policy source rejected")?;
    let value: T =
        ciborium::de::from_reader(bytes).map_err(|_| "data refresh policy source invalid")?;
    if pc_policy_core::pc_cbor_1(&value) != bytes {
        return Err("data refresh policy source noncanonical".into());
    }
    Ok(value)
}

pub(super) async fn assemble(
    pool: &PgPool,
    config: &Config,
    data: &PreparedDataSources,
    identity: IdentityPublication,
    verifier: &RuntimeWireVerifier,
    now: u64,
) -> WorkerResult<Option<Candidate>> {
    let native = &data.native;
    let manifest = &data.manifest;
    let mut routing: RoutingSnapshotSource = source(
        native,
        verifier,
        &config.worker_id,
        ROUTING_ARTIFACT_ID,
        openpc_fleet_controller::routing_publication::ROUTING_DEFINITION,
    )?;
    let mut certifications: ProviderCertificationSource = source(
        native,
        verifier,
        &config.worker_id,
        CERTIFICATION_ARTIFACT_ID,
        openpc_fleet_controller::routing_publication::CERTIFICATION_DEFINITION,
    )?;
    let provider_evidence = refresh_provider_windows(
        pool,
        config,
        manifest,
        &mut routing,
        &mut certifications,
        now,
    )
    .await?;
    let valid_until = routing
        .assignments
        .iter()
        .map(|r| r.valid_until_ns)
        .chain(
            certifications
                .certifications
                .iter()
                .map(|c| c.valid_until_ns),
        )
        .chain(std::iter::once(identity.expires_at_ns))
        .min()
        .ok_or("data refresh validity unavailable")?;
    let request_timeout_ms = certifications
        .certifications
        .iter()
        .map(|c| {
            qualify_provider_profile(
                &c.provider_profile_cbor,
                &format!("sha256:{}", c.provider_artifact_digest.as_str()),
            )
            .map(activation_inputs::listener_budget)
            .map_err(|_| "data refresh provider profile rejected")
        })
        .collect::<Result<Vec<_>, _>>()?;
    let request_timeout_ms =
        pc_runtime_types::event::budget::transport_envelope_ms(request_timeout_ms)
            .map_err(|_| "data refresh request envelope rejected")?;
    let configuration = configuration(config, native, verifier)?;
    let event_socket_lifetime_ms =
        activation_inputs::event_socket_lifetime_configuration(&configuration)?;
    let mut artifacts = BTreeMap::new();
    let mut components = Vec::new();
    for bytes in &identity.contents {
        artifacts.insert(Digest::of(bytes), bytes.clone());
    }
    add_component(
        &mut artifacts,
        &mut components,
        "openpc.identity.snapshot",
        "identity-snapshot",
        (3004, 2),
        identity.manifest_digest.clone(),
        identity.manifest_cose.clone(),
    )?;
    identity.add_profile_components(&mut artifacts, &mut components)?;
    if let Some(publication) = &data.publication {
        ptv_publication::add_components(publication, &mut artifacts, &mut components)?;
    }
    let admission = GovernedJournalAdmission::new(&GovernedOwnerTrust {
        participant_id: &manifest.participant_id,
        privacy_domain_id: &manifest.privacy_domain_id,
        target_runtime_id: &manifest.target_runtime_id,
        authority_signer_id: &manifest.authority_signer_id,
        authority_public_key: &manifest.fleet_runtime_public_key,
        identity_runtime_public_key: &manifest.identity_runtime_public_key,
        identity_profile_digest: manifest.identity_profile_digest.clone(),
        fact_verify_key: &manifest.fact_verify_key,
        fact_verify_key_id: &manifest.fact_verify_key_id,
        mrpc_runtime_profile: &manifest.mrpc_runtime_profile,
    });
    let (base_signed, base_token) = native.lineage().map_or(
        (native.signed_capsule(), native.activation_token()),
        |lineage| {
            (
                lineage.base_signed_capsule(),
                lineage.base_activation_token(),
            )
        },
    );
    let base = verifier
        .verify_capsule(base_signed)
        .map_err(|_| "data refresh approved base rejected")?;
    if provider_evidence.is_some() {
        let signer = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
            .map_err(|_| "routing refresh signer unavailable")?;
        let route = openpc_fleet_controller::routing_publication::build_publication(
            &signer,
            &config.worker_id,
            routing,
            certifications,
            manifest.mrpc_runtime_profile.clone(),
            base.mrpc_runtime_profile_digest.clone(),
            now,
        )?;
        artifacts.insert(route.routing_source_digest, route.routing_source);
        artifacts.insert(
            route.certification_source_digest,
            route.certification_source,
        );
        add_component(
            &mut artifacts,
            &mut components,
            ROUTING_ARTIFACT_ID,
            "canonical-authority",
            (1010, 1),
            route.routing_authority_digest,
            route.routing_authority,
        )?;
        add_component(
            &mut artifacts,
            &mut components,
            CERTIFICATION_ARTIFACT_ID,
            "canonical-authority",
            (1010, 1),
            route.certification_authority_digest,
            route.certification_authority,
        )?;
    }
    let Some(candidate) = openpc_runtime_agent::data_refresh::assemble_data_refresh(
        &base,
        native.capsule(),
        native.artifacts(),
        components,
        artifacts,
        identity.manifest_digest,
        valid_until,
        now,
        &admission,
    )
    .map_err(|error| format!("data refresh assembly rejected: {}", error.pc_code()))?
    else {
        return Ok(None);
    };
    let lineage = DataRefreshLineage::for_successor(
        verifier,
        base_signed.to_vec(),
        base_token.to_vec(),
        &candidate.capsule,
    )
    .map_err(|_| "data refresh lineage rejected")?;
    Ok(Some(Candidate {
        capsule: candidate.capsule,
        artifacts: candidate.artifacts,
        lineage,
        request_timeout_ms,
        event_socket_lifetime_ms,
        provider_evidence,
    }))
}

async fn refresh_provider_windows(
    pool: &PgPool,
    config: &Config,
    manifest: &TargetBootstrapManifest,
    routing: &mut RoutingSnapshotSource,
    certification: &mut ProviderCertificationSource,
    now: u64,
) -> WorkerResult<Option<Value>> {
    let configuration = &manifest
        .target_disposition
        .as_ref()
        .ok_or("data refresh disposition absent")?
        .source
        .configuration_digest;
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| "provider evidence transaction unavailable")?;
    set_context(&mut transaction, config).await?;
    let mut proof = serde_json::Map::new();
    let mut deadline = u64::MAX;
    let mut installed_deadline = u64::MAX;
    for provider in &certification.certifications {
        let row = sqlx::query(
            "select evidence_id::text, (extract(epoch from valid_until)*1000000)::bigint valid_until_us
             from openpc.current_provider_evidence($1::text::uuid,$2,$3)
             where evidence->'connection'->>'configuration_digest'=$4",
        )
        .bind(&provider.provider_profile_id)
        .bind(format!("sha256:{}", provider.provider_artifact_digest.as_str()))
        .bind(format!("sha256:{}", configuration.as_str()))
        .bind(provider.connection_configuration_digest.as_str())
        .fetch_one(&mut *transaction).await.map_err(|_| "current route provider evidence unavailable")?;
        let proof_id: String = row
            .try_get("evidence_id")
            .map_err(|_| "route provider evidence rejected")?;
        let expiry: i64 = row
            .try_get("valid_until_us")
            .map_err(|_| "route provider evidence expiry rejected")?;
        let expiry = u64::try_from(expiry)
            .ok()
            .and_then(|time| time.checked_mul(1000))
            .ok_or("route provider evidence expiry rejected")?;
        deadline = deadline.min(expiry);
        installed_deadline = installed_deadline.min(provider.valid_until_ns);
        proof.insert(
            provider.provider_profile_id.clone(),
            serde_json::Value::String(proof_id),
        );
    }
    transaction
        .rollback()
        .await
        .map_err(|_| "provider evidence transaction release failed")?;
    if proof.is_empty() || deadline <= installed_deadline || deadline <= now {
        return Ok(None);
    }
    for assignment in &mut routing.assignments {
        assignment.valid_until_ns = deadline;
    }
    for provider in &mut certification.certifications {
        provider.valid_from_ns = now;
        provider.valid_until_ns = deadline;
    }
    Ok(Some(Value::Object(proof)))
}
