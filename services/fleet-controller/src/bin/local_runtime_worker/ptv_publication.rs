//! Exact signed dynamic Fact input through the existing Fact reader and Fleet
//! admission inbox. A configured PTV method requires genuine initialized data.
use super::*;
use openpc_fact_service::{
    facts::ptv_index::PtvIndexScope,
    ptv_publication::{PTV_INDEX_COMPONENT_ID, PTV_INDEX_COMPONENT_TYPE, PtvIndexPublication},
};
pub(super) async fn load(
    config: &Config,
    control: &PgPool,
    target: &str,
    bundle: &CompiledContractPolicyBundle,
    work: &ClaimedWork,
) -> WorkerResult<Option<Arc<PtvIndexPublication>>> {
    let configuration = pc_policy_core::invocation::decode_active_invocation_configuration(
        &bundle.configuration_cbor,
        &bundle.configuration_digest,
    )
    .map_err(|_| "PTV configuration admission rejected")?;
    let selected = configuration
        .assets
        .iter()
        .filter(|asset| asset.ptv_recipient_policy.is_some())
        .collect::<Vec<_>>();
    let Some(first) = selected.first() else {
        return Ok(None);
    };
    if selected.iter().any(|asset| {
        asset.chain_id != first.chain_id || asset.genesis_digest != first.genesis_digest
    }) {
        return Err("PTV publication does not match the target chain configuration".into());
    }
    let scope = PtvIndexScope {
        participant_id: config.participant_id.clone(),
        privacy_domain_id: config.privacy_domain_id.clone(),
        runtime_target_id: target.into(),
        chain_id: first
            .chain_id
            .parse()
            .map_err(|_| "PTV chain configuration rejected")?,
        genesis_hash: format!("0x{}", first.genesis_digest.as_str()),
    };
    let pool = config.connect_facts().await?;
    let verifier = FactSignatureVerifier::from_key_identifier(
        &config.fact_verify_key_id,
        &config.fact_verify_key,
    )
    .map_err(|_| "PTV Fact trust rejected")?;
    let reader = PolicyFactReader::new(pool.clone(), verifier);
    let result = reader.ptv_publication(&scope, 5_000).await;
    pool.close().await;
    // Only the exact installed policy and configuration can retain an
    // expired signed index. History cannot authorize disclosure or submission.
    let previous = prior_target_manifest(config, target, work.predecessor_digest.as_ref())?;
    let unchanged_input = previous.as_ref()
        .and_then(|manifest| manifest.target_disposition.as_ref())
        .is_some_and(|binding| {
            binding.source.configuration_digest == work.configuration_digest
                && binding.source.runtime_configuration_input_id == work.configuration_input_id
        });
    let mut unchanged = false;
    if unchanged_input {
        let prior = retained_target::read_installed(config, target)
            .map_err(|_| "PTV installed capsule unavailable")?;
        unchanged = prior.capsule.policy_bundle_digest == work.policy()?.generation_digest
            && Some(&prior.capsule.digest().map_err(|_| "PTV predecessor invalid")?)
                == work.predecessor_digest.as_ref();
        if unchanged && matches!(&result, Err(openpc_fact_service::FactStoreError::PtvPublicationExpired)) {
            let component = prior.capsule.artifact_components.iter()
                .find(|c| c.component_id == PTV_INDEX_COMPONENT_ID)
                .ok_or("installed PTV component missing")?;
            let bytes = prior.artifacts.get(&component.content_digest)
                .ok_or("installed PTV bytes missing")?;
            let history = FactSignatureVerifier::from_key_identifier(
                &config.fact_verify_key_id, &config.fact_verify_key,
            ).map_err(|_| "PTV Fact trust rejected")?
                .verify_ptv_publication_history(bytes, &scope, &prior.artifacts)
                .map_err(|_| "installed PTV publication rejected")?;
            if now_ms()? >= history.index().expires_at_ms() {
                return Ok(Some(Arc::new(history)));
            }
        }
    }
    let publication = result
        .map_err(|error| match error {
            openpc_fact_service::FactStoreError::PtvPublicationExpired => activation_lifetime::NEEDS_FRESH_SOURCES,
            openpc_fact_service::FactStoreError::Database(ref error)
                if error.as_database_error().and_then(|db| db.code()).as_deref()
                    .is_some_and(|code| matches!(code, "40001" | "55P03" | "57014")) => RUNTIME_ARTIFACT_BUSY,
            _ => "PTV publication custody unavailable",
        })?
        .ok_or(activation_lifetime::NEEDS_FRESH_SOURCES)?;
    // The method approval is in the policy bundle. Its profile and provider
    // artifacts come from the separately digest-bound Runtime input until capsule assembly.
    let resources = pc_policy_core::invocation::decode_active_invocation_configuration(
        &work.configuration_cbor,
        &work.configuration_digest,
    )
    .map_err(|_| "PTV resource configuration admission rejected")?;
    for asset in &selected {
        let approved = asset.ptv_fact_admission_profile.as_ref().ok_or("PTV profile missing")?;
        let current = pc_policy_core::ptv::PtvFactAdmissionProfile::resolve(&resources, &approved.profile_id)
            .map_err(|_| "PTV profile unavailable")?;
        if !approved.permits_renewal(&current) || !publication.index().matches_profile(&current) {
            return Err("PTV coverage profile mismatch".into());
        }
    }
    if !unchanged {
        activation_lifetime::require(
            publication.index().expires_at_ms().saturating_mul(1_000_000),
            now_ms()?.saturating_mul(1_000_000),
        )?;
    }
    openpc_fleet_controller::fact_admission::require_ptv_admitted(control, &publication).await?;
    Ok(Some(Arc::new(publication)))
}
pub(super) fn add_components(
    publication: &PtvIndexPublication,
    artifacts: &mut BTreeMap<Digest, Vec<u8>>,
    components: &mut Vec<ArtifactComponent>,
) -> WorkerResult<()> {
    artifacts.extend(
        publication
            .artifacts()
            .iter()
            .map(|(digest, bytes)| (digest.clone(), bytes.clone())),
    );
    add_component(
        artifacts,
        components,
        PTV_INDEX_COMPONENT_ID,
        PTV_INDEX_COMPONENT_TYPE,
        (
            u64::from(publication.index().schema_id()),
            1,
        ),
        publication.index().semantic_digest().clone(),
        publication.index().original_cose().to_vec(),
    )
}
