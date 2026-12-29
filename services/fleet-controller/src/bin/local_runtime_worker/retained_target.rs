//! Read the actual signed target effect after a crash, independently of whether
//! the controller managed to write a bootstrap or a Control observation.
use super::*;
#[path = "retained_target/preparation.rs"]
mod preparation;
#[path = "retained_target/unprofiled.rs"]
mod unprofiled;
use openpc_fleet_controller::routing_publication::{CERTIFICATION_DEFINITION, ROUTING_DEFINITION};
use pc_runtime_types::{RuntimeError, RuntimeResult};
pub(super) use preparation::{defer_for_data_preparation, defer_for_preparation};

struct RetainedAdmission<'a> {
    config: &'a Config,
    target: &'a str,
}

fn component(capsule: &RuntimeCapsule, schema: u64) -> RuntimeResult<&ArtifactComponent> {
    let mut matches = capsule.artifact_components.iter().filter(|component| {
        component.schema_id == schema
            && (schema != 3010 || component.component_id == "openpc.identity.runtime-profile")
    });
    let component = matches.next().ok_or(RuntimeError::InvalidInput)?;
    if matches.next().is_some() || !component.required {
        return Err(RuntimeError::InvalidInput);
    }
    Ok(component)
}

fn material<'a>(
    capsule: &RuntimeCapsule,
    artifacts: &'a BTreeMap<Digest, Vec<u8>>,
    schema: u64,
) -> RuntimeResult<&'a [u8]> {
    let component = component(capsule, schema)?;
    let bytes = artifacts
        .get(&component.content_digest)
        .ok_or(RuntimeError::InvalidInput)?;
    if bytes.len() as u64 != component.size_bytes || Digest::of(bytes) != component.content_digest {
        return Err(RuntimeError::InvalidDigest);
    }
    Ok(bytes)
}

impl RetainedAdmission<'_> {
    fn owners(
        &self,
        capsule: &RuntimeCapsule,
        _artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<Arc<dyn ArtifactAdmission>> {
        // RuntimeAgent verifies capsule trust/signature and the entire content
        // closure before lending the result. Profile selectors here originate
        // in that signed capsule; the normal owners still verify every profile.
        let public = RuntimeWireSigner::from_secret_bytes(self.config.fleet_key)?
            .verifier()
            .public_key_bytes();
        Ok(Arc::new(
            openpc_fleet_controller::runtime_target::GovernedJournalAdmission::new(
                &GovernedOwnerTrust {
                    participant_id: &self.config.participant_id,
                    privacy_domain_id: &self.config.privacy_domain_id,
                    target_runtime_id: self.target,
                    authority_signer_id: &self.config.worker_id,
                    authority_public_key: &public,
                    identity_runtime_public_key: &self.config.identity_runtime_public_key,
                    identity_profile_digest: component(capsule, 3010)?.semantic_digest.clone(),
                    fact_verify_key: &self.config.fact_verify_key,
                    fact_verify_key_id: &self.config.fact_verify_key_id,
                    mrpc_runtime_profile: &[],
                },
            ),
        ))
    }
}

impl ArtifactAdmission for RetainedAdmission<'_> {
    fn validate_data_refresh_bundle(
        &self,
        base: &RuntimeCapsule,
        current: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        self.owners(current, artifacts)?
            .validate_data_refresh_bundle(base, current, artifacts)
    }

    fn validate(&self, _: &ArtifactComponent, _: &[u8]) -> RuntimeResult<()> {
        Err(RuntimeError::InvalidAuthorization)
    }
    fn validate_bundle(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        self.owners(capsule, artifacts)?
            .validate_bundle(capsule, artifacts)
    }
}

pub(super) struct RetainedTarget {
    pub artifacts: BTreeMap<Digest, Vec<u8>>,
    pub(super) capsule: RuntimeCapsule,
    pub(super) manifest: TargetBootstrapManifest,
    pub(super) activation_receipt: Vec<u8>,
    pub(super) activation_token: Vec<u8>,
    pub(super) disposition:
        Option<openpc_runtime_agent::target_disposition::RetainedDispositionCustody>,
}

pub(super) struct NoEffect {
    // Keep the exclusive writer alive through the terminal result transaction.
    _custody: RuntimeAgent,
    pub(super) evidence: Value,
}

pub(super) async fn no_effect(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    work: &ClaimedWork,
    source: &openpc_fleet_controller::runtime_artifact_source::RuntimeArtifactSourceWorker,
) -> WorkerResult<Option<NoEffect>> {
    if config.participant_id != work.participant_id
        || config.privacy_domain_id != work.privacy_domain_id
    {
        return Err("CIGL no-effect scope rejected".into());
    }
    let profiled: bool = sqlx::query_scalar(r#"select exists(select 1 from control.runtime_configuration_generation generation
      join control.runtime_target target on target.runtime_target_id=generation.runtime_target_id
       and target.participant_id=generation.participant_id and target.privacy_domain_id=generation.privacy_domain_id
      join control.configuration_work work on work.runtime_configuration_generation_id=generation.runtime_configuration_generation_id
       and work.participant_id=generation.participant_id and work.privacy_domain_id=generation.privacy_domain_id
       and work.runtime_target_id=target.runtime_target_id and work.generation_digest=generation.generation_digest
       and work.predecessor_digest=generation.predecessor_digest and work.policy_generation_digest=generation.policy_generation_digest
      where generation.runtime_configuration_generation_id=$1::text::uuid and generation.runtime_target_id=$2::text::uuid
       and generation.state='ACTIVATING' and (generation.cigl_profile_selection is not null or $7)
       and target.state='STAGING' and target.active_generation_digest=$3 and target.desired_generation_digest=generation.generation_digest
       and work.configuration_work_id=$4::text::uuid and work.state='LEASED' and work.lease_owner=$5
       and work.lease_until>clock_timestamp() and work.execution_started_at is not null
       and work.execution_attempt_id=$6::text::uuid and work.work_kind='RUNTIME_ACTIVATION'
       and not exists(select 1 from control.runtime_activation_observation observation
         where observation.configuration_work_id=work.configuration_work_id))"#)
        .bind(&work.generation_id).bind(&work.target_id).bind(work.predecessor_digest.as_ref().map(|d|format!("sha256:{}",d.as_str())))
        .bind(&work.work_id).bind(&config.worker_id).bind(&work.execution_attempt_id).bind(source_activation::is_source_only(work))
        .fetch_one(&mut **tx).await.map_err(|_| "CIGL no-effect work rejected")?;
    if !profiled {
        return Ok(None);
    }
    let target = work
        .target_id
        .as_deref()
        .ok_or("CIGL no-effect target missing")?;
    let generation = work
        .generation_id
        .as_deref()
        .ok_or("CIGL no-effect generation missing")?;
    let predecessor = work
        .predecessor_digest
        .as_ref()
        .ok_or("CIGL no-effect predecessor missing")?;
    let public = PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
        .map_err(|_| "CIGL no-effect trust rejected")?
        .verifier()
        .sec1_bytes();
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    let mut manifest = read_target_bootstrap(&directory, &public)?;
    if manifest
        .suspended_for_work
        .as_deref()
        .is_some_and(|id| id != work.work_id)
    {
        return Ok(None);
    }
    if manifest.participant_id != work.participant_id
        || manifest.privacy_domain_id != work.privacy_domain_id
        || manifest.target_runtime_id != target
        || manifest.authority_signer_id != config.worker_id
    {
        return Err("CIGL no-effect predecessor rejected".into());
    }
    if &manifest.capsule_digest != predecessor {
        // An installed successor belongs to positive-effect reconciliation.
        return Ok(None);
    }
    if manifest.suspended_for_work.is_none() {
        // A failed result commit may have restored serving A. Reacquire the
        // same local handoff before inspecting custody on the next attempt.
        manifest.suspended_for_work = Some(work.work_id.clone());
        record_bootstrap_source_restriction(tx, source, &manifest, "no-effect-suspension").await?;
        write_target_bootstrap(&directory, manifest.clone(), config.fleet_key)?;
    }
    let stable = Digest::of(b"OpenPC R1 runtime primary registry v1");
    let fleet = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "CIGL no-effect signer rejected")?;
    let Some(agent) = RuntimeAgent::try_open_canonical_with_receipt_capacity(
        CapsuleTrust {
            target_id: target.into(),
            fleet_id: "openpc-local-runtime-fleet".into(),
            fleet_signer_id: "openpc-local-fleet-signer".into(),
            agent_signer_id: "openpc-local-agent-signer".into(),
            contract_set_manifest_digest: stable.clone(),
            schema_registry_digest: stable.clone(),
            cose_purpose_registry_digest: stable,
            complete_component_set_digest: Digest::of(
                b"OpenPC R1 runtime complete component set v1",
            ),
        },
        &fleet.verifier().public_key_bytes(),
        config.agent_key,
        openpc_fleet_controller::runtime_receipts::deployment_receipt_capacity()?,
        config.artifact_capacity_bytes,
        &Path::new("/runtime/agent").join(target),
        Arc::new(OwnedRetainedAdmission {
            config: config.clone(),
            target: target.into(),
        }),
    )
    .map_err(|_| "CIGL no-effect custody rejected")?
    else {
        return Ok(None);
    };
    let now = now_ms()?.saturating_mul(1_000_000);
    let Some(proof) = agent
        .expired_preparation_no_effect(
            generation,
            predecessor,
            &work.policy()?.generation_digest,
            now,
        )
        .map_err(|_| "CIGL no-effect proof rejected")?
    else {
        return Ok(None);
    };
    if !source_activation::is_source_only(work) {
        let withdrawn: bool = sqlx::query_scalar("select openpc.runtime_activation_withdrawn($1::text::uuid,$2::text::uuid,$3::text::uuid)")
            .bind(target).bind(&work.work_id).bind(&work.operation_id)
            .fetch_one(&mut **tx).await.map_err(|_| "activation withdrawal unavailable")?;
        if !withdrawn || proof.retained_disposition().is_none() {
            return Ok(None);
        }
    }
    let evidence = serde_json::json!({
        "executionAttemptId":work.execution_attempt_id,
        "effect":"NO_EFFECT", "capsuleId":generation,
        "preparedCapsuleDigest":format!("sha256:{}",proof.capsule().digest().map_err(|_| "CIGL no-effect digest rejected")?.as_str()),
        "preparedCapsuleCoseHex":hex_bytes(proof.signed_capsule()),
        "predecessorCapsuleDigest":format!("sha256:{}",predecessor.as_str()),
        "predecessorActivationReceiptCoseHex":hex_bytes(proof.predecessor_receipt()),
        "observedAtNs":now.to_string(), "preparationHardExpiryNs":proof.capsule().hard_expiry_ns.to_string(),
    });
    // This proof settles only the attempted successor's original NO_EFFECT.
    // Do not clear predecessor suspension: neither that outcome nor a signed
    // bootstrap supplies current disposition and antirollback delivery.
    eprintln!(
        r#"{{"level":"warn","event":"retained_target_restore_blocked","boundary":"bootstrap_disposition_unavailable"}}"#
    );
    Ok(Some(NoEffect {
        _custody: agent,
        evidence,
    }))
}

struct OwnedRetainedAdmission {
    config: Config,
    target: String,
}
impl ArtifactAdmission for OwnedRetainedAdmission {
    fn validate_data_refresh_bundle(
        &self,
        base: &RuntimeCapsule,
        current: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        RetainedAdmission {
            config: &self.config,
            target: &self.target,
        }
        .validate_data_refresh_bundle(base, current, artifacts)
    }

    fn release_failed_preparation(
        &self,
        capsule: &RuntimeCapsule,
        signed_digest: &Digest,
        disposition: Option<&openpc_runtime_agent::target_disposition::RetainedDispositionCustody>,
        now_ns: u64,
    ) -> RuntimeResult<bool> {
        super::qa_preparation_release::admit(capsule, signed_digest, disposition, now_ns)
    }
    fn validate(&self, _: &ArtifactComponent, _: &[u8]) -> RuntimeResult<()> {
        Err(RuntimeError::InvalidAuthorization)
    }
    fn validate_bundle(
        &self,
        capsule: &RuntimeCapsule,
        artifacts: &BTreeMap<Digest, Vec<u8>>,
    ) -> RuntimeResult<BTreeSet<Digest>> {
        RetainedAdmission {
            config: &self.config,
            target: &self.target,
        }
        .validate_bundle(capsule, artifacts)
    }
}

pub(super) fn read(config: &Config, work: &ClaimedWork) -> RuntimeResult<Option<RetainedTarget>> {
    read_from(config, work, Path::new("/runtime/agent"))
}

pub(super) fn read_from(
    config: &Config,
    work: &ClaimedWork,
    journal_root: &Path,
) -> RuntimeResult<Option<RetainedTarget>> {
    let target = work
        .target_id
        .as_deref()
        .ok_or(RuntimeError::InvalidInput)?;
    let generation = work
        .generation_id
        .as_deref()
        .ok_or(RuntimeError::InvalidInput)?;
    if config.participant_id != work.participant_id
        || config.privacy_domain_id != work.privacy_domain_id
    {
        return Err(RuntimeError::InvalidAuthorization);
    }
    let mut retained = read_installed_from(config, target, journal_root)?;
    let capsule = &retained.capsule;
    if Some(&capsule.digest()?) == work.predecessor_digest.as_ref() {
        // Seeing the predecessor cannot prove that an in-flight effect failed.
        return Ok(None);
    }
    let token = RuntimeWireSigner::from_secret_bytes(config.fleet_key)?
        .verifier()
        .verify_activation_token(&retained.activation_token)?;
    if capsule.capsule_id != generation
        || capsule.policy_bundle_digest
            != work
                .policy()
                .map_err(|_| RuntimeError::InvalidAuthorization)?
                .generation_digest
        || capsule.previous_capsule_digest != work.predecessor_digest
        || token.occurrence_id != work.occurrence_id.as_deref().unwrap_or(&work.work_id)
        || Some(&token.xds_version_digest) != work.xds_version_digest.as_ref()
        || token.expected_previous_generation_digest != work.predecessor_digest
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    retained.manifest.suspended_for_work = Some(work.work_id.clone());
    Ok(Some(retained))
}

/// One authenticated, committed activation, without taking its live writer.
pub(super) fn read_installed(config: &Config, target: &str) -> RuntimeResult<RetainedTarget> {
    read_installed_from(config, target, Path::new("/runtime/agent"))
}

fn read_installed_from(
    config: &Config,
    target: &str,
    journal_root: &Path,
) -> RuntimeResult<RetainedTarget> {
    let stable = Digest::of(b"OpenPC R1 runtime primary registry v1");
    let fleet = RuntimeWireSigner::from_secret_bytes(config.fleet_key)?;
    let admission = RetainedAdmission { config, target };
    RuntimeAgent::read_canonical_activation_with_disposition(
        &CapsuleTrust {
            target_id: target.into(),
            fleet_id: "openpc-local-runtime-fleet".into(),
            fleet_signer_id: "openpc-local-fleet-signer".into(),
            agent_signer_id: "openpc-local-agent-signer".into(),
            contract_set_manifest_digest: stable.clone(),
            schema_registry_digest: stable.clone(),
            cose_purpose_registry_digest: stable,
            complete_component_set_digest: Digest::of(
                b"OpenPC R1 runtime complete component set v1",
            ),
        },
        &fleet.verifier().public_key_bytes(),
        &RuntimeWireSigner::from_secret_bytes(config.agent_key)?
            .verifier()
            .public_key_bytes(),
        &journal_root.join(target),
        None,
        &admission,
        |capsule,
         artifacts,
         signed_token,
         receipt,
         restrictions,
         allocation,
         disposition,
         lineage| {
            let actual = capsule.digest()?;
            let source = |id: &str, definition: &[u8]| -> RuntimeResult<Vec<u8>> {
                let binding = AuthoritySourceBinding {
                    artifact_id: id.into(),
                    artifact_class: 1,
                    source_media_type: "application/cbor".into(),
                    definition_digest: Digest::of(definition),
                    signer_id: config.worker_id.clone(),
                    maximum_source_bytes: 4 * 1024 * 1024,
                };
                Ok(binding
                    .in_capsule(&fleet.verifier(), capsule, artifacts)?
                    .2
                    .to_vec())
            };
            let source_only = capsule.artifact_components.iter().any(|c| {
                c.component_id == openpc_runtime_agent::indexer_custody::POLICY_ARTIFACT_ID
            });
            Ok(RetainedTarget {
                artifacts: artifacts.clone(),
                manifest: TargetBootstrapManifest {
                    artifact_capacity_bytes: Some(config.artifact_capacity_bytes),
                    data_refresh: lineage.cloned(),
                    version: 1,
                    participant_id: config.participant_id.clone(),
                    privacy_domain_id: config.privacy_domain_id.clone(),
                    target_runtime_id: target.into(),
                    fleet_id: capsule.fleet_id.clone(),
                    fleet_signer_id: capsule.signer_id.clone(),
                    agent_signer_id: "openpc-local-agent-signer".into(),
                    authority_signer_id: config.worker_id.clone(),
                    fleet_runtime_public_key: fleet.verifier().public_key_bytes(),
                    identity_runtime_public_key: config.identity_runtime_public_key.clone(),
                    fact_verify_key: config.fact_verify_key.clone(),
                    fact_verify_key_id: config.fact_verify_key_id.clone(),
                    contract_set_manifest_digest: capsule.contract_set_manifest_digest.clone(),
                    schema_registry_digest: capsule.schema_registry_digest.clone(),
                    cose_purpose_registry_digest: capsule.cose_purpose_registry_digest.clone(),
                    complete_component_set_digest: capsule.complete_component_set_digest.clone(),
                    capsule_id: capsule.capsule_id.clone(),
                    capsule_generation: capsule.generation,
                    capsule_digest: actual,
                    identity_profile_digest: component(capsule, 3010)?.semantic_digest.clone(),
                    mrpc_runtime_profile: if source_only {
                        Vec::new()
                    } else {
                        material(capsule, artifacts, 2014)?.to_vec()
                    },
                    routing_source: if source_only {
                        Vec::new()
                    } else {
                        source(ROUTING_ARTIFACT_ID, ROUTING_DEFINITION)?
                    },
                    certification_source: if source_only {
                        Vec::new()
                    } else {
                        source(CERTIFICATION_ARTIFACT_ID, CERTIFICATION_DEFINITION)?
                    },
                    protected_class_set_digest: protected_class_set_digest(),
                    source_only,
                    emergency_delivery: restrictions.map(|(signed, keys)| {
                        openpc_fleet_controller::runtime_target::TargetEmergencyDelivery {
                            signed_overlay: signed.to_vec(),
                            deny_keys: keys.to_vec(),
                        }
                    }),
                    allocation_delivery: allocation.map(|(signed, keys)| {
                        openpc_fleet_controller::runtime_target::TargetEmergencyDelivery {
                            signed_overlay: signed.to_vec(),
                            deny_keys: keys.to_vec(),
                        }
                    }),
                    suspended_for_work: None,
                    target_disposition: None,
                },
                capsule: capsule.clone(),
                activation_receipt: receipt.to_vec(),
                activation_token: signed_token.to_vec(),
                disposition,
            })
        },
    )
}

pub(super) async fn recover_observation(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
) -> WorkerResult<Option<(Digest, Value, Digest)>> {
    let Some(retained) =
        read(config, work).map_err(|_| "CIGL retained activation proof rejected")?
    else {
        return Ok(None);
    };
    record_verified_activation(
        pool,
        config,
        work,
        &retained.capsule,
        &retained.activation_receipt,
    )
    .await
    .map(Some)
}

pub(super) async fn record_verified_activation(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    capsule: &RuntimeCapsule,
    signed_receipt: &[u8],
) -> WorkerResult<(Digest, Value, Digest)> {
    let actual = capsule
        .digest()
        .map_err(|_| "CIGL retained capsule rejected")?;
    let receipt = RuntimeWireSigner::from_secret_bytes(config.agent_key)
        .map_err(|_| "CIGL retained agent trust rejected")?
        .verifier()
        .verify_receipt(signed_receipt)
        .map_err(|_| "CIGL retained receipt rejected")?;
    if work.participant_id != config.participant_id
        || work.privacy_domain_id != config.privacy_domain_id
        || work.generation_id.as_deref() != Some(&capsule.capsule_id)
        || work.target_id.as_deref() != Some(&capsule.target_runtime_id)
        || capsule.policy_bundle_digest != work.policy()?.generation_digest
        || capsule.previous_capsule_digest != work.predecessor_digest
        || receipt.capsule_digest != actual
        || receipt.target_runtime_id != capsule.target_runtime_id
        || receipt.status != 1
        || receipt.reason_code != "ACTIVE_LOCAL"
        || receipt.signer_id != "openpc-local-agent-signer"
    {
        return Err("CIGL retained result binding rejected".into());
    }
    let mut value =
        serde_json::to_value(receipt).map_err(|_| "CIGL retained receipt encoding rejected")?;
    value["activationReceiptCoseHex"] = Value::String(hex_bytes(signed_receipt));
    value["capsuleGeneration"] = Value::Number(capsule.generation.into());
    let digest = record_runtime_observation(
        pool,
        work,
        config,
        work.execution_attempt_id
            .as_deref()
            .ok_or("CIGL retained execution attempt missing")?,
        &actual,
        &value,
    )
    .await?;
    Ok((actual, value, digest))
}

/// Inspect existing bootstrap custody without restoring or renewing it.
/// Callers still need current same-transaction retirement/source admission.
/// Suspended bootstrap restoration remains blocked until the target has an
/// authenticated disposition delivery and antirollback owner.
pub(super) fn serving_bootstrap_available(
    config: &Config,
    work: &ClaimedWork,
    expected_capsule: &Digest,
) -> WorkerResult<bool> {
    let target = work.target_id.as_deref().ok_or("CIGL target unavailable")?;
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    let public = PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
        .map_err(|_| "CIGL retained bootstrap trust rejected")?
        .verifier()
        .sec1_bytes();
    let previous = read_target_bootstrap(&directory, &public)?;
    existing_serving_bootstrap(&previous, config, work, expected_capsule)
}

// Identity/custody validation only; this never supplies new-use authority.
pub(super) fn existing_serving_bootstrap(
    previous: &TargetBootstrapManifest,
    config: &Config,
    work: &ClaimedWork,
    expected_capsule: &Digest,
) -> WorkerResult<bool> {
    let target = work.target_id.as_deref().ok_or("CIGL target unavailable")?;
    if config.participant_id != work.participant_id
        || config.privacy_domain_id != work.privacy_domain_id
        || previous.participant_id != work.participant_id
        || previous.privacy_domain_id != work.privacy_domain_id
        || previous.target_runtime_id != target
        || previous.authority_signer_id != config.worker_id
    {
        return Err("CIGL retained bootstrap scope rejected".into());
    }
    if previous.suspended_for_work.is_none() && previous.capsule_digest == *expected_capsule {
        return Ok(true);
    }
    if previous.suspended_for_work.as_deref() != Some(&work.work_id)
        || (previous.capsule_digest != *expected_capsule
            && Some(&previous.capsule_digest) != work.predecessor_digest.as_ref())
    {
        return Err("CIGL retained suspension identity rejected".into());
    }
    eprintln!(
        r#"{{"level":"warn","event":"retained_target_restore_blocked","boundary":"bootstrap_disposition_unavailable"}}"#
    );
    Ok(false)
}

/// Transfer exclusive target journal custody for an already leased activation.
/// Suspension only withdraws readiness; the signed activation token still owns
/// the effect, and the ordinary failure/reconciliation owner restores custody.
pub(super) async fn suspend_current(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    source: &openpc_fleet_controller::runtime_artifact_source::RuntimeArtifactSourceWorker,
) -> WorkerResult<Option<TargetBootstrapManifest>> {
    let target = work
        .target_id
        .as_deref()
        .ok_or("target handoff identity missing")?;
    let Some(predecessor) = work.predecessor_digest.as_ref() else {
        return Ok(None);
    };
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "target handoff lease unavailable")?;
    let result: WorkerResult<Option<TargetBootstrapManifest>> = async {
    set_context(&mut tx, config).await?;
    source
        .lock_consumer_scope(&mut tx)
        .await
        .map_err(suspension_source_error)?;
    let changed = sqlx::query("update control.configuration_work set lease_until=greatest(lease_until,clock_timestamp()+interval '300 seconds'),updated_at=clock_timestamp() where configuration_work_id=$1::text::uuid and state='LEASED' and lease_owner=$2 and lease_until>clock_timestamp() and execution_started_at is null and work_kind='RUNTIME_ACTIVATION' and participant_id=$3::text::uuid and privacy_domain_id=$4::text::uuid and runtime_target_id=$5::text::uuid and predecessor_digest=$6")
        .bind(&work.work_id).bind(&config.worker_id).bind(&work.participant_id).bind(&work.privacy_domain_id).bind(target).bind(format!("sha256:{}", predecessor.as_str())).execute(&mut *tx).await
        .map_err(|error| owned_transaction_error_at(error, "target handoff lease rejected"))?.rows_affected();
    if changed != 1 {
        return Err("target handoff lease rejected".into());
    }
    let public = PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
        .map_err(|_| "target handoff trust rejected")?
        .verifier()
        .sec1_bytes();
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    if !directory.join("bootstrap.json").exists() {
        return Ok(None);
    }
    let mut manifest = read_target_bootstrap(&directory, &public)?;
    if manifest.target_runtime_id != target
        || manifest.participant_id != work.participant_id
        || manifest.privacy_domain_id != work.privacy_domain_id
        || manifest.authority_signer_id != config.worker_id
        || manifest.capsule_digest != *predecessor
        || manifest
            .suspended_for_work
            .as_ref()
            .is_some_and(|id| id != &work.work_id)
    {
        return Err("target handoff predecessor rejected".into());
    }
    manifest.suspended_for_work = Some(work.work_id.clone());
    record_bootstrap_source_restriction(&mut tx, source, &manifest, "target-handoff").await?;
    write_target_bootstrap(&directory, manifest.clone(), config.fleet_key)?;
    Ok(Some(manifest))
    }.await;
    match result {
        Ok(Some(manifest)) => {
            tx.commit()
                .await
                .map_err(|_| "target handoff lease commit failed")?;
            Ok(Some(manifest))
        }
        result => {
            tx.rollback()
                .await
                .map_err(|_| "target handoff rollback unavailable")?;
            result
        }
    }
}

// A failed, unstarted CIGL work can leave its expired preparation and signed
// suspension behind. Adopt only its denial, under the original journal writer;
// never clear a suspension or turn historical custody into serving authority.
pub(super) async fn can_reconcile_preparation(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    target: &str,
) -> WorkerResult<bool> {
    let Some((capsule, false)) = preparation::read_preparation(config, target)? else {
        return Ok(false);
    };
    if capsule.previous_capsule_digest != work.predecessor_digest {
        return Ok(false);
    }
    let mut tx = pool.begin().await.map_err(|_| "suspension preflight unavailable")?;
    set_context(&mut tx, config).await?;
    let reconciled = failed_suspension_work(&mut tx, work, None, Some(&capsule.capsule_id), Some(&capsule.policy_bundle_digest)).await.is_ok();
    tx.rollback().await.map_err(|_| "suspension preflight rollback unavailable")?;
    Ok(reconciled)
}

async fn failed_suspension_work(
    tx: &mut Transaction<'_, Postgres>,
    current: &ClaimedWork,
    old_work: Option<&str>,
    old_capsule: Option<&str>,
    old_policy: Option<&Digest>,
) -> WorkerResult<String> {
    let profiled: bool = sqlx::query_scalar("select cigl_profile_selection is not null from control.runtime_configuration_generation where runtime_configuration_generation_id=$1::text::uuid")
        .bind(&current.generation_id).fetch_one(&mut **tx).await
        .map_err(|_| "suspension family unavailable")?;
    if !profiled {
        if let Some(policy) = old_policy
            && policy != &current.policy()?.generation_digest
        {
            return Err("unprofiled suspension policy changed".into());
        }
        return unprofiled::failed_work(tx, current, old_work).await;
    }
    let rows = sqlx::query(r#"select w.configuration_work_id::text
      from control.configuration_work w
      join control.runtime_configuration_generation g on g.participant_id=w.participant_id
       and g.privacy_domain_id=w.privacy_domain_id and g.runtime_configuration_generation_id=w.runtime_configuration_generation_id
      join control.runtime_configuration_generation desired on desired.participant_id=g.participant_id
       and desired.privacy_domain_id=g.privacy_domain_id and desired.runtime_configuration_generation_id=$1::text::uuid
      where (($2::text is not null and w.configuration_work_id=$2::text::uuid)
        or ($3::text is not null and g.runtime_configuration_generation_id=$3::text::uuid))
       and w.participant_id=$4::text::uuid and w.privacy_domain_id=$5::text::uuid
       and w.runtime_target_id=$6::text::uuid and w.resource_id=w.runtime_target_id
       and w.configuration_work_id<>$7::text::uuid and w.work_kind='RUNTIME_ACTIVATION'
       and g.runtime_target_id=w.runtime_target_id and g.state='FAILED' and g.activated_at is null
       -- The successor has its own approved intent. Authenticate the old
       -- selection against its consumed candidate and, when available, the
       -- policy from the old signed capsule rather than the new desired policy.
       and desired.cigl_profile_selection is not null and g.cigl_profile_selection is not null
       and (g.cigl_profile_selection-'policyRenewal')=(desired.cigl_profile_selection-'policyRenewal')
       and g.predecessor_digest=desired.predecessor_digest
       and ($9::text is null or g.policy_generation_digest=$9)
       and desired.runtime_target_id=w.runtime_target_id and desired.state='ACTIVATING'
       and (g.policy_generation_digest=desired.policy_generation_digest or exists (
         select 1 from openpc.runtime_capsule_activation_source(w.runtime_target_id,g.predecessor_digest) source
         join control.configuration_work installed on installed.configuration_work_id=source.original_work_id
          and installed.participant_id=w.participant_id and installed.privacy_domain_id=w.privacy_domain_id
          and installed.runtime_target_id=w.runtime_target_id and installed.state='COMPLETED'
          and installed.policy_generation_digest=desired.policy_generation_digest
       ))
       and w.generation_digest=g.generation_digest and w.predecessor_digest=g.predecessor_digest
       and w.policy_generation_digest=g.policy_generation_digest and w.configuration_digest=$8
       and w.state='FAILED' and ((w.execution_started_at is null and w.execution_attempt_id is null)
        or (w.execution_started_at is not null and w.execution_attempt_id is not null
          and w.result_receipt->'custodyObservation'->>'effect'='NO_EFFECT'
          and w.result_receipt->'custodyObservation'->>'executionAttemptId'=w.execution_attempt_id::text
          and w.result_receipt->'custodyObservation'->>'capsuleId'=g.runtime_configuration_generation_id::text
          and w.result_receipt->'custodyObservation'->>'predecessorCapsuleDigest'=w.predecessor_digest))
       and w.lease_owner is null and w.lease_until is null and w.reconcile_after is null
       and w.completed_at is not null and w.last_error_code is not null and w.result_event_id is not null
       and w.result_receipt=(jsonb_build_object('errorCode',w.last_error_code,
         'resourceId',w.resource_id::text,'terminal',true,'workKind','RUNTIME_ACTIVATION') || CASE
         WHEN w.execution_attempt_id is not null
         THEN jsonb_build_object('custodyObservation',w.result_receipt->'custodyObservation')
         WHEN w.last_error_code='PC-DATA-6007'
          AND w.result_receipt->>'reason'='original_configuration_deselected_before_execution'
         THEN jsonb_build_object('reason','original_configuration_deselected_before_execution')
         ELSE '{}'::jsonb END)
       and w.result_receipt_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(w.result_receipt),'UTF8')),'hex')
       and not exists(select 1 from control.runtime_activation_observation o
         where o.configuration_work_id=w.configuration_work_id or o.runtime_configuration_generation_id=g.runtime_configuration_generation_id)
       and exists(select 1 from control.outbox_event e join control.mutation_evidence a
        on a.participant_id=e.participant_id and a.privacy_domain_id=e.privacy_domain_id
         and a.operation_id=w.operation_id and a.aggregate_id=w.resource_id
         and a.action_intent_id='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
         and a.catalog_operation_id='CFG-OP-ACTIVATE-CIGL-PROFILES'
        join control.mutation_candidate candidate on candidate.participant_id=a.participant_id
         and candidate.privacy_domain_id=a.privacy_domain_id and candidate.consumed_operation_id=a.operation_id
         and candidate.catalog_operation_id=a.catalog_operation_id and candidate.action_intent_id=a.action_intent_id
         and candidate.candidate_digest=a.candidate_digest and candidate.state='CONSUMED'
         and candidate.resource_id=w.runtime_target_id and w.input_digest='sha256:'||encode(candidate.candidate_digest,'hex')
         and openpc.cigl_activation_revision_matches(w.runtime_target_id,
           candidate.candidate_document->>'expectedGenerationDigest',candidate.expected_revision,
           g.predecessor_digest,a.aggregate_version-1)
         and g.generation_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(jsonb_build_object(
           'purpose','openpc.runtime.cigl-profile-selection.v1',
           'baseCapsuleDigest',candidate.candidate_document->>'expectedGenerationDigest',
           'selection',g.cigl_profile_selection)),'UTF8')),'hex')
         and (jsonb_build_object('participantEpoch',candidate.candidate_document->'participantEpoch',
          'profiles',candidate.candidate_document->'profiles') || CASE WHEN candidate.candidate_document ? 'policyRenewal'
           THEN jsonb_build_object('policyRenewal',candidate.candidate_document->'policyRenewal') ELSE '{}'::jsonb END || CASE WHEN candidate.candidate_document ? 'configurationTransition' THEN jsonb_build_object('configurationTransition',candidate.candidate_document->'configurationTransition') ELSE '{}'::jsonb END)=g.cigl_profile_selection
        join control.idempotency_record i on i.participant_id=a.participant_id
         and i.privacy_domain_id=a.privacy_domain_id and i.operation_id=a.operation_id
         and i.input_digest=a.candidate_digest and i.terminal_state='COMMITTED'
         and i.result_payload->>'state'='FAILED' and i.result_payload->>'truthState'='FAILED'
        where e.participant_id=w.participant_id and e.privacy_domain_id=w.privacy_domain_id
         and e.event_id=w.result_event_id and e.aggregate_id=w.resource_id
         and e.aggregate_type='runtime-targets' and e.event_type='runtime-target.activation-failed.v1'
         and e.payload_cbor=convert_to(openpc.signing_canonical_json(w.result_receipt),'UTF8')
         and e.payload_digest=sha256(e.payload_cbor) and e.cose_sign1=a.cose_sign1
         and octet_length(a.cose_sign1)>0 and a.evidence_digest=sha256(a.evidence_cbor))
      for share of w,g nowait"#)
        .bind(&current.generation_id).bind(old_work).bind(old_capsule)
        .bind(&current.participant_id).bind(&current.privacy_domain_id).bind(&current.target_id)
        .bind(&current.work_id).bind(format!("sha256:{}",current.configuration_digest.as_str()))
        .bind(old_policy.map(|policy| format!("sha256:{}", policy.as_str())))
        .fetch_all(&mut **tx).await.map_err(|_| "suspension terminal custody unavailable")?;
    if rows.len() != 1 {
        eprintln!(
            "{}",
            serde_json::json!({"event":"native_failed_suspension_binding_rejected","current_work_id":current.work_id,"original_work_id":old_work,"original_capsule_id":old_capsule,"matched_rows":rows.len(),"serving_authority":false})
        );
        return Err("suspension terminal custody rejected".into());
    }
    rows[0]
        .try_get("configuration_work_id")
        .map_err(|_| "suspension terminal identity rejected".into())
}

async fn suspension_transaction(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    source: &openpc_fleet_controller::runtime_artifact_source::RuntimeArtifactSourceWorker,
) -> WorkerResult<Transaction<'static, Postgres>> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "suspension transaction unavailable")?;
    set_context(&mut tx, config).await?;
    source
        .lock_consumer_scope(&mut tx)
        .await
        .map_err(suspension_source_error)?;
    let acquired:bool=sqlx::query_scalar("select pg_try_advisory_xact_lock(hashtextextended('runtime-target-disposition:'||openpc.current_participant_id()::text||':'||openpc.current_privacy_domain_id()::text||':'||($1::text::uuid)::text,0))")
        .bind(&work.target_id).fetch_one(&mut *tx).await.map_err(|_| "suspension head fence unavailable")?;
    if !acquired {
        return Err(openpc_fleet_controller::target_disposition::TARGET_DISPOSITION_BUSY.into());
    }
    let changed=sqlx::query(r#"update control.configuration_work w
      set lease_until=greatest(lease_until,clock_timestamp()+interval '300 seconds'),updated_at=clock_timestamp()
      from control.runtime_configuration_generation g,control.runtime_target t
      where w.configuration_work_id=$1::text::uuid and w.state='LEASED' and w.lease_owner=$2
       and w.lease_until>clock_timestamp() and w.execution_started_at is null and w.execution_attempt_id is null
       and w.work_kind='RUNTIME_ACTIVATION' and w.participant_id=$3::text::uuid and w.privacy_domain_id=$4::text::uuid
       and w.runtime_target_id=$5::text::uuid and w.predecessor_digest=$6 and w.configuration_digest=$7
       and w.runtime_configuration_generation_id=$8::text::uuid and w.generation_digest=$9
       and w.policy_generation_digest=$10 and g.runtime_configuration_generation_id=w.runtime_configuration_generation_id
       and g.participant_id=w.participant_id and g.privacy_domain_id=w.privacy_domain_id
       and g.runtime_target_id=w.runtime_target_id and g.state='ACTIVATING'
       and g.generation_digest=w.generation_digest and g.predecessor_digest=w.predecessor_digest
       and g.policy_generation_digest=w.policy_generation_digest and g.activated_at is null
       and t.participant_id=w.participant_id and t.privacy_domain_id=w.privacy_domain_id
       and t.runtime_target_id=w.runtime_target_id and t.active_generation_digest=w.predecessor_digest
       and t.desired_generation_digest=w.generation_digest and t.state='STAGING'
       and not exists(select 1 from control.runtime_activation_observation o where o.configuration_work_id=w.configuration_work_id)"#)
        .bind(&work.work_id).bind(&config.worker_id).bind(&work.participant_id).bind(&work.privacy_domain_id)
        .bind(&work.target_id).bind(work.predecessor_digest.as_ref().map(|v|format!("sha256:{}",v.as_str())))
        .bind(format!("sha256:{}",work.configuration_digest.as_str())).bind(&work.generation_id)
        .bind(work.generation_digest.as_ref().map(|v|format!("sha256:{}",v.as_str())))
        .bind(format!("sha256:{}",work.policy()?.generation_digest.as_str()))
        .execute(&mut *tx).await.map_err(|_| "suspension current lease unavailable")?.rows_affected();
    if changed != 1 {
        return Err("suspension current lease rejected".into());
    }
    Ok(tx)
}

/// Called only from the existing unacknowledged-withdrawal loop, before the
/// execution/profile fences. Every network operation is outside DB locks.
pub(super) async fn adopt_expired_suspension(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    plane: &RuntimePlane,
) -> WorkerResult<()> {
    use openpc_fleet_controller::runtime_target::disposition::establish_target_disposition;
    use pc_runtime_types::target_disposition::{
        TARGET_DISPOSITION_DELIVERY_PURPOSE, TargetDispositionAction, TargetDispositionCause,
        TargetDispositionInstalledState, TargetDispositionVerifier,
    };
    let target = work
        .target_id
        .as_deref()
        .ok_or("suspension target missing")?;
    let predecessor = work
        .predecessor_digest
        .as_ref()
        .ok_or("suspension predecessor missing")?;
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    let public = PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
        .map_err(|_| "suspension signer rejected")?
        .verifier()
        .sec1_bytes();
    let original = read_target_bootstrap(&directory, &public)?;
    let Some(previous) = original.suspended_for_work.as_deref() else {
        return Ok(());
    };
    if previous == work.work_id {
        return Ok(());
    }
    if original.target_runtime_id != target
        || original.participant_id != work.participant_id
        || original.privacy_domain_id != work.privacy_domain_id
        || original.authority_signer_id != config.worker_id
        || original.capsule_digest != *predecessor
    {
        return Err("suspension predecessor rejected".into());
    }
    let original_binding = original
        .target_disposition
        .as_ref()
        .ok_or("suspension original binding missing")?;
    let mut tx = suspension_transaction(pool, config, work, &plane.source_custody).await?;
    failed_suspension_work(&mut tx, work, Some(previous), None, None).await?;
    tx.commit()
        .await
        .map_err(|_| "suspension preflight commit unavailable")?;
    let stable = Digest::of(b"OpenPC R1 runtime primary registry v1");
    let fleet = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "suspension trust rejected")?;
    let agent = RuntimeAgent::try_open_canonical_with_receipt_capacity(
        CapsuleTrust {
            target_id: target.into(),
            fleet_id: "openpc-local-runtime-fleet".into(),
            fleet_signer_id: "openpc-local-fleet-signer".into(),
            agent_signer_id: "openpc-local-agent-signer".into(),
            contract_set_manifest_digest: stable.clone(),
            schema_registry_digest: stable.clone(),
            cose_purpose_registry_digest: stable,
            complete_component_set_digest: Digest::of(
                b"OpenPC R1 runtime complete component set v1",
            ),
        },
        &fleet.verifier().public_key_bytes(),
        config.agent_key,
        openpc_fleet_controller::runtime_receipts::deployment_receipt_capacity()?,
        config.artifact_capacity_bytes,
        &Path::new("/runtime/agent").join(target),
        Arc::new(OwnedRetainedAdmission {
            config: config.clone(),
            target: target.into(),
        }),
    )
    .map_err(|error| {
        eprintln!("{}", serde_json::json!({"event":"suspension_native_admission_rejected",
            "stage":"OPEN_RETAINED_JOURNAL","workId":work.work_id,"targetId":target,"pcCode":error.pc_code()}));
        "suspension journal rejected"
    })?
    .ok_or_else(|| {
        eprintln!(r#"{{"event":"runtime_activation_deferred","boundary":"suspension_journal_writer","reason":"busy"}}"#);
        RUNTIME_ARTIFACT_BUSY
    })?;
    let proof = agent
        .preparation_custody_for_reconciliation(predecessor)
        .map_err(|_| "suspension preparation rejected")?
        .ok_or_else(|| {
            eprintln!(r#"{{"event":"runtime_activation_deferred","boundary":"suspension_preparation","reason":"original_proof_unavailable"}}"#);
            TARGET_DISPOSITION_PENDING
        })?;
    // This may name an older work than the last suspension after a crash
    // between a previous rebind and its prepare. Never relabel the preparation.
    let mut tx = suspension_transaction(pool, config, work, &plane.source_custody).await?;
    let profiled: bool = sqlx::query_scalar("select cigl_profile_selection is not null from control.runtime_configuration_generation where runtime_configuration_generation_id=$1::text::uuid")
        .bind(&work.generation_id).fetch_one(&mut *tx).await.map_err(|_| "suspension family unavailable")?;
    failed_suspension_work(
        &mut tx,
        work,
        if profiled { None } else { Some(previous) },
        Some(&proof.capsule().capsule_id),
        Some(&proof.capsule().policy_bundle_digest),
    )
    .await?;
    tx.commit()
        .await
        .map_err(|_| "suspension preparation commit unavailable")?;
    let disposition = plane
        .disposition
        .as_ref()
        .ok_or("suspension disposition installation missing")?;
    let peer = plane.target_identity(target)?;
    // A refresh capsule has no configuration_work row of its own. Resolve
    // the original policy activation through authenticated native ancestry.
    let retained =
        read_installed(config, target).map_err(|_| "suspension retained ancestry rejected")?;
    if retained
        .capsule
        .digest()
        .map_err(|_| "suspension ancestor digest rejected")?
        != *predecessor
    {
        return Err("suspension ancestor changed".into());
    }
    let source_capsule = match &retained.manifest.data_refresh {
        Some(lineage) => {
            lineage
                .verify_historical_base(&fleet.verifier(), &retained.capsule)
                .map_err(|_| "suspension policy ancestry rejected")?
                .0
        }
        None => retained.capsule.clone(),
    };
    let binding = disposition
        .bootstrap_for_activation(&peer, &source_capsule)
        .await?;
    if binding.source != original_binding.source
        || binding.target.participant_id != original_binding.target.participant_id
        || binding.target.privacy_domain_id != original_binding.target.privacy_domain_id
        || binding.target.target_id != original_binding.target.target_id
        || binding.target.principal_id != original_binding.target.principal_id
        || binding.target.principal_epoch != original_binding.target.principal_epoch
    {
        return Err("suspension original source rejected".into());
    }
    let mut manifest = original.clone();
    manifest.target_disposition = Some(binding.clone());
    if establish_target_disposition(&agent, &manifest)
        .await
        .map_err(|_| "suspension native withdrawal unavailable")?
        != TargetDispositionAction::Withdraw
    {
        return Err("suspension native withdrawal rejected".into());
    }
    let fresh = agent
        .preparation_custody_for_reconciliation(predecessor)
        .map_err(|_| "suspension retained preparation rejected")?
        .ok_or("suspension retained preparation missing")?;
    if fresh.signed_capsule() != proof.signed_capsule()
        || fresh.predecessor_receipt() != proof.predecessor_receipt()
    {
        return Err("suspension native custody changed".into());
    }
    let native = fresh
        .retained_disposition()
        .ok_or("suspension native denial missing")?;
    let control =
        PurposeSigner::from_secret_bytes(TARGET_DISPOSITION_DELIVERY_PURPOSE, config.fleet_key)
            .map_err(|_| "suspension delivery trust rejected")?
            .verifier()
            .sec1_bytes();
    let verifier = TargetDispositionVerifier::from_host_keys(
        binding.target.clone(),
        &control,
        &plane.agent_public_key,
    )
    .map_err(|_| "suspension acknowledgement trust rejected")?;
    let delivered = verifier
        .verify_delivery(native.signed_delivery(), &binding.source)
        .map_err(|_| "suspension delivery rejected")?;
    let ack = verifier
        .verify_acknowledgement(native.signed_acknowledgement(), &delivered)
        .map_err(|_| "suspension acknowledgement rejected")?;
    if delivered.claims().action != TargetDispositionAction::Withdraw
        || delivered.claims().cause
            != (TargetDispositionCause::Activation {
                work_id: work.work_id.clone(),
                operation_id: work.operation_id.clone(),
                execution_attempt_id: None,
            })
        || ack.claims().installed_state != TargetDispositionInstalledState::NewUseDenied
        || ack.claims().journal_sequence != native.journal_sequence()
        || delivered.claims().revision != native.observed_revision()
        || delivered.claims().committed_admission_digest != *native.observed_admission_digest()
        || native.source() != &binding.source
    {
        return Err("suspension current native denial rejected".into());
    }
    let mut tx = suspension_transaction(pool, config, work, &plane.source_custody).await?;
    failed_suspension_work(&mut tx, work, Some(previous), None, None).await?;
    let profiled: bool = sqlx::query_scalar("select cigl_profile_selection is not null from control.runtime_configuration_generation where runtime_configuration_generation_id=$1::text::uuid")
        .bind(&work.generation_id).fetch_one(&mut *tx).await.map_err(|_| "suspension family unavailable")?;
    failed_suspension_work(
        &mut tx,
        work,
        if profiled { None } else { Some(previous) },
        Some(&proof.capsule().capsule_id),
        Some(&proof.capsule().policy_bundle_digest),
    )
    .await?;
    // Pin the actual credential/principal/participant through the signed write.
    let identity=sqlx::query("select credential_id::text,credential_epoch,principal_epoch from openpc.lock_runtime_discovery_authority($1::text::uuid,$2)")
        .bind(target).bind(format!("sha256:{}",peer.certificate_fingerprint.as_str()))
        .fetch_one(&mut *tx).await.map_err(|_| "suspension current identity unavailable")?;
    if identity
        .try_get::<String, _>("credential_id")
        .map_err(|_| "suspension credential rejected")?
        != binding.target.credential_id
        || u64::try_from(
            identity
                .try_get::<i64, _>("credential_epoch")
                .map_err(|_| "suspension credential epoch rejected")?,
        )
        .ok()
            != Some(binding.target.credential_epoch)
        || u64::try_from(
            identity
                .try_get::<i64, _>("principal_epoch")
                .map_err(|_| "suspension principal epoch rejected")?,
        )
        .ok()
            != Some(binding.target.principal_epoch)
    {
        return Err("suspension identity changed".into());
    }
    let head=sqlx::query(r#"select a.revision::text,a.admission_digest,a.binding,a.activation_proof,a.restoration_proof,
      d.signed_delivery,k.signed_acknowledgement from control.runtime_target_disposition_admission a
      join control.runtime_target_disposition_delivery d on d.participant_id=a.participant_id
       and d.privacy_domain_id=a.privacy_domain_id and d.runtime_target_id=a.runtime_target_id and d.revision=a.revision
      join control.runtime_target_disposition_acknowledgement k on k.participant_id=d.participant_id
       and k.privacy_domain_id=d.privacy_domain_id and k.runtime_target_id=d.runtime_target_id and k.delivery_digest=d.delivery_digest
      where a.participant_id=$1::text::uuid and a.privacy_domain_id=$2::text::uuid and a.runtime_target_id=$3::text::uuid
       and a.revision=(select max(h.revision) from control.runtime_target_disposition_admission h
        where h.participant_id=a.participant_id and h.privacy_domain_id=a.privacy_domain_id and h.runtime_target_id=a.runtime_target_id)
      "#)
        .bind(&work.participant_id).bind(&work.privacy_domain_id).bind(target).fetch_one(&mut *tx).await
        .map_err(|_| "suspension current head unavailable")?;
    let revision = head
        .try_get::<String, _>("revision")
        .map_err(|_| "suspension head revision rejected")?;
    if revision != delivered.claims().revision.to_string()
        || head
            .try_get::<String, _>("admission_digest")
            .map_err(|_| "suspension head digest rejected")?
            != format!("sha256:{}", native.observed_admission_digest().as_str())
        || head
            .try_get::<Vec<u8>, _>("signed_delivery")
            .map_err(|_| "suspension head delivery rejected")?
            != native.signed_delivery()
        || head
            .try_get::<Vec<u8>, _>("signed_acknowledgement")
            .map_err(|_| "suspension head ACK rejected")?
            != native.signed_acknowledgement()
        || head
            .try_get::<Option<Value>, _>("activation_proof")
            .map_err(|_| "suspension head activation rejected")?
            .is_some()
        || head
            .try_get::<Option<Value>, _>("restoration_proof")
            .map_err(|_| "suspension head restoration rejected")?
            .is_some()
    {
        return Err("suspension head changed".into());
    }
    let mut stored: Value = head
        .try_get("binding")
        .map_err(|_| "suspension head binding rejected")?;
    stored
        .as_object_mut()
        .ok_or("suspension head binding rejected")?
        .insert(
            "committed_admission_digest".into(),
            serde_json::to_value(&delivered.claims().committed_admission_digest)
                .map_err(|_| "suspension head encoding rejected")?,
        );
    if serde_json::from_value::<pc_runtime_types::target_disposition::TargetDispositionDelivery>(
        stored,
    )
    .map_err(|_| "suspension head claims rejected")?
        != *delivered.claims()
        || read_target_bootstrap(&directory, &public)? != original
    {
        return Err("suspension signed custody changed".into());
    }
    suspension_history(
        &mut tx,
        work,
        previous,
        &binding,
        delivered.claims().revision,
    )
    .await?;
    agent.retire_reconciled_preparation(&fresh, delivered.claims().revision)
        .map_err(|_| "suspension preparation retirement rejected")?;
    manifest.suspended_for_work = Some(work.work_id.clone());
    record_bootstrap_source_restriction(
        &mut tx,
        &plane.source_custody,
        &manifest,
        "target-handoff",
    )
    .await?;
    write_target_bootstrap(&directory, manifest, config.fleet_key)?;
    tx.commit()
        .await
        .map_err(|_| "suspension handoff commit unavailable")?;
    // Exclusive native custody drops only after the durable signed rebind.
    drop(agent);
    Ok(())
}

async fn suspension_history(
    tx: &mut Transaction<'_, Postgres>,
    work: &ClaimedWork,
    previous: &str,
    binding: &openpc_fleet_controller::runtime_target::TargetDispositionBootstrap,
    revision: u64,
) -> WorkerResult<()> {
    use pc_runtime_types::target_disposition::{TargetDispositionCause, TargetDispositionIdentity};
    let rows=sqlx::query(r#"select a.revision::text,a.binding,a.activation_proof,a.restoration_proof,
      exists(select 1 from control.configuration_work w where w.participant_id=a.participant_id
       and w.privacy_domain_id=a.privacy_domain_id and w.runtime_target_id=a.runtime_target_id
       and w.configuration_work_id::text=a.binding->'cause'->>'work_id'
       and w.operation_id::text=a.binding->'cause'->>'operation_id') as cause_matches
      from control.runtime_target_disposition_admission a
      where a.participant_id=$1::text::uuid and a.privacy_domain_id=$2::text::uuid
       and a.runtime_target_id=$3::text::uuid and a.revision>=(select min(first.revision)
        from control.runtime_target_disposition_admission first where first.participant_id=a.participant_id
         and first.privacy_domain_id=a.privacy_domain_id and first.runtime_target_id=a.runtime_target_id
         and first.binding->'cause'->>'work_id'=$4)
      order by a.revision"#)
        .bind(&work.participant_id).bind(&work.privacy_domain_id).bind(&work.target_id).bind(previous)
        .fetch_all(&mut **tx).await.map_err(|_| "suspension history unavailable")?;
    if rows.is_empty() {
        return Err("suspension history missing".into());
    }
    let mut expected = None;
    let mut last = None;
    for row in rows {
        let observed: u64 = row
            .try_get::<String, _>("revision")
            .map_err(|_| "suspension history revision rejected")?
            .parse()
            .map_err(|_| "suspension history revision rejected")?;
        if expected.is_some_and(|wanted| wanted != observed) {
            return Err("suspension history gap".into());
        }
        expected = observed.checked_add(1);
        last = Some(observed);
        let value: Value = row
            .try_get("binding")
            .map_err(|_| "suspension history binding rejected")?;
        let identity: TargetDispositionIdentity = serde_json::from_value(
            value
                .get("target")
                .cloned()
                .ok_or("suspension history target missing")?,
        )
        .map_err(|_| "suspension history target rejected")?;
        let cause: TargetDispositionCause = serde_json::from_value(
            value
                .get("cause")
                .cloned()
                .ok_or("suspension history cause missing")?,
        )
        .map_err(|_| "suspension history cause rejected")?;
        if value.get("action").and_then(Value::as_str) != Some("Withdraw")
            || value.get("source")
                != Some(
                    &serde_json::to_value(&binding.source)
                        .map_err(|_| "suspension history source rejected")?,
                )
            || identity.participant_id != binding.target.participant_id
            || identity.privacy_domain_id != binding.target.privacy_domain_id
            || identity.target_id != binding.target.target_id
            || identity.principal_id != binding.target.principal_id
            || identity.principal_epoch != binding.target.principal_epoch
            || row
                .try_get::<Option<Value>, _>("activation_proof")
                .map_err(|_| "suspension historical activation rejected")?
                .is_some()
            || row
                .try_get::<Option<Value>, _>("restoration_proof")
                .map_err(|_| "suspension historical restoration rejected")?
                .is_some()
            || !row
                .try_get::<bool, _>("cause_matches")
                .map_err(|_| "suspension historical cause rejected")?
        {
            return Err("suspension history changed source or effect".into());
        }
        let TargetDispositionCause::Activation {
            work_id,
            operation_id,
            execution_attempt_id: None,
        } = cause
        else {
            return Err("suspension history attempted effect".into());
        };
        if work_id == work.work_id {
            if operation_id != work.operation_id || observed != revision {
                return Err("suspension current cause rejected".into());
            }
        } else {
            failed_suspension_work(tx, work, Some(&work_id), None, None).await?;
        }
    }
    if last != Some(revision) {
        return Err("suspension history head changed".into());
    }
    Ok(())
}

/// ACK arrival cannot skip the still-suspended local custody boundary. The
/// real publication result is returned only after adoption under its original
/// deadline; a pending/denied adoption never becomes an affirmative ACK.
pub(super) async fn finish_withdrawal_handoff(
    acknowledged: bool,
    deadline: tokio::time::Instant,
    adoption: impl std::future::Future<Output = WorkerResult<()>>,
) -> WorkerResult<bool> {
    if tokio::time::Instant::now() >= deadline {
        return Err(TARGET_DISPOSITION_PENDING.into());
    }
    tokio::time::timeout_at(deadline, adoption)
        .await
        .map_err(|_| TARGET_DISPOSITION_PENDING.to_owned())??;
    // Tokio polls a ready inner future before its timer. A completed native
    // denial remains historical custody if the original deadline has elapsed.
    if tokio::time::Instant::now() >= deadline {
        return Err(TARGET_DISPOSITION_PENDING.into());
    }
    Ok(acknowledged)
}

fn suspension_source_error(
    error: openpc_fleet_controller::runtime_artifact_source::SourceCustodyError,
) -> String {
    use openpc_fleet_controller::runtime_artifact_source::SourceCustodyError;
    let (class, result) = match error {
        SourceCustodyError::Busy => ("busy", RUNTIME_ARTIFACT_BUSY),
        SourceCustodyError::ProtectedScopeLogin => (
            "protected_scope_login",
            "suspension source fence unavailable",
        ),
        SourceCustodyError::PredecessorRollback => (
            "predecessor_rollback",
            "suspension source fence unavailable",
        ),
        SourceCustodyError::Runtime(_) => {
            ("runtime_custody", "suspension source fence unavailable")
        }
    };
    eprintln!(
        "{}",
        serde_json::json!({"boundary":"suspension_source_fence","class":class})
    );
    result.into()
}

#[cfg(test)]
mod suspension_handoff_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn already_acknowledged_withdrawal_still_adopts_local_custody() {
        for acknowledged in [true, false] {
            let calls = AtomicUsize::new(0);
            let adopted = finish_withdrawal_handoff(
                acknowledged,
                tokio::time::Instant::now() + Duration::from_secs(1),
                async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            )
            .await
            .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(adopted, acknowledged);
        }
    }
    #[tokio::test]
    async fn acknowledged_withdrawal_cannot_hide_denied_or_expired_adoption() {
        for acknowledged in [true, false] {
            assert_eq!(
                finish_withdrawal_handoff(
                    acknowledged,
                    tokio::time::Instant::now() + Duration::from_secs(1),
                    async { Err("foreign original suspension".into()) }
                )
                .await,
                Err("foreign original suspension".into())
            );
            assert_eq!(
                finish_withdrawal_handoff(
                    acknowledged,
                    tokio::time::Instant::now(),
                    std::future::pending()
                )
                .await,
                Err(TARGET_DISPOSITION_PENDING.into())
            );
        }
    }
    #[tokio::test]
    async fn expired_deadline_never_polls_ready_adoption_for_either_ack_state() {
        for acknowledged in [true, false] {
            let calls = AtomicUsize::new(0);
            let result =
                finish_withdrawal_handoff(acknowledged, tokio::time::Instant::now(), async {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
                .await;
            assert_eq!(result, Err(TARGET_DISPOSITION_PENDING.into()));
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
    }
    #[tokio::test]
    async fn adoption_ready_at_original_deadline_cannot_return_acknowledged() {
        for acknowledged in [true, false] {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(25);
            // Use the original timer boundary, not a delayed unrelated action.
            let result = finish_withdrawal_handoff(acknowledged, deadline, async {
                tokio::time::sleep_until(deadline).await;
                Ok(())
            })
            .await;
            assert_eq!(result, Err(TARGET_DISPOSITION_PENDING.into()));
        }
    }

    #[test]
    fn only_typed_source_contention_reaches_existing_retry_handler() {
        use openpc_fleet_controller::runtime_artifact_source::SourceCustodyError;
        assert_eq!(
            suspension_source_error(SourceCustodyError::Busy),
            RUNTIME_ARTIFACT_BUSY
        );
        for error in [
            SourceCustodyError::ProtectedScopeLogin,
            SourceCustodyError::PredecessorRollback,
            SourceCustodyError::Runtime(RuntimeError::InvalidAuthorization),
        ] {
            let result = suspension_source_error(error);
            assert_eq!(result, "suspension source fence unavailable");
            assert_ne!(result, RUNTIME_ARTIFACT_BUSY);
        }
    }
}
