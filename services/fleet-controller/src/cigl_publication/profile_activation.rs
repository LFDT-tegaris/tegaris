//! Composition of an exact approved queued selection. This prepares signed
//! installation inputs; the existing target activation/ACK owner produces effect.
use super::{
    profile_publication::{
        ProfilePublicationRequest, VerifiedProfilePublication, prepare_queued_publication,
    },
    reviewed_profile::InstalledAnalysisSources,
};
use pc_policy_core::{
    cigl::profile::ValidatedMethodProfile,
    contract_policy::CompiledContractPolicyBundle,
    invocation::{
        ActiveInvocationScope, ConfigurationArtifactKind, ConfigurationArtifactV1,
        ValidatedInvocationPolicy, active_invocation_scope_workload,
        decode_active_invocation_configuration, decode_active_invocation_policy_generation,
        encode_active_invocation_configuration, encode_active_invocation_policy_generation,
    },
};
use pc_runtime_types::{Digest, RuntimeError, RuntimeResult};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Selection {
    pub(super) participant_epoch: String,
    pub(super) profiles: Vec<SelectedProfile>,
    #[serde(default)]
    pub(super) policy_renewal: Option<PolicyRenewal>,
    #[serde(default)]
    pub(super) configuration_transition: Option<ConfigurationTransition>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ConfigurationTransition {
    expected_configuration_digest: String,
    configuration_input_id: String,
    configuration_digest: String,
    #[serde(default)]
    write_budget_provider_id: Option<String>,
    #[serde(default)]
    read_block_authority: Option<openpc_multi_rpc::read_block_authority::ReadBlockAuthority>,
}

/// Native-only admission, not serving authority. The short transaction performs
/// the existing lifecycle/materialization checks and releases their exclusive
/// scope before the separate routing/STARTED owners commit. The long profile
/// transaction still locks immutable source rows, grants and the target; the
/// STARTED owner independently repeats current new-use admission before effect.
#[derive(Clone, Debug, PartialEq)]
struct ConfigurationTransitionPin {
    participant: String,
    privacy: String,
    work_id: String,
    generation_digest: String,
    predecessor_digest: String,
    configuration_digest: String,
    selection: Value,
}
pub struct VerifiedConfigurationTransition {
    pin: ConfigurationTransitionPin,
    provider: ConfigurationArtifactV1,
}

/// BUSY is neither an absent selection nor successful source admission. The
/// native owner retains its original work and lease; no effect may start.
pub enum ConfigurationTransitionObservation {
    NotSelected,
    SourceBusy,
    Admitted(Box<VerifiedConfigurationTransition>),
}
impl ConfigurationTransitionObservation {
    pub fn into_admission(self) -> Result<Option<VerifiedConfigurationTransition>, &'static str> {
        match self {
            Self::NotSelected => Ok(None),
            Self::SourceBusy => Err(crate::runtime_configuration_input::RUNTIME_ARTIFACT_BUSY),
            Self::Admitted(admission) => Ok(Some(*admission)),
        }
    }
}
impl ConfigurationTransitionPin {
    fn require_same(&self, current: &Self) -> RuntimeResult<()> {
        if self != current {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }
}

fn transition_database_error(stage: &str, error: sqlx::Error) -> RuntimeError {
    eprintln!(
        "{}",
        serde_json::json!({"event":"native_configuration_transition_rejected",
        "stage":stage,"sqlstate":error.as_database_error().and_then(|error|error.code()).as_deref()})
    );
    RuntimeError::RuntimeUnavailable
}

pub async fn observe_configuration_transition(
    pool: &PgPool,
    participant: &str,
    privacy: &str,
    worker: &str,
    work_id: &str,
) -> RuntimeResult<ConfigurationTransitionObservation> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
    sqlx::query("select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),'ACT-CIGL_ANALYSES_READ_RESOURCE-V1',false)")
        .bind(participant).bind(privacy).execute(&mut *tx).await.map_err(|_|RuntimeError::InvalidAuthorization)?;
    let row = sqlx::query(r#"select g.cigl_profile_selection,g.generation_digest,g.predecessor_digest,
        w.configuration_digest,g.provider_profile_id::text provider_id,
        case when g.cigl_profile_selection ? 'configurationTransition'
          then openpc.cigl_configuration_transition_current(g,w.configuration_digest) else null end allowed
      from control.configuration_work w join control.runtime_configuration_generation g
        on g.runtime_configuration_generation_id=w.runtime_configuration_generation_id
         and g.participant_id=w.participant_id and g.privacy_domain_id=w.privacy_domain_id
      where w.configuration_work_id=$1::text::uuid and w.participant_id=$2::text::uuid
        and w.privacy_domain_id=$3::text::uuid and w.state='LEASED' and w.lease_owner=$4
        and w.lease_until>clock_timestamp() and w.work_kind='RUNTIME_ACTIVATION'
        and w.execution_started_at is null and w.execution_attempt_id is null
        and g.state='ACTIVATING' and g.runtime_target_id=w.runtime_target_id
        and g.generation_digest=w.generation_digest and g.predecessor_digest=w.predecessor_digest
        and g.policy_generation_digest=w.policy_generation_digest"#)
        .bind(work_id).bind(participant).bind(privacy).bind(worker)
        .fetch_optional(&mut *tx).await;
    let row = match row {
        Ok(row) => row,
        Err(error) => {
            let code = error.as_database_error().and_then(|error| error.code());
            eprintln!(
                "{}",
                serde_json::json!({"event":"native_configuration_transition_rejected",
                "stage":"short_current_admission","sqlstate":code.as_deref()})
            );
            let busy = crate::runtime_configuration_input::runtime_artifact_database_error(error)
                == crate::runtime_configuration_input::RUNTIME_ARTIFACT_BUSY;
            tx.rollback()
                .await
                .map_err(|_| RuntimeError::RuntimeUnavailable)?;
            return if busy {
                Ok(ConfigurationTransitionObservation::SourceBusy)
            } else {
                Err(RuntimeError::RuntimeUnavailable)
            };
        }
    };
    let Some(row) = row else {
        tx.rollback()
            .await
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        return Ok(ConfigurationTransitionObservation::NotSelected);
    };
    let Some(selection) = row
        .try_get::<Option<Value>, _>("cigl_profile_selection")
        .map_err(|_| RuntimeError::InvalidInput)?
    else {
        tx.rollback()
            .await
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        return Ok(ConfigurationTransitionObservation::NotSelected);
    };
    let parsed: Selection =
        serde_json::from_value(selection.clone()).map_err(|_| RuntimeError::InvalidInput)?;
    let Some(transition) = parsed.configuration_transition else {
        tx.rollback()
            .await
            .map_err(|_| RuntimeError::RuntimeUnavailable)?;
        return Ok(ConfigurationTransitionObservation::NotSelected);
    };
    if row
        .try_get::<Option<bool>, _>("allowed")
        .map_err(|_| RuntimeError::InvalidInput)?
        != Some(true)
    {
        eprintln!(
            r#"{{"event":"native_configuration_transition_rejected","stage":"short_current_admission","reason":"source_not_current"}}"#
        );
        return Err(RuntimeError::InvalidAuthorization);
    }
    let provider = validate_configuration_transition(
        &mut tx,
        participant,
        privacy,
        &transition,
        &row.try_get::<String, _>("provider_id")
            .map_err(|_| RuntimeError::InvalidInput)?,
        parsed.policy_renewal.is_some(),
    )
    .await?;
    let admitted = VerifiedConfigurationTransition {
        pin: ConfigurationTransitionPin {
            participant: participant.into(),
            privacy: privacy.into(),
            work_id: work_id.into(),
            generation_digest: row
                .try_get("generation_digest")
                .map_err(|_| RuntimeError::InvalidInput)?,
            predecessor_digest: row
                .try_get("predecessor_digest")
                .map_err(|_| RuntimeError::InvalidInput)?,
            configuration_digest: row
                .try_get("configuration_digest")
                .map_err(|_| RuntimeError::InvalidInput)?,
            selection,
        },
        provider,
    };
    tx.commit()
        .await
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
    Ok(ConfigurationTransitionObservation::Admitted(Box::new(
        admitted,
    )))
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PolicyRenewal {
    activation_occurrence_ref: String,
    expected_revision: String,
    policy_generation_digest: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct SelectedProfile {
    pub(super) profile_id: String,
    pub(super) profile_revision: String,
    pub(super) profile_digest: String,
    pub(super) compilation_artifact_digest: String,
    pub(super) grant_sources_digest: String,
}

fn digest(value: &str) -> RuntimeResult<Digest> {
    Digest::parse(
        value
            .strip_prefix("sha256:")
            .ok_or(RuntimeError::InvalidDigest)?,
    )
}

fn base_policy_digest(policy: &ValidatedInvocationPolicy) -> RuntimeResult<Digest> {
    comparable_policy_digest(policy, false)
}

fn comparable_policy_digest(
    policy: &ValidatedInvocationPolicy,
    renewal: bool,
) -> RuntimeResult<Digest> {
    pc_policy_core::cigl::policy_renewal::comparable_policy_digest(policy, renewal)
}

/// Constructed only from the scoped approved work and its current signed
/// predecessor. Callers retain the source transaction through publication.
#[derive(Clone)]
pub struct VerifiedProfileActivation {
    work_id: String,
    generation_digest: Digest,
    predecessor_digest: Digest,
    policy_generation_digest: Digest,
    participant_id: String,
    privacy_domain_id: String,
    workload_id: String,
    profiles: Vec<VerifiedProfilePublication>,
    base_policies: BTreeMap<String, Digest>,
    policy_renewal: bool,
    withdrawn_read_method: Option<String>,
    configuration_transition_provider: Option<ConfigurationArtifactV1>,
}
impl VerifiedProfileActivation {
    pub fn require_profile_artifacts(
        &self,
        configuration: &pc_policy_core::invocation::ActiveInvocationConfigurationV1,
    ) -> RuntimeResult<()> {
        if let Some(expected) = &self.configuration_transition_provider {
            let selected: Vec<_> = configuration
                .resource_artifacts
                .iter()
                .filter(|artifact| {
                    artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile
                        && artifact.artifact_id == expected.artifact_id
                })
                .collect();
            if selected.as_slice() != [expected] {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        let supplied: Vec<_> = configuration
            .resource_artifacts
            .iter()
            .filter(|artifact| artifact.artifact_kind == ConfigurationArtifactKind::CiglProfile)
            .collect();
        if supplied.len() != self.profiles.len() {
            return Err(RuntimeError::GenerationMismatch);
        }
        for (artifact, profile) in supplied.into_iter().zip(&self.profiles) {
            let bytes = profile.configured().to_cbor()?;
            if artifact.artifact_id != profile.configured().definition.profile_id
                || artifact.artifact_digest != Digest::of(&bytes)
                || artifact.payload_cbor != bytes
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        Ok(())
    }

    pub fn require_work(
        &self,
        work_id: &str,
        generation: &Digest,
        predecessor: &Digest,
    ) -> RuntimeResult<()> {
        if self.work_id != work_id
            || &self.generation_digest != generation
            || &self.predecessor_digest != predecessor
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(())
    }

    /// Add reviewed graph bindings without modifying base policy versions or
    /// any shared grant. Input bytes remain caller-owned until every check passes.
    pub fn bind_invocation(
        &self,
        mut bundle: CompiledContractPolicyBundle,
    ) -> RuntimeResult<CompiledContractPolicyBundle> {
        let mut configuration = decode_active_invocation_configuration(
            &bundle.configuration_cbor,
            &bundle.configuration_digest,
        )?;
        let mut generation =
            decode_active_invocation_policy_generation(&bundle.policy_cbor, &bundle.policy_digest)?;
        if let Some(method) = &self.withdrawn_read_method
            && (generation
                .assets
                .iter()
                .any(|asset| &asset.asset_id == method)
                || configuration
                    .assets
                    .iter()
                    .any(|asset| &asset.asset_id == method))
        {
            return Err(RuntimeError::GenerationMismatch);
        }
        if configuration
            .resource_artifacts
            .iter()
            .any(|artifact| artifact.artifact_kind == ConfigurationArtifactKind::CiglProfile)
        {
            return Err(RuntimeError::InvalidAuthorization);
        }
        let scope = ActiveInvocationScope {
            tenant_id: &self.participant_id,
            privacy_domain_id: &self.privacy_domain_id,
            workload_id: &self.workload_id,
            policy_generation_digest: &self.policy_generation_digest,
        };
        let policies = ValidatedInvocationPolicy::load_active(
            &bundle.configuration_cbor,
            &bundle.configuration_digest,
            &bundle.policy_cbor,
            &bundle.policy_digest,
            &scope,
        )?;
        for (id, expected) in &self.base_policies {
            let mut matching = policies.iter().filter(|policy| {
                policy
                    .configured_identity()
                    .is_ok_and(|identity| identity.contract_method_policy_id() == id)
            });
            let policy = matching.next().ok_or(RuntimeError::GenerationMismatch)?;
            if matching.next().is_some()
                || (if self.policy_renewal {
                    comparable_policy_digest(policy, true)?
                } else {
                    base_policy_digest(policy)?
                }) != *expected
            {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
        for profile in &self.profiles {
            let configured = profile.configured();
            let mut roots = generation.assets.iter_mut().filter(|asset| {
                asset.asset_id == configured.definition.root_contract_method_policy_id
            });
            let root = roots.next().ok_or(RuntimeError::GenerationMismatch)?;
            if roots.next().is_some() || !root.active || root.method_required_roles.is_none() {
                return Err(RuntimeError::GenerationMismatch);
            }
            root.nested_call_set_digest = Some(configured.definition.digest()?);
            let bytes = configured.to_cbor()?;
            configuration
                .resource_artifacts
                .push(ConfigurationArtifactV1 {
                    artifact_id: configured.definition.profile_id.clone(),
                    artifact_kind: ConfigurationArtifactKind::CiglProfile,
                    artifact_digest: Digest::of(&bytes),
                    payload_cbor: bytes,
                });
        }
        bundle.configuration_cbor = encode_active_invocation_configuration(&configuration)?;
        bundle.configuration_digest = Digest::of(&bundle.configuration_cbor);
        bundle.policy_cbor = encode_active_invocation_policy_generation(&generation)?;
        bundle.policy_digest = Digest::of(&bundle.policy_cbor);
        bundle.policies = ValidatedInvocationPolicy::load_active(
            &bundle.configuration_cbor,
            &bundle.configuration_digest,
            &bundle.policy_cbor,
            &bundle.policy_digest,
            &scope,
        )?;
        let admitted = ValidatedMethodProfile::load_active(
            &bundle.configuration_cbor,
            &bundle.configuration_digest,
            &bundle.policy_cbor,
            &bundle.policy_digest,
            &scope,
        )?;
        if admitted.len() != self.profiles.len() {
            return Err(RuntimeError::GenerationMismatch);
        }
        Ok(bundle)
    }
}

/// Preparation accepts the exact existing PENDING/LEASED work only. It does not
/// lease work, install artifacts, complete the operation or acknowledge a target.
pub async fn prepare_activation(
    tx: &mut Transaction<'_, Postgres>,
    installed: &InstalledAnalysisSources<'_>,
    compilation_verification_key: &[u8],
    work_id: &str,
) -> RuntimeResult<VerifiedProfileActivation> {
    prepare_activation_with_transition(tx, installed, compilation_verification_key, work_id, None)
        .await
}

pub async fn prepare_activation_with_transition(
    tx: &mut Transaction<'_, Postgres>,
    installed: &InstalledAnalysisSources<'_>,
    compilation_verification_key: &[u8],
    work_id: &str,
    transition_admission: Option<&VerifiedConfigurationTransition>,
) -> RuntimeResult<VerifiedProfileActivation> {
    if transition_admission.is_some() {
        // The normal module mutation owner takes the exclusive form. A shared
        // source fence needs no withheld module-row UPDATE privilege and is
        // compatible with this worker's independent native effect owners.
        let acquired: bool = sqlx::query_scalar("select pg_try_advisory_xact_lock_shared(hashtextextended('module-admission:'||openpc.current_participant_id()::text||':'||openpc.current_privacy_domain_id()::text,0))")
            .fetch_one(&mut **tx).await.map_err(|_|RuntimeError::RuntimeUnavailable)?;
        if !acquired {
            return Err(RuntimeError::RuntimeUnavailable);
        }
    }
    sqlx::query("select openpc.lock_cigl_publication_participant()")
        .execute(&mut **tx)
        .await
        .map_err(|_| RuntimeError::InvalidAuthorization)?;
    sqlx::query("select openpc.lock_cigl_grant_sources()")
        .execute(&mut **tx)
        .await
        .map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let (participant, privacy) = installed.invocation.source_scope();
    let predecessor_digest = installed.capsule.digest()?;
    let row = sqlx::query(r#"select generation.cigl_profile_selection,generation.generation_digest,generation.policy_generation_digest,
       previous_work.configuration_digest previous_configuration_digest,work.configuration_digest,generation.provider_profile_id::text provider_id
      from control.configuration_work work
      join control.runtime_configuration_generation generation on generation.runtime_configuration_generation_id=work.runtime_configuration_generation_id
       and generation.participant_id=work.participant_id and generation.privacy_domain_id=work.privacy_domain_id
      join control.runtime_target target on target.runtime_target_id=generation.runtime_target_id
       and target.participant_id=work.participant_id and target.privacy_domain_id=work.privacy_domain_id
      join control.runtime_activation_observation observation on observation.runtime_target_id=target.runtime_target_id
       and observation.participant_id=work.participant_id and observation.privacy_domain_id=work.privacy_domain_id
       and observation.configuration_work_id=(select original_work_id
         from openpc.runtime_capsule_activation_source(target.runtime_target_id,target.active_generation_digest))
      join control.runtime_configuration_generation previous on previous.runtime_configuration_generation_id=observation.runtime_configuration_generation_id
       and previous.participant_id=work.participant_id and previous.privacy_domain_id=work.privacy_domain_id
       and previous.generation_digest=observation.generation_digest and previous.state='ACTIVE'
       and previous.policy_generation_digest=$6
       and (previous.policy_generation_digest=generation.policy_generation_digest
         or (generation.cigl_profile_selection ? 'policyRenewal' and exists(
          select 1 from control.policy_activation_occurrence occurrence
          join control.policy_activation_occurrence_target cohort on cohort.activation_occurrence_id=occurrence.activation_occurrence_id
           and cohort.participant_id=occurrence.participant_id and cohort.privacy_domain_id=occurrence.privacy_domain_id
          join control.policy_activation activation on activation.policy_activation_id=occurrence.activation_occurrence_id
           and activation.participant_id=occurrence.participant_id and activation.privacy_domain_id=occurrence.privacy_domain_id
           and activation.policy_generation_id=occurrence.policy_generation_id and activation.state='PREPARED'
          where occurrence.participant_id=work.participant_id and occurrence.privacy_domain_id=work.privacy_domain_id
           and cohort.configuration_work_id=work.configuration_work_id and cohort.runtime_target_id=work.runtime_target_id
           and cohort.runtime_configuration_generation_id=generation.runtime_configuration_generation_id and cohort.phase='FORWARD'
           and occurrence.state in ('STAGING','PARTIAL') and occurrence.total_target_count=1
           and 'urn:openpc:resource:'||occurrence.activation_occurrence_id::text=generation.cigl_profile_selection->'policyRenewal'->>'activationOccurrenceRef'
           and 'sha256:'||encode(occurrence.target_generation_digest,'hex')=generation.policy_generation_digest)))
       and ((generation.cigl_profile_selection ?& array['policyRenewal','configurationTransition'])
         or (previous.provider_profile_id=generation.provider_profile_id)
           <> ((generation.cigl_profile_selection->'configurationTransition' ? 'writeBudgetProviderId') is true))
       and previous.projection_plan_id is not distinct from generation.projection_plan_id
      join control.configuration_work previous_work on previous_work.configuration_work_id=observation.configuration_work_id
       and previous_work.runtime_configuration_generation_id=previous.runtime_configuration_generation_id
       and previous_work.participant_id=work.participant_id and previous_work.privacy_domain_id=work.privacy_domain_id
       and previous_work.generation_digest=previous.generation_digest and previous_work.state='COMPLETED'
       and (previous_work.configuration_digest=work.configuration_digest
         or (generation.cigl_profile_selection ? 'configurationTransition' and $7::boolean))
      where work.configuration_work_id=$1::text::uuid and work.participant_id=$2::text::uuid and work.privacy_domain_id=$3::text::uuid
       and work.runtime_target_id=$4::text::uuid and work.resource_id=work.runtime_target_id
       and work.work_kind='RUNTIME_ACTIVATION' and work.state in ('PENDING','LEASED') and generation.state='ACTIVATING'
       and work.predecessor_digest=$5 and generation.predecessor_digest=$5 and target.active_generation_digest=$5
       and work.generation_digest=generation.generation_digest and target.desired_generation_digest=generation.generation_digest
       and work.policy_generation_digest=generation.policy_generation_digest and target.policy_generation_digest=generation.policy_generation_digest
       and target.state='STAGING' and generation.cigl_profile_selection is not null
       and exists(select 1 from control.mutation_candidate candidate join control.mutation_evidence evidence
         on evidence.operation_id=candidate.consumed_operation_id and evidence.participant_id=candidate.participant_id
          and evidence.privacy_domain_id=candidate.privacy_domain_id and evidence.candidate_digest=candidate.candidate_digest
          and evidence.catalog_operation_id=candidate.catalog_operation_id
         where candidate.consumed_operation_id=work.operation_id and candidate.participant_id=work.participant_id
          and candidate.privacy_domain_id=work.privacy_domain_id and candidate.resource_id=work.runtime_target_id
          and candidate.catalog_operation_id='CFG-OP-ACTIVATE-CIGL-PROFILES' and candidate.action_intent_id='ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1'
          and candidate.state='CONSUMED' and evidence.action_intent_id=candidate.action_intent_id
          and evidence.aggregate_id=work.runtime_target_id and evidence.aggregate_type='runtime-targets'
          and target.revision=evidence.aggregate_version
          and work.input_digest='sha256:'||encode(candidate.candidate_digest,'hex')
          and openpc.cigl_activation_revision_matches(work.runtime_target_id,
            candidate.candidate_document->>'expectedGenerationDigest',candidate.expected_revision,
            $5,evidence.aggregate_version-1)
          and (jsonb_build_object('participantEpoch',candidate.candidate_document->'participantEpoch','profiles',candidate.candidate_document->'profiles') || CASE WHEN candidate.candidate_document ? 'policyRenewal' THEN jsonb_build_object('policyRenewal',candidate.candidate_document->'policyRenewal') ELSE '{}'::jsonb END || CASE WHEN candidate.candidate_document ? 'configurationTransition' THEN jsonb_build_object('configurationTransition',candidate.candidate_document->'configurationTransition') ELSE '{}'::jsonb END)=generation.cigl_profile_selection
          and generation.generation_digest='sha256:'||encode(sha256(convert_to(openpc.signing_canonical_json(jsonb_build_object(
            'purpose','openpc.runtime.cigl-profile-selection.v1','baseCapsuleDigest',candidate.candidate_document->>'expectedGenerationDigest',
            'selection',generation.cigl_profile_selection)),'UTF8')),'hex'))
       for share of generation,target"#)
        .bind(work_id).bind(participant).bind(privacy).bind(&installed.capsule.target_runtime_id)
        .bind(format!("sha256:{}", predecessor_digest.as_str()))
        .bind(format!("sha256:{}", installed.capsule.policy_bundle_digest.as_str()))
        .bind(transition_admission.is_some())
        .fetch_optional(&mut **tx).await.map_err(|_| RuntimeError::RuntimeUnavailable)?
        .ok_or(RuntimeError::GenerationMismatch)?;
    let selection_value: Value = row
        .try_get("cigl_profile_selection")
        .map_err(|_| RuntimeError::InvalidInput)?;
    let selection: Selection =
        serde_json::from_value(selection_value.clone()).map_err(|_| RuntimeError::InvalidInput)?;
    if selection.profiles.is_empty() || selection.profiles.len() > 64 {
        return Err(RuntimeError::BudgetExhausted);
    }
    let participant_epoch = selection
        .participant_epoch
        .parse::<u64>()
        .map_err(|_| RuntimeError::InvalidInput)?;
    if let Some(renewal) = &selection.policy_renewal
        && (!renewal
            .activation_occurrence_ref
            .starts_with("urn:openpc:resource:")
            || renewal
                .expected_revision
                .parse::<u64>()
                .map_err(|_| RuntimeError::InvalidInput)?
                == 0
            || renewal.policy_generation_digest
                != row
                    .try_get::<String, _>("policy_generation_digest")
                    .map_err(|_| RuntimeError::InvalidInput)?)
    {
        return Err(RuntimeError::GenerationMismatch);
    }
    let configuration_transition_provider =
        if let Some(transition) = &selection.configuration_transition {
            if transition.expected_configuration_digest
                    != row
                        .try_get::<String, _>("previous_configuration_digest")
                        .map_err(|_| RuntimeError::InvalidInput)?
                || transition.configuration_digest
                    != row
                        .try_get::<String, _>("configuration_digest")
                        .map_err(|_| RuntimeError::InvalidInput)?
            {
                return Err(RuntimeError::GenerationMismatch);
            }
            let admitted = transition_admission.ok_or(RuntimeError::InvalidAuthorization)?;
            admitted.pin.require_same(&ConfigurationTransitionPin {
                participant: participant.into(),
                privacy: privacy.into(),
                work_id: work_id.into(),
                generation_digest: row
                    .try_get("generation_digest")
                    .map_err(|_| RuntimeError::InvalidInput)?,
                predecessor_digest: format!("sha256:{}", predecessor_digest.as_str()),
                configuration_digest: transition.configuration_digest.clone(),
                selection: selection_value.clone(),
            })?;
            // Current payload/lifecycle admission ran in the short owner above.
            // Keep the relational/module/provider source fences here without
            // acquiring a lifecycle lock that this worker's other transactions
            // must independently hold before routing, suspension and STARTED.
            fence_configuration_transition_metadata(
                tx,
                participant,
                privacy,
                transition,
                &row.try_get::<String, _>("provider_id")
                    .map_err(|_| RuntimeError::InvalidInput)?,
            )
            .await?;
            Some(admitted.provider.clone())
        } else {
            if transition_admission.is_some() {
                return Err(RuntimeError::GenerationMismatch);
            }
            None
        };
    let policy_renewal = selection.policy_renewal.is_some();
    let mut profiles = Vec::with_capacity(selection.profiles.len());
    let mut roots = BTreeSet::new();
    let mut last = "";
    for selected in &selection.profiles {
        if selected.profile_id.as_str() <= last {
            return Err(RuntimeError::InvalidInput);
        }
        last = &selected.profile_id;
        let profile = prepare_queued_publication(
            tx,
            installed,
            compilation_verification_key,
            &ProfilePublicationRequest {
                profile_id: selected
                    .profile_id
                    .strip_prefix("urn:openpc:resource:")
                    .ok_or(RuntimeError::InvalidInput)?,
                revision: selected
                    .profile_revision
                    .parse()
                    .map_err(|_| RuntimeError::InvalidInput)?,
                profile_digest: &digest(&selected.profile_digest)?,
                compilation_artifact_digest: &digest(&selected.compilation_artifact_digest)?,
                current_grants_digest: &digest(&selected.grant_sources_digest)?,
                participant_epoch,
            },
            work_id,
        )
        .await?;
        if !roots.insert(
            profile
                .configured()
                .definition
                .root_contract_method_policy_id
                .clone(),
        ) {
            return Err(RuntimeError::InvalidInput);
        }
        profiles.push(profile);
    }
    let (configuration, policy) = installed
        .invocation
        .analysis_source_bytes(installed.capsule, installed.artifacts)?;
    let configuration_digest = Digest::of(configuration);
    let workload_id = active_invocation_scope_workload(
        configuration,
        &configuration_digest,
        participant,
        privacy,
    )?;
    let policy_generation_digest = digest(
        &row.try_get::<String, _>("policy_generation_digest")
            .map_err(|_| RuntimeError::InvalidInput)?,
    )?;
    let installed_scope = ActiveInvocationScope {
        tenant_id: participant,
        privacy_domain_id: privacy,
        workload_id: &workload_id,
        policy_generation_digest: &installed.capsule.policy_bundle_digest,
    };
    let withdrawn_read_method = if policy_renewal {
        let installed_profiles = ValidatedMethodProfile::load_active(
            configuration,
            &configuration_digest,
            policy,
            &Digest::of(policy),
            &installed_scope,
        )?;
        let mut omitted = installed_profiles.iter().filter(|profile| {
            !roots.contains(&profile.definition().root_contract_method_policy_id)
        });
        match omitted.next() {
            Some(profile) => {
                let root = &profile.definition().root_contract_method_policy_id;
                if omitted.next().is_some()
                    || profile.root_method()?.artifact().rpc_method != "eth_call"
                    || profiles.iter().any(|profile| {
                        profile
                            .methods()
                            .iter()
                            .any(|method| &method.method_id == root)
                    })
                {
                    return Err(RuntimeError::GenerationMismatch);
                }
                Some(root.clone())
            }
            None => None,
        }
    } else {
        None
    };
    let policies = ValidatedInvocationPolicy::load_active(
        configuration,
        &configuration_digest,
        policy,
        &Digest::of(policy),
        &installed_scope,
    )?;
    let mut base_policies = BTreeMap::new();
    if policy_renewal && configuration_transition_provider.is_some() {
        if withdrawn_read_method.is_some() {
            return Err(RuntimeError::GenerationMismatch);
        }
        for source in &policies {
            let identity = source.configured_identity()?;
            if base_policies.insert(
                identity.contract_method_policy_id().to_owned(),
                comparable_policy_digest(source, true)?,
            ).is_some() {
                return Err(RuntimeError::GenerationMismatch);
            }
        }
    }
    for profile in &profiles {
        for method in profile.methods() {
            if base_policies.contains_key(&method.method_id) {
                continue;
            }
            let source = policies
                .iter()
                .find(|policy| {
                    policy.configured_identity().is_ok_and(|identity| {
                        identity.contract_method_policy_id() == method.method_id
                    })
                })
                .ok_or(RuntimeError::GenerationMismatch)?;
            base_policies.insert(
                method.method_id.clone(),
                if policy_renewal {
                    comparable_policy_digest(source, true)?
                } else {
                    base_policy_digest(source)?
                },
            );
        }
    }
    Ok(VerifiedProfileActivation {
        work_id: work_id.into(),
        generation_digest: digest(
            &row.try_get::<String, _>("generation_digest")
                .map_err(|_| RuntimeError::InvalidInput)?,
        )?,
        predecessor_digest,
        policy_generation_digest,
        participant_id: participant.into(),
        privacy_domain_id: privacy.into(),
        workload_id,
        profiles,
        base_policies,
        policy_renewal,
        withdrawn_read_method,
        configuration_transition_provider,
    })
}

async fn fence_configuration_transition_metadata(
    tx: &mut Transaction<'_, Postgres>,
    participant: &str,
    privacy: &str,
    transition: &ConfigurationTransition,
    provider_id: &str,
) -> RuntimeResult<()> {
    let rows = sqlx::query(r#"select old.runtime_configuration_input_id::text previous_id,
       successor.runtime_configuration_input_id::text next_id,provider.provider_profile_id::text provider_id,
       provider.behavior_fingerprint
      from control.runtime_configuration_input old
      join control.runtime_configuration_input successor on successor.module_installation_id=old.module_installation_id
       and successor.participant_id=old.participant_id and successor.privacy_domain_id=old.privacy_domain_id
      join control.module_configuration_generation current_generation
       on current_generation.generation_id=successor.module_configuration_generation_id
        and current_generation.module_installation_id=successor.module_installation_id
        and current_generation.participant_id=successor.participant_id and current_generation.privacy_domain_id=successor.privacy_domain_id
        and current_generation.active
      join control.module_installation installation on installation.module_installation_id=current_generation.module_installation_id
        and installation.participant_id=current_generation.participant_id and installation.privacy_domain_id=current_generation.privacy_domain_id
        and installation.state='ENABLED' and installation.lifecycle_operation_id is not null
      join control.module_version version on version.module_version_id=installation.module_version_id and version.module_id='pc.config.assets'
      join control.provider_profile provider on provider.participant_id=old.participant_id and provider.privacy_domain_id=old.privacy_domain_id
       and provider.state in ('QUALIFIED','ACTIVE')
      where successor.selected
       and openpc.runtime_configuration_bindings_current(successor.participant_id,successor.privacy_domain_id,successor.resource_bindings)
       and old.participant_id=$1::text::uuid and old.privacy_domain_id=$2::text::uuid
       and 'sha256:'||encode(old.configuration_digest,'hex')=$3
       and successor.runtime_configuration_input_id=$4::text::uuid
       and 'sha256:'||encode(successor.configuration_digest,'hex')=$5
       and provider.provider_profile_id=$6::text::uuid
       and exists(select 1 from control.provider_probe_observation probe
         where probe.observation_id=provider.qualification_observation_id
          and probe.provider_profile_id=provider.provider_profile_id
          and probe.participant_id=provider.participant_id and probe.privacy_domain_id=provider.privacy_domain_id
          and probe.state='OBSERVED' and probe.input_digest=provider.behavior_fingerprint
          and probe.valid_until>clock_timestamp() and provider.revision=probe.observed_revision+2
          and probe.configuration_digest=$5
          and probe.observation->'read_block_authority' is not distinct from $7::jsonb)
       and successor.resource_bindings @> jsonb_build_array(jsonb_build_object('kind','ProviderProfile',
        'id',provider.provider_profile_id::text,'digest',provider.behavior_fingerprint,'chainId',provider.chain_id))
      for share of old,successor,provider"#)
        .bind(participant).bind(privacy).bind(&transition.expected_configuration_digest)
        .bind(&transition.configuration_input_id).bind(&transition.configuration_digest).bind(provider_id)
        .bind(transition.read_block_authority.as_ref().map(serde_json::to_value).transpose().map_err(|_| RuntimeError::InvalidInput)?)
        .fetch_all(&mut **tx).await.map_err(|error|transition_database_error("long_metadata_fence",error))?;
    if rows.len() != 1 {
        return Err(RuntimeError::GenerationMismatch);
    }
    Ok(())
}

async fn validate_configuration_transition(
    tx: &mut Transaction<'_, Postgres>,
    participant: &str,
    privacy: &str,
    transition: &ConfigurationTransition,
    provider_id: &str,
    add_write_route: bool,
) -> RuntimeResult<ConfigurationArtifactV1> {
    if let Some(authority) = &transition.read_block_authority {
        authority.validate()?;
    }
    let rows = sqlx::query(r#"select old.runtime_configuration_input_id::text previous_id,
       successor.runtime_configuration_input_id::text next_id,provider.provider_profile_id::text provider_id,
       provider.behavior_fingerprint
      from control.runtime_configuration_input old
      join control.runtime_configuration_input successor on successor.module_installation_id=old.module_installation_id
       and successor.participant_id=old.participant_id and successor.privacy_domain_id=old.privacy_domain_id
      join control.runtime_configuration_input_current_metadata current_input
       on current_input.runtime_configuration_input_id=successor.runtime_configuration_input_id
        and current_input.participant_id=old.participant_id and current_input.privacy_domain_id=old.privacy_domain_id
      join control.provider_profile provider on provider.participant_id=old.participant_id and provider.privacy_domain_id=old.privacy_domain_id
       and provider.state in ('QUALIFIED','ACTIVE')
      where old.participant_id=$1::text::uuid and old.privacy_domain_id=$2::text::uuid
       and 'sha256:'||encode(old.configuration_digest,'hex')=$3
       and successor.runtime_configuration_input_id=$4::text::uuid
       and 'sha256:'||encode(successor.configuration_digest,'hex')=$5
       and provider.provider_profile_id=$6::text::uuid
       and exists(select 1 from control.provider_probe_observation probe
         where probe.observation_id=provider.qualification_observation_id
          and probe.provider_profile_id=provider.provider_profile_id
          and probe.participant_id=provider.participant_id and probe.privacy_domain_id=provider.privacy_domain_id
          and probe.state='OBSERVED' and probe.input_digest=provider.behavior_fingerprint
          and probe.observation->'read_block_authority' is not distinct from $7::jsonb)
       and successor.resource_bindings @> jsonb_build_array(jsonb_build_object('kind','ProviderProfile',
        'id',provider.provider_profile_id::text,'digest',provider.behavior_fingerprint,'chainId',provider.chain_id))
      for share of old,successor,provider"#)
        .bind(participant).bind(privacy).bind(&transition.expected_configuration_digest)
        .bind(&transition.configuration_input_id).bind(&transition.configuration_digest).bind(provider_id)
        .bind(transition.read_block_authority.as_ref().map(serde_json::to_value).transpose().map_err(|_| RuntimeError::InvalidInput)?)
        .fetch_all(&mut **tx).await.map_err(|_| RuntimeError::RuntimeUnavailable)?;
    let [row] = rows.as_slice() else {
        return Err(RuntimeError::GenerationMismatch);
    };
    let previous_id: String = row
        .try_get("previous_id")
        .map_err(|_| RuntimeError::InvalidInput)?;
    let next_id: String = row
        .try_get("next_id")
        .map_err(|_| RuntimeError::InvalidInput)?;
    for id in [&previous_id, &next_id] {
        openpc_indexer_adapter::control_materialization::authorize_input(tx, id)
            .await
            .map_err(|_| RuntimeError::InvalidAuthorization)?;
    }
    let payload = sqlx::query("select openpc.runtime_artifact_input_payload($1::text::uuid) previous_cbor,openpc.runtime_artifact_input_payload($2::text::uuid) next_cbor")
        .bind(previous_id).bind(next_id).fetch_one(&mut **tx).await.map_err(|_| RuntimeError::InvalidAuthorization)?;
    let next_digest = digest(&transition.configuration_digest)?;
    use openpc_multi_rpc::cigl::configuration_transition::{
        validate_policy_transition, validate_provider_configuration_transition,
        validate_write_budget_transition,
    };
    let validate = if let Some(write_budget_provider) = &transition.write_budget_provider_id {
        if add_write_route || write_budget_provider != provider_id {
            return Err(RuntimeError::InvalidAuthorization);
        }
        validate_write_budget_transition
    } else if add_write_route {
        validate_policy_transition
    } else {
        validate_provider_configuration_transition
    };
    validate(
        &payload
            .try_get::<Vec<u8>, _>("previous_cbor")
            .map_err(|_| RuntimeError::InvalidInput)?,
        &digest(&transition.expected_configuration_digest)?,
        &payload
            .try_get::<Vec<u8>, _>("next_cbor")
            .map_err(|_| RuntimeError::InvalidInput)?,
        &next_digest,
        &row.try_get::<String, _>("provider_id")
            .map_err(|_| RuntimeError::InvalidInput)?,
        &digest(
            &row.try_get::<String, _>("behavior_fingerprint")
                .map_err(|_| RuntimeError::InvalidInput)?,
        )?,
    )?;
    let next = decode_active_invocation_configuration(
        &payload
            .try_get::<Vec<u8>, _>("next_cbor")
            .map_err(|_| RuntimeError::InvalidInput)?,
        &next_digest,
    )?;
    next.resource_artifacts
        .into_iter()
        .find(|artifact| {
            artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile
                && artifact.artifact_id == provider_id
        })
        .ok_or(RuntimeError::GenerationMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_busy_is_deferred_and_never_an_absent_or_valid_admission() {
        assert!(matches!(
            ConfigurationTransitionObservation::SourceBusy.into_admission(),
            Err(crate::runtime_configuration_input::RUNTIME_ARTIFACT_BUSY)
        ));
        assert!(matches!(
            ConfigurationTransitionObservation::NotSelected.into_admission(),
            Ok(None)
        ));
    }

    #[test]
    fn base_authority_survives_reviewed_binding_but_rejects_semantic_changes() {
        let fixture = crate::local_fixture::build_local_configuration_fixture(
            None,
            None,
            None,
            Some("cigl-renewal-workload"),
        )
        .unwrap();
        let bytes = |hex: &str| {
            (0..hex.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let configuration = bytes(&fixture.configuration_cbor_hex);
        let original = bytes(&fixture.policy_cbor_hex);
        let configuration_digest = Digest::of(&configuration);
        let configured =
            decode_active_invocation_configuration(&configuration, &configuration_digest).unwrap();
        let identity = &configured.assets[0];
        let generation = digest(&fixture.policy_generation_digest).unwrap();
        let scope = ActiveInvocationScope {
            tenant_id: &identity.tenant_id,
            privacy_domain_id: &identity.privacy_domain_id,
            workload_id: &identity.workload_id,
            policy_generation_digest: &generation,
        };
        let load = |encoded: &[u8]| {
            ValidatedInvocationPolicy::load_active(
                &configuration,
                &configuration_digest,
                encoded,
                &Digest::of(encoded),
                &scope,
            )
            .unwrap()
            .remove(0)
        };
        let before = load(&original);
        let mut composed =
            decode_active_invocation_policy_generation(&original, &Digest::of(&original)).unwrap();
        composed.assets[0].nested_call_set_digest = Some(Digest::of("reviewed profile"));
        let installed = load(&encode_active_invocation_policy_generation(&composed).unwrap());
        assert_ne!(
            before.artifact().policy_artifact_digest,
            installed.artifact().policy_artifact_digest
        );
        assert_eq!(
            base_policy_digest(&before).unwrap(),
            base_policy_digest(&installed).unwrap(),
            "a reviewed graph changes encoded artifact identity, not base authority"
        );
        let mut parent = before.artifact().clone();
        let mut child = parent.clone();
        child.canonical_signature = "nestedRead(uint256)".into();
        child.selector = [2, 3, 4, 5];
        parent.nested_policies.push(child);
        let nested_before =
            base_policy_digest(&ValidatedInvocationPolicy::try_new(parent.clone()).unwrap())
                .unwrap();
        parent.policy_artifact_digest = installed.artifact().policy_artifact_digest.clone();
        parent.nested_policies[0].policy_artifact_digest = parent.policy_artifact_digest.clone();
        assert_eq!(
            base_policy_digest(&ValidatedInvocationPolicy::try_new(parent.clone()).unwrap())
                .unwrap(),
            nested_before
        );
        parent.nested_policies[0]
            .required_roles
            .push("unreviewed-nested-role".into());
        assert_ne!(
            base_policy_digest(&ValidatedInvocationPolicy::try_new(parent).unwrap()).unwrap(),
            nested_before
        );
        let expected = base_policy_digest(&installed).unwrap();
        let original = installed.artifact();
        let mut changes = Vec::new();
        let mut changed = original.clone();
        changed.required_roles.push("unreviewed-role".into());
        changes.push(changed);
        let mut changed = original.clone();
        changed.webauthn_required = !changed.webauthn_required;
        changes.push(changed);
        let mut changed = original.clone();
        changed.approval = pc_policy_core::invocation::ApprovalRequirement::MakerChecker;
        changes.push(changed);
        let mut changed = original.clone();
        changed.code_digest = Digest::of("other deployed code");
        changes.push(changed);
        let mut changed = original.clone();
        changed.policy_generation_digest = Digest::of("other semantic generation");
        assert_eq!(
            comparable_policy_digest(
                &ValidatedInvocationPolicy::try_new(changed.clone()).unwrap(),
                true
            )
            .unwrap(),
            comparable_policy_digest(&installed, true).unwrap(),
            "only a governed renewal may compare across independently approved generations"
        );
        changes.push(changed);
        let mut changed = original.clone();
        changed.policy_version = "2.0.0".into();
        changes.push(changed);
        for changed in changes {
            if changed.policy_generation_digest == original.policy_generation_digest {
                assert_ne!(
                    comparable_policy_digest(
                        &ValidatedInvocationPolicy::try_new(changed.clone()).unwrap(),
                        true
                    )
                    .unwrap(),
                    comparable_policy_digest(&installed, true).unwrap(),
                    "renewal must reject changed method authority, versions and code"
                );
            }
            assert_ne!(
                base_policy_digest(&ValidatedInvocationPolicy::try_new(changed).unwrap()).unwrap(),
                expected
            );
        }
    }

    #[test]
    fn provider_transition_is_checked_after_contract_profile_composition() {
        let fixture = crate::local_fixture::build_local_configuration_fixture(
            None,
            None,
            None,
            Some("provider-transition-workload"),
        )
        .unwrap();
        let bytes = |value: &str| {
            (0..value.len())
                .step_by(2)
                .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
                .collect::<Vec<_>>()
        };
        let configuration_cbor = bytes(&fixture.configuration_cbor_hex);
        let policy_cbor = bytes(&fixture.policy_cbor_hex);
        let configuration_digest = Digest::of(&configuration_cbor);
        let configuration =
            decode_active_invocation_configuration(&configuration_cbor, &configuration_digest)
                .unwrap();
        let identity = &configuration.assets[0];
        assert!(
            !configuration.resource_artifacts.iter().any(
                |artifact| artifact.artifact_kind == ConfigurationArtifactKind::ProviderProfile
            ),
            "the real contract compiler assembles provider resources later"
        );
        let provider = ConfigurationArtifactV1 {
            artifact_id: "selected-provider".into(),
            artifact_kind: ConfigurationArtifactKind::ProviderProfile,
            payload_cbor: b"unit fixture: authenticated separately by the source validator"
                .to_vec(),
            artifact_digest: Digest::of(
                b"unit fixture: authenticated separately by the source validator",
            ),
        };
        let activation = VerifiedProfileActivation {
            work_id: "unit-work".into(),
            generation_digest: Digest::of("unit-generation"),
            predecessor_digest: Digest::of("unit-predecessor"),
            policy_generation_digest: digest(&fixture.policy_generation_digest).unwrap(),
            participant_id: identity.tenant_id.clone(),
            privacy_domain_id: identity.privacy_domain_id.clone(),
            workload_id: identity.workload_id.clone(),
            profiles: Vec::new(),
            base_policies: BTreeMap::new(),
            policy_renewal: false,
            withdrawn_read_method: None,
            configuration_transition_provider: Some(provider.clone()),
        };
        let bound=activation.bind_invocation(CompiledContractPolicyBundle {
            configuration_cbor, configuration_digest, policy_digest:Digest::of(&policy_cbor), policy_cbor, policies:Vec::new(), deployment_policies:Vec::new(),
        }).expect("contract/profile binding must not require provider resources before their owning join");
        let mut joined = decode_active_invocation_configuration(
            &bound.configuration_cbor,
            &bound.configuration_digest,
        )
        .unwrap();
        assert!(
            activation.require_profile_artifacts(&joined).is_err(),
            "missing provider cannot pass final join"
        );
        joined.resource_artifacts.push(provider.clone());
        activation.require_profile_artifacts(&joined).unwrap();
        joined.resource_artifacts.last_mut().unwrap().artifact_id = "foreign-provider".into();
        assert!(activation.require_profile_artifacts(&joined).is_err());
        *joined.resource_artifacts.last_mut().unwrap() = provider;
        joined
            .resource_artifacts
            .last_mut()
            .unwrap()
            .payload_cbor
            .push(0);
        assert!(
            activation.require_profile_artifacts(&joined).is_err(),
            "exact payload equality is mandatory"
        );
    }
}

#[cfg(test)]
mod transition_admission_tests {
    use super::*;
    #[test]
    fn transition_admission_cannot_be_substituted_across_work_scope_or_source() {
        let original = ConfigurationTransitionPin {
            participant: "participant-a".into(),
            privacy: "privacy-a".into(),
            work_id: "work-a".into(),
            generation_digest: "generation-a".into(),
            predecessor_digest: "predecessor-a".into(),
            configuration_digest: "configuration-a".into(),
            selection: serde_json::json!({"participantEpoch":"1","profiles":[],"configurationTransition":{"configurationInputId":"input-a","configurationDigest":"configuration-a","readBlockAuthority":{"mode":"CANONICAL_RANGE","minimum_block":"6281","maximum_block":"6292"}}}),
        };
        original.require_same(&original).unwrap();
        for field in 0..9 {
            let mut changed = original.clone();
            match field {
                0 => changed.participant = "participant-b".into(),
                1 => changed.privacy = "privacy-b".into(),
                2 => changed.work_id = "work-b".into(),
                3 => changed.generation_digest = "generation-b".into(),
                4 => changed.predecessor_digest = "predecessor-b".into(),
                5 => changed.configuration_digest = "configuration-b".into(),
                6 => changed.selection["participantEpoch"] = "2".into(),
                7 => {
                    changed.selection["configurationTransition"]["configurationInputId"] =
                        "input-b".into()
                }
                8 => {
                    changed.selection["configurationTransition"]["readBlockAuthority"]["maximum_block"] =
                        "6293".into()
                }
                _ => unreachable!(),
            }
            assert_eq!(
                original.require_same(&changed),
                Err(RuntimeError::GenerationMismatch)
            );
        }
    }
}
