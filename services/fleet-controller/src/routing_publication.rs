//! Durable Fleet publication of target routing and provider certification.
//! The publisher derives route fields from the currently leased activation,
//! approved contract bindings and reviewed provider observation. A target still
//! verifies the signed sources, capsule generation and live connection lease.

use crate::runtime_configuration_input::RUNTIME_ARTIFACT_BUSY;
use openpc_multi_rpc::{
    provider_connection::{ConnectionRecord, ConnectionStatus},
    qualify_provider_profile,
    runtime_profile::MrpcRuntimeProfile,
};
use openpc_runtime_agent::{
    RuntimeWireSigner, RuntimeWireVerifier,
    authority_artifact::AuthorityArtifact,
    routing_custody::{
        ProviderCertification, ProviderCertificationSource, RoutingAssignment,
        RoutingSnapshotSource,
    },
};
use pc_policy_core::{pc_cbor_1, runtime_wire::Signer as ProfileSigner, semantics::FactReference};
use pc_runtime_types::{Digest, RuntimeError};
use serde_json::Value;
use sqlx::{PgPool, Row};
use std::collections::BTreeSet;

mod deployment;
mod owner_queries;
mod read_methods;
mod selection;
pub use read_methods::supports_read_requirements;

pub const ROUTING_ARTIFACT_ID: &str = "openpc.routing.snapshot";
pub const CERTIFICATION_ARTIFACT_ID: &str = "openpc.provider.certification";
pub const ROUTING_DEFINITION: &[u8] = b"openpc.routing.snapshot-source.v1";
pub const CERTIFICATION_DEFINITION: &[u8] = b"openpc.provider-certification.source.v1";

#[derive(Clone, Debug)]
pub struct GovernedRoutingPublicationInput {
    pub event_provider: Option<pc_policy_core::invocation::ConfigurationArtifactV1>,
    pub read_provider: Option<pc_policy_core::invocation::ConfigurationArtifactV1>,
    pub configuration_work_id: String,
    pub runtime_configuration_generation_id: String,
    pub runtime_target_id: String,
    pub runtime_generation: u64,
    pub generation_digest: Digest,
    pub policy_generation_digest: Digest,
    pub read_runtime_binding_ids: Vec<String>,
    pub visibility_resources: Vec<pc_policy_core::visibility_policy::AdmittedVisibilityResource>,
    pub write_runtime_binding_ids: Vec<String>,
    pub deployment_policies: Vec<pc_policy_core::deployment_policy::DeploymentPolicyReference>,
    pub required_facts: Vec<FactReference>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublishedRoutingArtifacts {
    pub publication_id: String,
    pub mrpc_runtime_profile: Vec<u8>,
    pub mrpc_runtime_profile_content_digest: Digest,
    pub mrpc_runtime_profile_digest: Digest,
    pub routing_source: Vec<u8>,
    pub routing_source_digest: Digest,
    pub routing_authority: Vec<u8>,
    pub routing_authority_content_digest: Digest,
    pub routing_authority_digest: Digest,
    pub certification_source: Vec<u8>,
    pub certification_source_digest: Digest,
    pub certification_authority: Vec<u8>,
    pub certification_authority_content_digest: Digest,
    pub certification_authority_digest: Digest,
}

pub struct RoutingPublicationRepository {
    pool: PgPool,
    participant_id: String,
    privacy_domain_id: String,
    worker_id: String,
    signer: RuntimeWireSigner,
    profile_signer: ProfileSigner,
}

struct CurrentOwner {
    provider_profile_id: String,
    provider_chain_id: String,
    provider_revision: i64,
    observation_id: String,
    observation_digest: String,
    observation_valid_until_ms: u64,
    provider_artifact_digest: String,
    provider_artifact_cbor: Vec<u8>,
    connection: ConnectionRecord,
    risk_class: String,
    read_risk_class: Option<String>,
    governed_write: bool,
    stateful: bool,
}

async fn require_publication_fence(
    acquisition: impl std::future::Future<Output = Result<bool, sqlx::Error>>,
) -> Result<(), String> {
    match acquisition.await {
        Ok(true) => Ok(()),
        Ok(false) => {
            eprintln!(
                r#"{{"event":"runtime_activation_deferred","boundary":"routing_lifecycle_fence","reason":"busy"}}"#
            );
            Err(RUNTIME_ARTIFACT_BUSY.into())
        }
        Err(_) => Err("routing lifecycle fence unavailable".into()),
    }
}

fn assignment_risk<'a>(read: Option<&'a str>, primary: &'a str, method: &str) -> Option<&'a str> {
    if method == "eth_call" {
        read.filter(|risk| *risk == "LOW")
    } else {
        Some(primary)
    }
}

impl CurrentOwner {
    fn assignment_risk(&self, method: &str) -> Option<&str> {
        assignment_risk(self.read_risk_class.as_deref(), &self.risk_class, method)
    }
}

impl RoutingPublicationRepository {
    pub fn new(
        pool: PgPool,
        participant_id: String,
        privacy_domain_id: String,
        worker_id: String,
        signing_key: [u8; 32],
    ) -> Result<Self, String> {
        for value in [&participant_id, &privacy_domain_id, &worker_id] {
            if value.is_empty()
                || value.len() > 160
                || !value.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err("routing publisher identity rejected".into());
            }
        }
        Ok(Self {
            pool,
            participant_id,
            privacy_domain_id,
            worker_id,
            signer: RuntimeWireSigner::from_secret_bytes(signing_key)
                .map_err(|_| "routing publisher signer rejected")?,
            profile_signer: ProfileSigner::from_secret_bytes(signing_key)
                .map_err(|_| "routing profile signer rejected")?,
        })
    }

    pub async fn publish(
        &self,
        input: &GovernedRoutingPublicationInput,
        now_ns: u64,
    ) -> Result<PublishedRoutingArtifacts, String> {
        validate_input(input, now_ns)?;
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(|_| "routing publication transaction unavailable")?;
        self.set_context(&mut transaction).await?;
        // All reference producers serialize with evidence retirement. Acquire
        // its exact scope before source/row locks, so ordinary contention is a
        // retryable pre-effect BUSY signal instead of three failed work attempts.
        require_publication_fence(
            sqlx::query_scalar::<_, bool>(
                "select pg_try_advisory_xact_lock(hashtextextended('evidence-lifecycle:'||openpc.current_participant_id()::text,0))",
            )
            .fetch_one(&mut *transaction),
        )
        .await?;
        let mut primary_input = input.clone();
        if input.read_provider.is_some() {
            primary_input.read_runtime_binding_ids.clear();
            primary_input.visibility_resources.clear();
        }
        let owner = self
            .current_owner(&mut transaction, &primary_input, now_ns, None)
            .await?;
        let chain_environment_id = self
            .validate_bindings(&mut transaction, &primary_input, &owner)
            .await?;
        let read_owner = if let Some(artifact) = &input.read_provider {
            let mut read_input = input.clone();
            read_input.write_runtime_binding_ids.clear();
            read_input.deployment_policies.clear();
            let read = self
                .current_owner(
                    &mut transaction,
                    &read_input,
                    now_ns,
                    Some(&artifact.artifact_id),
                )
                .await?;
            if !owner.governed_write
                || read.governed_write
                || artifact.artifact_kind
                    != pc_policy_core::invocation::ConfigurationArtifactKind::ProviderProfile
                || read.provider_profile_id != artifact.artifact_id
                || read.provider_artifact_cbor != artifact.payload_cbor
                || parse_stored_digest(&read.provider_artifact_digest)? != artifact.artifact_digest
                || self
                    .validate_bindings(&mut transaction, &read_input, &read)
                    .await?
                    != chain_environment_id
            {
                return Err("separate qualified read/write selection rejected".into());
            }
            Some(read)
        } else {
            None
        };
        let event_owner = if let Some(artifact) = &input.event_provider {
            let mut event_input = input.clone();
            event_input.read_runtime_binding_ids.clear();
            event_input.write_runtime_binding_ids.clear();
            event_input.deployment_policies.clear();
            event_input.visibility_resources.retain(|resource| {
                matches!(
                    resource.selector,
                    pc_policy_core::visibility_policy::VisibilitySelector::Event { .. }
                )
            });
            let event = self
                .current_owner(
                    &mut transaction,
                    &event_input,
                    now_ns,
                    Some(&artifact.artifact_id),
                )
                .await?;
            if !event.stateful
                || artifact.artifact_kind
                    != pc_policy_core::invocation::ConfigurationArtifactKind::ProviderProfile
                || event.provider_profile_id != artifact.artifact_id
                || event.provider_artifact_cbor != artifact.payload_cbor
                || parse_stored_digest(&event.provider_artifact_digest)? != artifact.artifact_digest
                || self
                    .validate_bindings(&mut transaction, &event_input, &event)
                    .await?
                    != chain_environment_id
            {
                return Err("exact WSS source selection rejected".into());
            }
            Some(event)
        } else {
            None
        };
        let observation_bindings = if owner.governed_write {
            deployment::observation_bindings(
                &mut transaction,
                &input.runtime_target_id,
                &self.participant_id,
                &self.privacy_domain_id,
                &chain_environment_id,
            )
            .await?
        } else {
            Vec::new()
        };
        let mrpc_profile =
            governed_mrpc_profile_for_selection(&self.worker_id, owner.governed_write, input)?;
        let mrpc_runtime_profile_digest = mrpc_profile.semantic_digest().map_err(runtime_error)?;
        let mrpc_runtime_profile = mrpc_profile
            .sign(&self.profile_signer)
            .map_err(runtime_error)?;
        let (routing, certification, valid_until_ns) = selection::sources(
            input,
            &owner,
            read_owner.as_ref(),
            event_owner.as_ref(),
            &observation_bindings,
            &chain_environment_id,
            &self.participant_id,
            &self.privacy_domain_id,
            &mrpc_runtime_profile_digest,
            now_ns,
        )?;
        let expected_routing = routing.clone();
        let expected_certification = certification.clone();
        let mut built = build_publication(
            &self.signer,
            &self.worker_id,
            routing,
            certification,
            mrpc_runtime_profile,
            mrpc_runtime_profile_digest.clone(),
            now_ns,
        )?;
        let inserted = sqlx::query(
            r#"insert into control.runtime_route_publication(
              participant_id,privacy_domain_id,configuration_work_id,
              runtime_configuration_generation_id,runtime_target_id,provider_profile_id,
              qualification_observation_id,generation_digest,policy_generation_digest,
              provider_revision,qualification_observation_digest,mrpc_runtime_profile_cose,
              mrpc_runtime_profile_content_digest,mrpc_runtime_profile_digest,
              routing_source_cbor,routing_source_digest,routing_authority_cose,
              routing_authority_content_digest,routing_authority_digest,
              certification_source_cbor,certification_source_digest,certification_authority_cose,
              certification_authority_content_digest,certification_authority_digest,valid_until)
            values($1::text::uuid,$2::text::uuid,$3::text::uuid,$4::text::uuid,$5::text::uuid,
              $6::text::uuid,$7::text::uuid,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,
              $21,$22,$23,$24,to_timestamp($25::double precision/1000.0))
            on conflict(runtime_configuration_generation_id) do nothing"#,
        )
        .bind(&self.participant_id)
        .bind(&self.privacy_domain_id)
        .bind(&input.configuration_work_id)
        .bind(&input.runtime_configuration_generation_id)
        .bind(&input.runtime_target_id)
        .bind(&owner.provider_profile_id)
        .bind(&owner.observation_id)
        .bind(stored_digest(&input.generation_digest))
        .bind(stored_digest(&input.policy_generation_digest))
        .bind(owner.provider_revision)
        .bind(&owner.observation_digest)
        .bind(&built.mrpc_runtime_profile)
        .bind(stored_digest(&built.mrpc_runtime_profile_content_digest))
        .bind(stored_digest(&built.mrpc_runtime_profile_digest))
        .bind(&built.routing_source)
        .bind(stored_digest(&built.routing_source_digest))
        .bind(&built.routing_authority)
        .bind(stored_digest(&built.routing_authority_content_digest))
        .bind(stored_digest(&built.routing_authority_digest))
        .bind(&built.certification_source)
        .bind(stored_digest(&built.certification_source_digest))
        .bind(&built.certification_authority)
        .bind(stored_digest(&built.certification_authority_content_digest))
        .bind(stored_digest(&built.certification_authority_digest))
        .bind((valid_until_ns / 1_000_000) as f64)
        .execute(&mut *transaction)
        .await
        .map_err(|error| {
            eprintln!(
                "{}",
                serde_json::json!({
                    "event": "routing_publication_database_rejected",
                    "stage": "insert",
                    "work_id": input.configuration_work_id,
                    "target_id": input.runtime_target_id,
                    "sqlstate": error.as_database_error().and_then(|e| e.code()).as_deref(),
                })
            );
            "routing publication insert rejected"
        })?;
        let selected = read_in_transaction(
            &mut transaction,
            &input.runtime_configuration_generation_id,
            &self.signer.verifier(),
            &self.profile_signer.verifier(),
            now_ns,
        )
        .await?;
        built.publication_id = selected.publication_id.clone();
        if inserted.rows_affected() == 0 {
            selection::validate_replay(
                &selected,
                &expected_routing,
                &expected_certification,
                now_ns,
            )?;
        } else if selected != built {
            return Err("routing publication replay substitution rejected".into());
        }
        transaction
            .commit()
            .await
            .map_err(|_| "routing publication commit failed")?;
        Ok(selected)
    }

    pub async fn read_current(
        &self,
        runtime_configuration_generation_id: &str,
        now_ns: u64,
    ) -> Result<PublishedRoutingArtifacts, String> {
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(|_| "routing publication read unavailable")?;
        self.set_context(&mut transaction).await?;
        let result = read_in_transaction(
            &mut transaction,
            runtime_configuration_generation_id,
            &self.signer.verifier(),
            &self.profile_signer.verifier(),
            now_ns,
        )
        .await?;
        transaction
            .commit()
            .await
            .map_err(|_| "routing publication read commit failed")?;
        Ok(result)
    }

    async fn set_context(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<(), String> {
        sqlx::query(
            "select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),'ACT-RUNTIME_CONFIGURATION_GENERATIONS_ACTIVATE_RESOURCE-V1',true),openpc.assert_request_context(true)",
        )
        .bind(&self.participant_id)
        .bind(&self.privacy_domain_id)
        .execute(&mut **transaction)
        .await
        .map_err(|_| "routing publication context rejected")?;
        Ok(())
    }

    async fn current_owner(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        input: &GovernedRoutingPublicationInput,
        now_ns: u64,
        provider_override: Option<&str>,
    ) -> Result<CurrentOwner, String> {
        let row = owner_queries::current_owner_row(
            transaction,
            input,
            &self.participant_id,
            &self.privacy_domain_id,
            &self.worker_id,
            provider_override,
            now_ns,
        )
        .await?;
        let observation: Value = row
            .try_get("observation")
            .map_err(|_| "provider observation invalid")?;
        let receipt: Value = row
            .try_get("result_receipt")
            .map_err(|_| "provider qualification receipt invalid")?;
        let connection: ConnectionRecord = serde_json::from_value(
            observation
                .get("connection")
                .cloned()
                .ok_or_else(|| "provider connection observation missing".to_owned())?,
        )
        .map_err(|_| "provider connection observation invalid")?;
        let provider_profile_id: String = row
            .try_get("provider_profile_id")
            .map_err(|_| "provider identity invalid")?;
        if connection.provider_id != provider_profile_id
            || connection.status != ConnectionStatus::Prepared
        {
            return Err("provider connection observation stale".into());
        }
        let provider_artifact_cbor = receipt_bytes(&receipt, "artifactCbor")?;
        let provider_artifact_digest = receipt
            .get("artifactDigest")
            .and_then(Value::as_str)
            .ok_or_else(|| "provider artifact digest missing".to_owned())?
            .to_owned();
        let profile = qualify_provider_profile(&provider_artifact_cbor, &provider_artifact_digest)
            .map_err(|_| "provider qualification artifact rejected")?;
        let provider_chain_id: String = row
            .try_get("provider_chain_id")
            .map_err(|_| "provider chain identity invalid")?;
        if profile.provider_instance_id.is_empty() {
            return Err("provider route instance unsupported".into());
        }
        if profile.chain_id != provider_chain_id {
            return Err("provider route chain unsupported".into());
        }
        if profile.route_plan != pc_provider_api::RoutePlanDraftV1::SingleExact {
            return Err("provider route plan unsupported".into());
        }
        if profile.read_retry_budget != 0 {
            return Err("provider route retry unsupported".into());
        }
        let governed_write =
            profile.idempotency == pc_provider_api::IdempotencyClass::GovernedWrite;
        let stateful = profile.idempotency == pc_provider_api::IdempotencyClass::StatefulSession;
        if governed_write {
            // Ordinary contract submission does not deploy a contract. Require
            // trace/code/nonce acquisition only for selected deployment rules.
            if !input.deployment_policies.is_empty() {
                deployment::validate_profile(&profile)?;
            }
            if !input.write_runtime_binding_ids.is_empty()
                && !profile.method_data_classes.iter().any(|pair| {
                    pair.method == "eth_sendRawTransaction" && pair.data_class == "transaction"
                })
            {
                return Err("qualified contract submission provider methods unavailable".into());
            }
            if input.deployment_policies.is_empty() && input.write_runtime_binding_ids.is_empty() {
                return Err("governed write routing selection missing".into());
            }
        } else if stateful {
            if input.visibility_resources.is_empty()
                || input.visibility_resources.iter().any(|resource| {
                    !matches!(
                        resource.selector,
                        pc_policy_core::visibility_policy::VisibilitySelector::Event { .. }
                    )
                })
                || observation.get("probe_scope").and_then(Value::as_str)
                    != Some(openpc_multi_rpc::provider_connection::websocket_probe::WSS_CONNECTIVITY_PROBE_SCOPE)
                || observation.get("admission_scope").and_then(Value::as_str) != Some("BOUNDED_QA")
            {
                return Err("WSS qualification scope rejected".into());
            }
        } else if profile.idempotency != pc_provider_api::IdempotencyClass::IdempotentRead
            || (input.read_runtime_binding_ids.is_empty() && input.visibility_resources.is_empty())
        {
            return Err("read routing selection missing".into());
        }
        if !supports_read_requirements(&profile, !input.read_runtime_binding_ids.is_empty(), &[]) {
            return Err("provider route data class unsupported".into());
        }
        if !governed_write
            && !stateful
            && !supports_read_requirements(
                &profile,
                !input.read_runtime_binding_ids.is_empty(),
                &input.visibility_resources,
            )
        {
            return Err("provider read requirements unsupported".into());
        }

        if (!governed_write || !input.read_runtime_binding_ids.is_empty())
            && profile.response_schema_digest
                != openpc_runtime_agent::provider_response::call_result_response_schema_digest()
        {
            return Err("provider route response schema unsupported".into());
        }
        if (!governed_write || !input.read_runtime_binding_ids.is_empty())
            && profile.normalization_rule_digest
                != openpc_runtime_agent::provider_response::call_result_normalization_rule_digest()
        {
            return Err("provider route normalization unsupported".into());
        }
        let valid_until_ms: i64 = row
            .try_get("observation_valid_until_ms")
            .map_err(|_| "provider observation validity invalid")?;
        Ok(CurrentOwner {
            provider_profile_id,
            provider_chain_id,
            provider_revision: row
                .try_get("provider_revision")
                .map_err(|_| "provider revision invalid")?,
            observation_id: row
                .try_get("observation_id")
                .map_err(|_| "provider observation identity invalid")?,
            observation_digest: row
                .try_get("observation_digest")
                .map_err(|_| "provider observation digest invalid")?,
            observation_valid_until_ms: u64::try_from(valid_until_ms)
                .map_err(|_| "provider observation validity invalid")?,
            provider_artifact_digest,
            provider_artifact_cbor,
            connection,
            risk_class: row
                .try_get(if governed_write {
                    "deployment_risk_class"
                } else {
                    "risk_class"
                })
                .map_err(|_| "runtime route risk class unavailable")?,
            read_risk_class: if input.read_runtime_binding_ids.is_empty() {
                None
            } else {
                Some(
                    row.try_get("risk_class")
                        .map_err(|_| "runtime read route risk class unavailable")?,
                )
            },
            governed_write,
            stateful,
        })
    }

    async fn validate_bindings(
        &self,
        transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        input: &GovernedRoutingPublicationInput,
        owner: &CurrentOwner,
    ) -> Result<String, String> {
        let profile = qualify_provider_profile(
            &owner.provider_artifact_cbor,
            &owner.provider_artifact_digest,
        )
        .map_err(|_| "provider route profile rejected")?;
        if profile.chain_id != owner.provider_chain_id {
            return Err("provider route profile chain substituted".into());
        }
        if owner.governed_write {
            deployment::validate_bindings(
                transaction,
                input,
                &profile,
                &self.participant_id,
                &self.privacy_domain_id,
            )
            .await?;
        }
        let mut environment = None;
        if !owner.governed_write {
            for resource in &input.visibility_resources {
                use pc_policy_core::visibility_policy::VisibilitySelector;
                let (id, revision) = match &resource.selector {
                    VisibilitySelector::Event {
                        runtime_binding_id,
                        binding_revision,
                        ..
                    }
                    | VisibilitySelector::Transaction {
                        runtime_binding_id,
                        binding_revision,
                    }
                    | VisibilitySelector::Receipt {
                        runtime_binding_id,
                        binding_revision,
                    } => (runtime_binding_id, binding_revision),
                    _ => return Err("visibility route selector rejected".into()),
                };
                let expected = resource
                    .contract_binding
                    .as_ref()
                    .ok_or("visibility route binding absent")?;
                if resource.participant_id != self.participant_id
                    || resource.privacy_domain_id != self.privacy_domain_id
                    || expected.chain_id != profile.chain_id
                    || expected.network_id != profile.network_id
                    || expected.genesis_digest != profile.genesis_hash
                {
                    return Err("visibility route scope rejected".into());
                }
                let current: (Value,) = sqlx::query_as(r#"select jsonb_build_object(
                    'chainId',b.chain_id,'networkId',b.network_id,'genesisDigest',b.genesis_digest,
                    'contractAddress',b.contract_address,'codeDigest',b.code_digest,'abiDigest',a.abi_digest,'canonicalAbi',a.canonical_abi)
                    from control.contract_runtime_binding b join control.abi_artifact a
                      on a.abi_artifact_id=b.abi_artifact_id and a.participant_id=b.participant_id and a.privacy_domain_id=b.privacy_domain_id
                    where b.runtime_binding_id=$1::text::uuid and b.revision=$2::text::bigint and b.state='BOUND'
                      and b.participant_id=$3::text::uuid and b.privacy_domain_id=$4::text::uuid for share of b,a"#)
                    .bind(id).bind(revision).bind(&self.participant_id).bind(&self.privacy_domain_id)
                    .fetch_one(&mut **transaction).await.map_err(|_|"visibility route binding unavailable")?;
                if current.0
                    != serde_json::to_value(expected)
                        .map_err(|_| "visibility route binding invalid")?
                {
                    return Err("visibility route binding changed".into());
                }
                environment = Some(format!(
                    "{}:{}:{}",
                    profile.chain_id, profile.network_id, profile.genesis_hash
                ));
            }
        }
        // Authenticate every selected binding independently; a write-capable
        // provider cannot lend its authority to an unchecked read binding.
        for (bindings, effect) in [
            (&input.read_runtime_binding_ids, "READ"),
            (&input.write_runtime_binding_ids, "WRITE"),
        ] {
            if effect == "WRITE" && !owner.governed_write && !bindings.is_empty() {
                return Err("qualified write provider required".into());
            }
            for binding in bindings {
                let row = sqlx::query(
                r#"select b.chain_id,b.network_id,b.genesis_digest
                  from control.contract_runtime_binding b
                  where b.runtime_binding_id=$1::text::uuid and b.participant_id=$2::text::uuid
                    and b.privacy_domain_id=$3::text::uuid and b.state='BOUND'
                    and exists(select 1 from control.contract_method_policy m
                      where m.runtime_binding_id=b.runtime_binding_id
                        and m.participant_id=b.participant_id and m.privacy_domain_id=b.privacy_domain_id
                        and m.abi_artifact_id=b.abi_artifact_id and m.effect=$4
                        and m.state='ACTIVE' and 'LOCAL'=any(m.environments))"#,
            )
            .bind(binding)
            .bind(&self.participant_id)
            .bind(&self.privacy_domain_id)
            .bind(effect)
            .fetch_one(&mut **transaction)
            .await
            .map_err(|_| "governed contract binding unavailable")?;
                let chain_id: String = row.try_get("chain_id").map_err(|_| "chain id invalid")?;
                let network_id: String = row
                    .try_get("network_id")
                    .map_err(|_| "network id invalid")?;
                let genesis_digest: String = row
                    .try_get("genesis_digest")
                    .map_err(|_| "genesis digest invalid")?;
                if chain_id != profile.chain_id
                    || network_id != profile.network_id
                    || genesis_digest != profile.genesis_hash
                {
                    return Err("governed contract binding chain mismatch".into());
                }
                let current = format!("{chain_id}:{network_id}:{genesis_digest}");
                if environment
                    .replace(current.clone())
                    .is_some_and(|old| old != current)
                {
                    return Err("cross-chain route publication rejected".into());
                }
            }
        }
        if owner.governed_write && !input.deployment_policies.is_empty() {
            Ok(format!(
                "{}:{}:{}",
                profile.chain_id, profile.network_id, profile.genesis_hash
            ))
        } else {
            environment.ok_or_else(|| "governed contract binding set empty".into())
        }
    }
}

fn validate_input(input: &GovernedRoutingPublicationInput, now_ns: u64) -> Result<(), String> {
    if now_ns == 0
        || input.runtime_generation == 0
        || (input.read_runtime_binding_ids.is_empty()
            && input.visibility_resources.is_empty()
            && input.write_runtime_binding_ids.is_empty()
            && input.deployment_policies.is_empty())
        || input.read_runtime_binding_ids.len()
            + input.visibility_resources.len()
            + 2 * (input.write_runtime_binding_ids.len() + input.deployment_policies.len())
            > 256
    {
        return Err("routing publication input rejected".into());
    }
    let ids = input
        .read_runtime_binding_ids
        .iter()
        .collect::<BTreeSet<_>>();
    for resource in &input.visibility_resources {
        resource
            .contract_binding
            .as_ref()
            .ok_or("visibility route binding absent")?
            .digest()
            .map_err(runtime_error)?;
    }
    if ids.len() != input.read_runtime_binding_ids.len()
        || input
            .write_runtime_binding_ids
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != input.write_runtime_binding_ids.len()
        || input
            .deployment_policies
            .iter()
            .any(|p| p.validate().is_err())
        || input
            .deployment_policies
            .iter()
            .map(|p| &p.deployment_policy_id)
            .collect::<BTreeSet<_>>()
            .len()
            != input.deployment_policies.len()
        || input.deployment_policies.iter().any(|p| {
            ids.contains(&p.deployment_policy_id)
                || input
                    .write_runtime_binding_ids
                    .contains(&p.deployment_policy_id)
        })
        || input
            .required_facts
            .iter()
            .map(|fact| &fact.candidate_id)
            .collect::<BTreeSet<_>>()
            .len()
            != input.required_facts.len()
    {
        return Err("routing publication input duplicates".into());
    }
    if input.required_facts.is_empty() {
        Ok(())
    } else {
        pc_policy_core::semantics::validate_fact_references(&input.required_facts)
            .map_err(|_| "routing publication facts rejected".to_owned())
    }
}

pub fn build_publication(
    signer: &RuntimeWireSigner,
    signer_id: &str,
    routing: RoutingSnapshotSource,
    certification: ProviderCertificationSource,
    mrpc_runtime_profile: Vec<u8>,
    mrpc_runtime_profile_digest: Digest,
    now_ns: u64,
) -> Result<PublishedRoutingArtifacts, String> {
    let routing_source = pc_cbor_1(&routing);
    let certification_source = pc_cbor_1(&certification);
    let routing_header = AuthorityArtifact {
        artifact_id: ROUTING_ARTIFACT_ID.into(),
        artifact_version: routing.runtime_generation,
        artifact_class: 1,
        source_media_type: "application/cbor".into(),
        source_content_sha256: Digest::of(&routing_source),
        definition_digest: Digest::of(ROUTING_DEFINITION),
        issued_at_ns: now_ns,
        signer_id: signer_id.into(),
    };
    let certification_header = AuthorityArtifact {
        artifact_id: CERTIFICATION_ARTIFACT_ID.into(),
        artifact_version: certification.runtime_generation,
        artifact_class: 1,
        source_media_type: "application/cbor".into(),
        source_content_sha256: Digest::of(&certification_source),
        definition_digest: Digest::of(CERTIFICATION_DEFINITION),
        issued_at_ns: now_ns,
        signer_id: signer_id.into(),
    };
    let routing_authority = signer
        .sign_authority_artifact(&routing_header)
        .map_err(runtime_error)?;
    let certification_authority = signer
        .sign_authority_artifact(&certification_header)
        .map_err(runtime_error)?;
    Ok(PublishedRoutingArtifacts {
        publication_id: String::new(),
        mrpc_runtime_profile_content_digest: Digest::of(&mrpc_runtime_profile),
        mrpc_runtime_profile_digest,
        mrpc_runtime_profile,
        routing_source_digest: routing_header.source_content_sha256.clone(),
        routing_authority_content_digest: Digest::of(&routing_authority),
        routing_authority_digest: routing_header.semantic_digest().map_err(runtime_error)?,
        routing_source,
        routing_authority,
        certification_source_digest: certification_header.source_content_sha256.clone(),
        certification_authority_content_digest: Digest::of(&certification_authority),
        certification_authority_digest: certification_header
            .semantic_digest()
            .map_err(runtime_error)?,
        certification_source,
        certification_authority,
    })
}

async fn read_in_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    generation_id: &str,
    verifier: &RuntimeWireVerifier,
    profile_verifier: &pc_policy_core::runtime_wire::Verifier,
    now_ns: u64,
) -> Result<PublishedRoutingArtifacts, String> {
    let row = sqlx::query(
        r#"select p.runtime_route_publication_id::text,p.mrpc_runtime_profile_cose,
          p.mrpc_runtime_profile_content_digest,p.mrpc_runtime_profile_digest,p.routing_source_cbor,
          p.routing_source_digest,p.routing_authority_cose,p.routing_authority_content_digest,
          p.routing_authority_digest,p.certification_source_cbor,p.certification_source_digest,
          p.certification_authority_cose,p.certification_authority_content_digest,
          p.certification_authority_digest
        from control.runtime_route_publication p
        join control.runtime_configuration_generation g
          on g.runtime_configuration_generation_id=p.runtime_configuration_generation_id
         and g.participant_id=p.participant_id and g.privacy_domain_id=p.privacy_domain_id
         and g.runtime_target_id=p.runtime_target_id and g.provider_profile_id=p.provider_profile_id
         and g.generation_digest=p.generation_digest
         and g.policy_generation_digest=p.policy_generation_digest
        join control.runtime_target t on t.runtime_target_id=p.runtime_target_id
         and t.participant_id=p.participant_id and t.privacy_domain_id=p.privacy_domain_id
        join control.provider_profile provider on provider.provider_profile_id=p.provider_profile_id
         and provider.participant_id=p.participant_id and provider.privacy_domain_id=p.privacy_domain_id
         and provider.revision=p.provider_revision and provider.state in ('QUALIFIED','ACTIVE')
        cross join lateral openpc.current_provider_evidence(provider.provider_profile_id,
          provider.behavior_fingerprint,NULL,p.qualification_observation_id) o
        left join control.runtime_activation_observation activation
          on activation.configuration_work_id=p.configuration_work_id
         and activation.runtime_configuration_generation_id=p.runtime_configuration_generation_id
         and activation.runtime_target_id=p.runtime_target_id
         and activation.generation_digest=p.generation_digest
        where p.runtime_configuration_generation_id=$1::text::uuid
          and p.valid_until>to_timestamp($2::double precision/1000000000.0)
          and o.evidence_digest=p.qualification_observation_digest
          and o.valid_until>=p.valid_until
          and ((g.state='ACTIVATING' and t.desired_generation_digest=g.generation_digest)
            or (g.state='ACTIVE' and activation.capsule_digest=t.active_generation_digest))"#,
    )
    .bind(generation_id)
    .bind(now_ns as f64)
    .fetch_one(&mut **transaction)
    .await
    .map_err(|_| "current routing publication unavailable")?;
    let result = PublishedRoutingArtifacts {
        publication_id: row
            .try_get("runtime_route_publication_id")
            .map_err(row_error)?,
        mrpc_runtime_profile: row
            .try_get("mrpc_runtime_profile_cose")
            .map_err(row_error)?,
        mrpc_runtime_profile_content_digest: parse_stored_digest(
            &row.try_get::<String, _>("mrpc_runtime_profile_content_digest")
                .map_err(row_error)?,
        )?,
        mrpc_runtime_profile_digest: parse_stored_digest(
            &row.try_get::<String, _>("mrpc_runtime_profile_digest")
                .map_err(row_error)?,
        )?,
        routing_source: row.try_get("routing_source_cbor").map_err(row_error)?,
        routing_source_digest: parse_stored_digest(
            &row.try_get::<String, _>("routing_source_digest")
                .map_err(row_error)?,
        )?,
        routing_authority: row.try_get("routing_authority_cose").map_err(row_error)?,
        routing_authority_content_digest: parse_stored_digest(
            &row.try_get::<String, _>("routing_authority_content_digest")
                .map_err(row_error)?,
        )?,
        routing_authority_digest: parse_stored_digest(
            &row.try_get::<String, _>("routing_authority_digest")
                .map_err(row_error)?,
        )?,
        certification_source: row
            .try_get("certification_source_cbor")
            .map_err(row_error)?,
        certification_source_digest: parse_stored_digest(
            &row.try_get::<String, _>("certification_source_digest")
                .map_err(row_error)?,
        )?,
        certification_authority: row
            .try_get("certification_authority_cose")
            .map_err(row_error)?,
        certification_authority_content_digest: parse_stored_digest(
            &row.try_get::<String, _>("certification_authority_content_digest")
                .map_err(row_error)?,
        )?,
        certification_authority_digest: parse_stored_digest(
            &row.try_get::<String, _>("certification_authority_digest")
                .map_err(row_error)?,
        )?,
    };
    verify_readback(&result, verifier, profile_verifier)?;
    let certification =
        decode_canonical::<ProviderCertificationSource>(&result.certification_source)?;
    owner_queries::require_current_certifications(
        transaction,
        generation_id,
        &certification,
        now_ns,
    )
    .await?;
    Ok(result)
}

fn verify_readback(
    result: &PublishedRoutingArtifacts,
    verifier: &RuntimeWireVerifier,
    profile_verifier: &pc_policy_core::runtime_wire::Verifier,
) -> Result<(), String> {
    if Digest::of(&result.mrpc_runtime_profile) != result.mrpc_runtime_profile_content_digest
        || Digest::of(&result.routing_source) != result.routing_source_digest
        || Digest::of(&result.routing_authority) != result.routing_authority_content_digest
        || Digest::of(&result.certification_source) != result.certification_source_digest
        || Digest::of(&result.certification_authority)
            != result.certification_authority_content_digest
    {
        return Err("routing publication content digest rejected".into());
    }
    let mrpc_profile = MrpcRuntimeProfile::verify(profile_verifier, &result.mrpc_runtime_profile)
        .map_err(runtime_error)?;
    if mrpc_profile.semantic_digest().map_err(runtime_error)? != result.mrpc_runtime_profile_digest
        || mrpc_profile.capability_registry_digest
            != openpc_runtime_agent::provider_response::call_result_disclosure_policy_digest()
    {
        return Err("routing publication runtime profile rejected".into());
    }
    let routing = verifier
        .verify_authority_artifact(&result.routing_authority)
        .map_err(runtime_error)?;
    let certification = verifier
        .verify_authority_artifact(&result.certification_authority)
        .map_err(runtime_error)?;
    if routing.artifact_id != ROUTING_ARTIFACT_ID
        || routing.source_content_sha256 != result.routing_source_digest
        || routing.definition_digest != Digest::of(ROUTING_DEFINITION)
        || routing.semantic_digest().map_err(runtime_error)? != result.routing_authority_digest
        || certification.artifact_id != CERTIFICATION_ARTIFACT_ID
        || certification.source_content_sha256 != result.certification_source_digest
        || certification.definition_digest != Digest::of(CERTIFICATION_DEFINITION)
        || certification.semantic_digest().map_err(runtime_error)?
            != result.certification_authority_digest
    {
        return Err("routing publication authority rejected".into());
    }
    let routing = decode_canonical::<RoutingSnapshotSource>(&result.routing_source)?;
    let certification =
        decode_canonical::<ProviderCertificationSource>(&result.certification_source)?;
    if routing.mrpc_runtime_profile_digest != result.mrpc_runtime_profile_digest
        || certification.mrpc_runtime_profile_digest != result.mrpc_runtime_profile_digest
    {
        return Err("routing publication runtime profile substitution rejected".into());
    }
    Ok(())
}

fn observation_assignments(
    mut assignments: Vec<(String, &'static str, u64, u64)>,
    historical_bindings: &[String],
) -> Result<Vec<(String, &'static str, u64, u64)>, String> {
    for binding in historical_bindings {
        let route = (binding.clone(), "eth_getTransactionReceipt", 4, 4);
        if !assignments.contains(&route) {
            assignments.push(route);
        }
    }
    if assignments.len() > 256 {
        return Err("routing publication assignment capacity rejected".into());
    }
    Ok(assignments)
}

fn selected_assignments(
    input: &GovernedRoutingPublicationInput,
    governed_write: bool,
) -> Vec<(String, &'static str, u64, u64)> {
    if governed_write {
        input
            .write_runtime_binding_ids
            .iter()
            .chain(
                input
                    .deployment_policies
                    .iter()
                    .map(|p| &p.deployment_policy_id),
            )
            .flat_map(|binding| {
                [
                    (binding.clone(), "eth_sendRawTransaction", 4, 3),
                    (binding.clone(), "eth_getTransactionReceipt", 4, 4),
                ]
            })
            .chain(
                input
                    .read_runtime_binding_ids
                    .iter()
                    .map(|id| (id.clone(), "eth_call", 1, 1)),
            )
            .collect()
    } else {
        input
            .read_runtime_binding_ids
            .iter()
            .map(|id| (id.clone(), "eth_call", 1, 1))
            .chain(visibility_assignments(input))
            .collect()
    }
}

fn visibility_assignments(
    input: &GovernedRoutingPublicationInput,
) -> Vec<(String, &'static str, u64, u64)> {
    input
        .visibility_resources
        .iter()
        .filter_map(|resource| {
            let (method, _) = read_methods::visibility_read_method(&resource.selector)?;
            Some((resource.selector.resource_id().into(), method, 1, 1))
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) use openpc_multi_rpc::runtime_profile::{
    MIXED_RUNTIME_PROFILE_ID, PTV_RUNTIME_PROFILE_ID,
};

fn governed_mrpc_profile_for_selection(
    signer_id: &str,
    governed_write: bool,
    input: &GovernedRoutingPublicationInput,
) -> Result<MrpcRuntimeProfile, String> {
    let mut profile = governed_mrpc_profile(signer_id, governed_write)?;
    // Invoked only after current_owner/validate_bindings authenticate the
    // selected sources. Provider write capability alone never enables a read.
    if governed_write
        && (!input.read_runtime_binding_ids.is_empty() || !input.visibility_resources.is_empty())
        && (!input.write_runtime_binding_ids.is_empty() || !input.deployment_policies.is_empty())
    {
        if input.read_provider.is_some() {
            profile.profile_id = PTV_RUNTIME_PROFILE_ID.into();
            profile.coherence_rules_digest =
                Digest::of(b"openpc.mrpc.coherence.ptv-read-and-submission.v1");
        } else {
            profile.profile_id = MIXED_RUNTIME_PROFILE_ID.into();
            profile.coherence_rules_digest =
                Digest::of(b"openpc.mrpc.coherence.hash-pinned-call-and-submission.v1");
        }
    }
    if input.event_provider.is_some() {
        use openpc_multi_rpc::runtime_profile::*;
        if !input.visibility_resources.iter().any(|resource| {
            matches!(
                resource.selector,
                pc_policy_core::visibility_policy::VisibilitySelector::Event { .. }
            )
        }) {
            return Err("event profile requires an admitted event selector".into());
        }
        if governed_write
            && (!input.write_runtime_binding_ids.is_empty()
                || !input.deployment_policies.is_empty())
        {
            profile.profile_id = EVENT_HTTP_SUBMISSION_RUNTIME_PROFILE_ID.into();
            profile.coherence_rules_digest = Digest::of(EVENT_HTTP_SUBMISSION_COHERENCE_DEFINITION);
        } else {
            profile.profile_id = EVENT_HTTP_RUNTIME_PROFILE_ID.into();
            profile.coherence_rules_digest = Digest::of(EVENT_HTTP_COHERENCE_DEFINITION);
        }
    }
    Ok(profile)
}

fn governed_mrpc_profile(signer_id: &str, deployment: bool) -> Result<MrpcRuntimeProfile, String> {
    if signer_id.is_empty() || signer_id.len() > 160 {
        return Err("routing runtime profile signer rejected".into());
    }
    Ok(MrpcRuntimeProfile {
        profile_id: if deployment {
            "openpc-r1-single-exact-deployment"
        } else {
            "openpc-r1-single-exact-state-call"
        }
        .into(),
        capability_registry_digest:
            openpc_runtime_agent::provider_response::call_result_disclosure_policy_digest(),
        endpoint_role_rules_digest: Digest::of(b"openpc.mrpc.endpoint-role.single-exact.v1"),
        coherence_rules_digest: if deployment {
            Digest::of(b"openpc.mrpc.coherence.hash-pinned-deployment.v1")
        } else {
            Digest::of(b"openpc.mrpc.coherence.hash-pinned-state-call.v1")
        },
        signer_id: signer_id.into(),
    })
}

fn decode_canonical<T: serde::de::DeserializeOwned + serde::Serialize>(
    bytes: &[u8],
) -> Result<T, String> {
    let value: T = ciborium::de::from_reader(bytes)
        .map_err(|_| "routing publication source invalid".to_owned())?;
    if pc_cbor_1(&value) != bytes {
        return Err("routing publication source noncanonical".into());
    }
    Ok(value)
}

fn receipt_bytes(receipt: &Value, field: &str) -> Result<Vec<u8>, String> {
    receipt
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("provider receipt {field} missing"))?
        .iter()
        .map(|value| {
            value
                .as_u64()
                .and_then(|byte| u8::try_from(byte).ok())
                .ok_or_else(|| format!("provider receipt {field} invalid"))
        })
        .collect()
}

fn stored_digest(value: &Digest) -> String {
    format!("sha256:{}", value.as_str())
}

fn parse_stored_digest(value: &str) -> Result<Digest, String> {
    Digest::parse(
        value
            .strip_prefix("sha256:")
            .ok_or_else(|| "stored routing digest invalid".to_owned())?,
    )
    .map_err(runtime_error)
}

fn runtime_error(_: RuntimeError) -> String {
    "routing publication cryptographic validation failed".into()
}

fn row_error(_: sqlx::Error) -> String {
    "routing publication row invalid".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handed_off_policy_retains_observation_without_renewing_submission() {
        let current = vec![
            ("renewed".into(), "eth_sendRawTransaction", 4, 3),
            ("renewed".into(), "eth_getTransactionReceipt", 4, 4),
        ];
        let routes = observation_assignments(
            current,
            &["expired".into(), "renewed".into(), "expired".into()],
        )
        .unwrap();
        assert_eq!(routes.len(), 3);
        assert_eq!(
            routes[2],
            ("expired".into(), "eth_getTransactionReceipt", 4, 4)
        );
        assert!(!routes.iter().any(|r| r.0 == "expired" && r.3 == 3));
        assert!(observation_assignments(routes.clone(), &[]) == Ok(routes));
        let overflow = (0..257).map(|i| format!("old-{i}")).collect::<Vec<_>>();
        assert!(observation_assignments(Vec::new(), &overflow).is_err());
    }

    #[test]
    fn signed_publication_rejects_substituted_source_authority_and_key() {
        let signer = RuntimeWireSigner::from_secret_bytes([21; 32]).unwrap();
        let profile_signer = ProfileSigner::from_secret_bytes([21; 32]).unwrap();
        let profile = governed_mrpc_profile("publisher", false).unwrap();
        let profile_digest = profile.semantic_digest().unwrap();
        let signed_profile = profile.sign(&profile_signer).unwrap();
        let facts = vec![FactReference {
            candidate_id: "candidate".into(),
            generation_id: "generation".into(),
            fact_digest: format!("sha256:{}", Digest::of(b"fact").as_str()),
        }];
        let routing = RoutingSnapshotSource {
            version: 1,
            participant_id: "participant".into(),
            privacy_domain_id: "privacy".into(),
            target_id: "target".into(),
            runtime_generation: 7,
            policy_generation_digest: Digest::of(b"policy"),
            mrpc_runtime_profile_digest: profile_digest.clone(),
            assignments: vec![RoutingAssignment {
                runtime_binding_id: "018f0000-0000-7000-8000-000000000101".into(),
                method: "eth_call".into(),
                risk_class: "LOW".into(),
                provider_profile_id: "provider".into(),
                endpoint_id: "endpoint".into(),
                endpoint_role: 1,
                purpose: 1,
                chain_environment_id: "chain".into(),
                canonical_generation: 7,
                invalidation_generation: 7,
                coherence_group_digest: Digest::of(b"coherence"),
                valid_until_ns: 20,
                required_facts: facts.clone(),
            }],
        };
        let certification = ProviderCertificationSource {
            version: 1,
            participant_id: "participant".into(),
            privacy_domain_id: "privacy".into(),
            target_id: "target".into(),
            runtime_generation: 7,
            policy_generation_digest: Digest::of(b"policy"),
            mrpc_runtime_profile_digest: profile_digest.clone(),
            certifications: vec![ProviderCertification {
                provider_profile_id: "provider".into(),
                provider_artifact_digest: Digest::of(b"profile"),
                provider_profile_cbor: vec![1],
                endpoint_id: "endpoint".into(),
                connection_configuration_digest: Digest::of(b"connection"),
                valid_from_ns: 1,
                valid_until_ns: 20,
                required_facts: facts,
            }],
        };
        let publication = build_publication(
            &signer,
            "publisher",
            routing,
            certification,
            signed_profile,
            profile_digest,
            1,
        )
        .unwrap();
        verify_readback(&publication, &signer.verifier(), &profile_signer.verifier()).unwrap();
        for changed in 0..3 {
            let mut altered = publication.clone();
            match changed {
                0 => altered.routing_source.push(0),
                1 => altered.certification_authority.push(0),
                _ => {
                    assert!(
                        verify_readback(
                            &altered,
                            &RuntimeWireSigner::from_secret_bytes([22; 32])
                                .unwrap()
                                .verifier(),
                            &profile_signer.verifier(),
                        )
                        .is_err()
                    );
                    continue;
                }
            }
            assert!(
                verify_readback(&altered, &signer.verifier(), &profile_signer.verifier()).is_err()
            );
        }
    }

    #[test]
    fn publication_input_rejects_partial_duplicate_and_unsupported_sets() {
        let baseline = GovernedRoutingPublicationInput {
            visibility_resources: Vec::new(),
            configuration_work_id: "work".into(),
            runtime_configuration_generation_id: "generation".into(),
            runtime_target_id: "target".into(),
            runtime_generation: 1,
            generation_digest: Digest::of(b"generation"),
            policy_generation_digest: Digest::of(b"policy"),
            read_runtime_binding_ids: vec!["binding".into()],
            write_runtime_binding_ids: Vec::new(),
            deployment_policies: Vec::new(),
            required_facts: vec![FactReference {
                candidate_id: "candidate".into(),
                generation_id: "generation".into(),
                fact_digest: format!("sha256:{}", Digest::of(b"fact").as_str()),
            }],
        };
        assert!(validate_input(&baseline, 1).is_ok());
        for changed in 0..3 {
            let mut input = baseline.clone();
            match changed {
                0 => input.runtime_generation = 0,
                1 => input.read_runtime_binding_ids.clear(),
                2 => input.read_runtime_binding_ids.push("binding".into()),
                _ => unreachable!(),
            }
            assert!(validate_input(&input, 1).is_err());
        }
        let mut factless = baseline.clone();
        factless.required_facts.clear();
        assert!(validate_input(&factless, 1).is_ok());
        let mut malformed_fact = baseline.clone();
        malformed_fact.required_facts[0].fact_digest = "not-a-digest".into();
        assert!(validate_input(&malformed_fact, 1).is_err());
        let mut write = baseline.clone();
        write.read_runtime_binding_ids.clear();
        write.write_runtime_binding_ids.push("binding".into());
        assert!(validate_input(&write, 1).is_ok());
        assert_eq!(
            selected_assignments(&write, true),
            vec![
                ("binding".into(), "eth_sendRawTransaction", 4, 3),
                ("binding".into(), "eth_getTransactionReceipt", 4, 4),
            ]
        );
        // A read-only provider cannot acquire a write route merely because its
        // capsule contains that method. Observation remains a separate purpose.
        assert!(selected_assignments(&write, false).is_empty());
        write.read_runtime_binding_ids.push("binding".into());
        assert!(validate_input(&write, 1).is_ok());
        assert_eq!(
            selected_assignments(&write, false),
            vec![("binding".into(), "eth_call", 1, 1),]
        );
        assert_eq!(
            selected_assignments(&write, true),
            vec![
                ("binding".into(), "eth_sendRawTransaction", 4, 3),
                ("binding".into(), "eth_getTransactionReceipt", 4, 4),
                ("binding".into(), "eth_call", 1, 1),
            ]
        );
        write.write_runtime_binding_ids.push("binding".into());
        assert!(validate_input(&write, 1).is_err());

        // Standalone response policies need real read routes without inventing
        // an invocation policy or granting the submission/observation purposes.
        let mut visibility = baseline.clone();
        visibility.read_runtime_binding_ids.clear();
        visibility.visibility_resources.push(serde_json::from_value(serde_json::json!({
            "participantId":"participant","privacyDomainId":"privacy",
            "selector":{"kind":"RECEIPT","runtimeBindingId":"018f0000-0000-7000-8000-000000000191","bindingRevision":"1"},
            "availableFields":[],"contractBinding":{
                "chainId":"1","networkId":"test","genesisDigest":format!("sha256:{}",Digest::of("genesis").as_str()),
                "contractAddress":format!("0x{}","11".repeat(20)),"codeDigest":format!("sha256:{}",Digest::of("code").as_str()),
                "abiDigest":format!("sha256:{}",Digest::of("abi").as_str()),"canonicalAbi":[]
            }
        })).unwrap());
        assert!(validate_input(&visibility, 1).is_ok());
        assert_eq!(
            selected_assignments(&visibility, false),
            vec![(
                "018f0000-0000-7000-8000-000000000191".into(),
                "eth_getTransactionReceipt",
                1,
                1
            )]
        );
        assert!(selected_assignments(&visibility, true).is_empty());
        visibility.visibility_resources[0].contract_binding = None;
        assert!(validate_input(&visibility, 1).is_err());
    }
    fn mixed_test_input(read: bool, write: bool) -> GovernedRoutingPublicationInput {
        GovernedRoutingPublicationInput {
            configuration_work_id: "work".into(),
            runtime_configuration_generation_id: "generation".into(),
            runtime_target_id: "target".into(),
            runtime_generation: 1,
            generation_digest: Digest::of(b"generation"),
            policy_generation_digest: Digest::of(b"policy"),
            read_runtime_binding_ids: if read { vec!["reader".into()] } else { vec![] },
            write_runtime_binding_ids: if write { vec!["writer".into()] } else { vec![] },
            deployment_policies: vec![],
            visibility_resources: vec![],
            required_facts: vec![],
        }
    }

    #[test]
    fn mixed_profile_requires_selected_reads_and_writes_and_preserves_legacy_signed_bytes() {
        let signer = ProfileSigner::from_secret_bytes([21; 32]).unwrap();
        for (input, write_provider) in [
            (mixed_test_input(true, false), false),
            (mixed_test_input(false, true), true),
        ] {
            let original = governed_mrpc_profile("publisher", write_provider).unwrap();
            let selected =
                governed_mrpc_profile_for_selection("publisher", write_provider, &input).unwrap();
            assert_eq!(
                selected.sign(&signer).unwrap(),
                original.sign(&signer).unwrap()
            );
        }
        let mixed =
            governed_mrpc_profile_for_selection("publisher", true, &mixed_test_input(true, true))
                .unwrap();
        assert_eq!(mixed.profile_id, MIXED_RUNTIME_PROFILE_ID);
        assert_eq!(
            MrpcRuntimeProfile::verify(&signer.verifier(), &mixed.sign(&signer).unwrap()).unwrap(),
            mixed
        );
        assert_ne!(
            mixed.semantic_digest().unwrap(),
            governed_mrpc_profile("publisher", true)
                .unwrap()
                .semantic_digest()
                .unwrap()
        );
        assert_ne!(
            governed_mrpc_profile_for_selection("publisher", true, &mixed_test_input(false, true))
                .unwrap()
                .profile_id,
            MIXED_RUNTIME_PROFILE_ID
        );
        assert_ne!(
            governed_mrpc_profile_for_selection("publisher", true, &mixed_test_input(true, false))
                .unwrap()
                .profile_id,
            MIXED_RUNTIME_PROFILE_ID
        );
    }

    #[test]
    fn mixed_routes_retain_write_pairs_and_select_only_the_declared_read_binding() {
        let pure = selected_assignments(&mixed_test_input(false, true), true);
        assert_eq!(
            pure,
            vec![
                ("writer".into(), "eth_sendRawTransaction", 4, 3),
                ("writer".into(), "eth_getTransactionReceipt", 4, 4)
            ]
        );
        let mixed = selected_assignments(&mixed_test_input(true, true), true);
        assert_eq!(&mixed[..2], &pure);
        assert_eq!(mixed[2], ("reader".into(), "eth_call", 1, 1));
        assert_eq!(mixed.len(), 3);
        assert!(!mixed.iter().any(|route| route.0 == "unselected"));
    }
    #[test]
    fn mixed_read_risk_never_inherits_write_risk_or_missing_catalog_authority() {
        assert_eq!(
            assignment_risk(Some("LOW"), "HIGH", "eth_call"),
            Some("LOW")
        );
        assert_eq!(
            assignment_risk(Some("LOW"), "HIGH", "eth_sendRawTransaction"),
            Some("HIGH")
        );
        assert_eq!(assignment_risk(None, "HIGH", "eth_call"), None);
        assert_eq!(assignment_risk(Some("HIGH"), "HIGH", "eth_call"), None);
        assert_eq!(
            assignment_risk(None, "LOW", "eth_getTransactionReceipt"),
            Some("LOW")
        );
    }
    #[tokio::test]
    async fn lifecycle_contention_is_busy_before_publication_without_hiding_failures() {
        assert_eq!(require_publication_fence(async { Ok(true) }).await, Ok(()));
        assert_eq!(
            require_publication_fence(async { Ok(false) }).await,
            Err(RUNTIME_ARTIFACT_BUSY.into())
        );
        assert_eq!(
            require_publication_fence(async {
                Err(sqlx::Error::Protocol("private database details".into()))
            })
            .await,
            Err("routing lifecycle fence unavailable".into())
        );
    }
}
