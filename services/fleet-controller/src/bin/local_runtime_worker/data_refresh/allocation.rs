//! Attest the current Platform allocation for each method and event in the
//! installed configuration. Runtime still requires its normal authorization.
use super::*;
use openpc_fleet_controller::runtime_target::{
    allocation_refresh_generation, read_target_bootstrap, replace_allocation_restrictions,
    write_target_bootstrap,
};
use pc_policy_core::visibility_policy::VisibilitySelector;
use pc_runtime_types::allocation::{AllocationBinding, AllocationResourceKind};

pub(in super::super) fn activation_allocation_source(
    config: &Config,
    capsule: &RuntimeCapsule,
    artifacts: &BTreeMap<Digest, Vec<u8>>,
    verifier: &RuntimeWireVerifier,
) -> WorkerResult<Option<pc_policy_core::invocation::ActiveInvocationConfigurationV1>> {
    if capsule
        .artifact_components
        .iter()
        .any(|component| component.component_id == "openpc.invocation.configuration")
    {
        return super::sources::configuration_from_capsule(config, capsule, artifacts, verifier)
            .map(Some);
    }
    Ok(None)
}

/// The first admitted request is part of activation observation. Publish its
/// allocation ceiling from the capsule's exact sources before opening serving.
pub(in super::super) async fn publish_allocation_bootstrap(
    pool: &PgPool,
    config: &Config,
    mut manifest: TargetBootstrapManifest,
    configuration: Option<&pc_policy_core::invocation::ActiveInvocationConfigurationV1>,
) -> WorkerResult<()> {
    let directory = Path::new("/runtime/target-bootstrap").join(&manifest.target_runtime_id);
    let mut tx = pool
        .begin()
        .await
        .map_err(|_| "allocation source transaction unavailable")?;
    set_context(&mut tx, config).await?;
    let desired = match configuration {
        Some(source) => current_allocation_keys(&mut tx, config, source).await?,
        None => BTreeSet::new(),
    };
    let now = now_ms()?.saturating_mul(1_000_000);
    if let Some(delivery) = replace_allocation_restrictions(
        &manifest,
        config.fleet_key,
        &desired,
        now,
        now.saturating_add(300_000_000_000),
    )
    .map_err(|_| "initial allocation ceiling signing rejected")?
    {
        manifest.allocation_delivery = Some(delivery);
    }
    write_target_bootstrap(&directory, manifest, config.fleet_key)?;
    tx.rollback()
        .await
        .map_err(|_| "allocation source release unavailable")?;
    Ok(())
}

// Reconciliation needs a real admitted request to settle the original effect.
// Renew the ceiling for that exact capsule before waiting for the request,
// because the ordinary refresh loop requires a settled activation.
pub(in super::super) async fn refresh_before_reconciled_observation(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    work: &ClaimedWork,
    capsule_digest: &Digest,
    capsule: &RuntimeCapsule,
    artifacts: &BTreeMap<Digest, Vec<u8>>,
) -> WorkerResult<()> {
    let target = work
        .target_id
        .as_deref()
        .ok_or("allocation target unavailable")?;
    let directory = Path::new("/runtime/target-bootstrap").join(target);
    let bootstrap_public =
        PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
            .map_err(|_| "allocation bootstrap trust unavailable")?
            .verifier()
            .sec1_bytes();
    let mut current = read_target_bootstrap(&directory, &bootstrap_public)?;
    if !retained_target::existing_serving_bootstrap(&current, config, work, capsule_digest)? {
        return Err(RUNTIME_ARTIFACT_BUSY.into());
    }

    let verifier = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "allocation configuration trust unavailable")?
        .verifier();
    let configuration =
        super::sources::configuration_from_capsule(config, capsule, artifacts, &verifier)?;
    set_context(tx, config).await?;
    let desired = current_allocation_keys(tx, config, &configuration).await?;
    if read_target_bootstrap(&directory, &bootstrap_public)? != current {
        return Err(RUNTIME_ARTIFACT_BUSY.into());
    }
    let now = now_ms()?.saturating_mul(1_000_000);
    if now >= capsule.hard_expiry_ns {
        return Err("target observed capsule expired".into());
    }
    if let Some(delivery) = replace_allocation_restrictions(
        &current,
        config.fleet_key,
        &desired,
        now,
        now.saturating_add(300_000_000_000),
    )
    .map_err(|error| {
        format!(
            "allocation restriction signing rejected: {}",
            error.pc_code()
        )
    })? {
        current.allocation_delivery = Some(delivery);
        write_target_bootstrap(&directory, current, config.fleet_key)?;
        eprintln!(
            "{}",
            serde_json::json!({
                "event": "reconciliation_allocation_restrictions_delivered",
                "targetId": target,
                "allocatedResources": desired.len(),
            })
        );
    }
    Ok(())
}

struct Ceiling {
    state: Option<String>,
    source_active: bool,
    methods: Option<Vec<String>>,
    events: Option<Vec<String>>,
}
impl Ceiling {
    fn permits(&self, kind: AllocationResourceKind, signature: &str) -> bool {
        self.state.as_deref() == Some("ACTIVE")
            && self.source_active
            && match kind {
                AllocationResourceKind::Method => self.methods.as_ref(),
                AllocationResourceKind::Event => self.events.as_ref(),
            }
            .is_some_and(|values| values.iter().any(|v| v == signature))
    }
}

pub(super) async fn refresh(
    pool: &PgPool,
    config: &Config,
    data: &openpc_fleet_controller::runtime_data_refresh::NativeDataSources,
) -> WorkerResult<bool> {
    let verifier = RuntimeWireSigner::from_secret_bytes(config.fleet_key)
        .map_err(|_| "allocation configuration trust unavailable")?
        .verifier();
    let configuration = super::sources::configuration(config, &data.native, &verifier)?;
    let directory = Path::new("/runtime/target-bootstrap").join(&data.manifest.target_runtime_id);
    // Bootstrap envelopes use the installed P-256 Purpose signer. Capsule
    // artifacts above use RuntimeWireVerifier; those public keys differ.
    let bootstrap_public =
        PurposeSigner::from_secret_bytes(PURPOSE_ACTIVATION_RECEIPT_V1, config.fleet_key)
            .map_err(|_| "allocation bootstrap trust unavailable")?
            .verifier()
            .sec1_bytes();
    let current = read_target_bootstrap(&directory, &bootstrap_public)?;
    if current != data.manifest {
        return Err(RUNTIME_ARTIFACT_BUSY.into());
    }

    // Most ticks have no allocation change. Read under the allocation
    // scope fence and reserve the wider activation locks for the writer.
    let mut read = pool
        .begin()
        .await
        .map_err(|_| "allocation source transaction unavailable")?;
    set_context(&mut read, config).await?;
    let desired = current_allocation_keys(&mut read, config, &configuration).await?;
    if read_target_bootstrap(&directory, &bootstrap_public)? != current {
        return Err(RUNTIME_ARTIFACT_BUSY.into());
    }
    let now = now_ms()?.saturating_mul(1_000_000);
    let unchanged = allocation_refresh_generation(&current, &desired, now)
        .map_err(|_| "allocation restriction state rejected")?
        .is_none();
    read.rollback()
        .await
        .map_err(|_| "allocation source release unavailable")?;
    if unchanged {
        return Ok(false);
    }

    let mut tx = result_transaction(pool, config, "RUNTIME_ACTIVATION").await?;
    let desired = current_allocation_keys(&mut tx, config, &configuration).await?;
    let current = read_target_bootstrap(&directory, &bootstrap_public)?;
    if current != data.manifest {
        return Err(RUNTIME_ARTIFACT_BUSY.into());
    }
    let now = now_ms()?.saturating_mul(1_000_000);
    // Restriction delivery must remain possible while an old capsule is
    // expired and waiting for fresh data. This lease grants no serving
    // authority; the target independently retains every capsule/data bound.
    let until = now.saturating_add(300_000_000_000);
    let result = replace_allocation_restrictions(&current, config.fleet_key, &desired, now, until)
        .map_err(|error| {
            format!(
                "allocation restriction signing rejected: {}",
                error.pc_code()
            )
        })?;
    let changed = result.is_some();
    if let Some(delivery) = result {
        let mut updated = current;
        updated.allocation_delivery = Some(delivery);
        write_target_bootstrap(&directory, updated, config.fleet_key)?;
        eprintln!(
            "{}",
            serde_json::json!({"event":"allocation_ceiling_delivered","targetId":data.manifest.target_runtime_id,"allocatedResources":desired.len(),"runtimeAcceptance":"PENDING_NATIVE_READBACK"})
        );
    }
    tx.rollback()
        .await
        .map_err(|_| "allocation source release unavailable")?;
    Ok(changed)
}

async fn current_allocation_keys(
    tx: &mut Transaction<'_, Postgres>,
    config: &Config,
    configuration: &pc_policy_core::invocation::ActiveInvocationConfigurationV1,
) -> WorkerResult<BTreeSet<String>> {
    let mut ids: BTreeSet<String> = configuration
        .assets
        .iter()
        .filter_map(|a| a.runtime_binding_id.clone())
        .collect();
    for resource in &configuration.visibility_resources {
        if let VisibilitySelector::Event {
            runtime_binding_id, ..
        } = &resource.selector
        {
            ids.insert(runtime_binding_id.clone());
        }
    }
    if ids.len() > 4096 {
        return Err("allocation source capacity exceeded".into());
    }
    let ids = ids.into_iter().collect::<Vec<_>>();
    sqlx::query("set local statement_timeout='5s'")
        .execute(&mut **tx)
        .await
        .map_err(|_| "allocation source deadline unavailable")?;
    sqlx::query("select pg_advisory_xact_lock_shared(hashtextextended('openpc-contract-allocation:'||$1::text||':'||$2::text,0))")
        .bind(&config.participant_id).bind(&config.privacy_domain_id).execute(&mut **tx).await.map_err(|_|"allocation scope fence unavailable")?;
    // No broad scan or ABI copies. Immutable projection IDs and the current
    // allocation are resolved only for this admitted target's exact bindings.
    let rows=sqlx::query(r#"select projection.runtime_binding_id::text as binding,
        allocation.state,allocation.method_signatures,allocation.event_signatures,
        openpc.platform_allocation_source_active(projection.runtime_binding_id) as source_active
        from control.platform_contract_projection projection left join control.platform_contract_allocation allocation
          on allocation.allocation_id=projection.allocation_id and allocation.platform_context_id=projection.platform_context_id
          and allocation.recipient_participant_id=projection.recipient_participant_id
          and allocation.recipient_privacy_domain_id=projection.recipient_privacy_domain_id
        where projection.recipient_participant_id=$1::text::uuid and projection.recipient_privacy_domain_id=$2::text::uuid
          and projection.runtime_binding_id::text=any($3::text[]) limit 4097"#)
        .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&ids)
        .fetch_all(&mut **tx).await.map_err(|_|"allocation source unavailable")?;
    let mut ceilings = BTreeMap::new();
    for row in rows {
        let id: String = row
            .try_get("binding")
            .map_err(|_| "allocation binding rejected")?;
        let value = Ceiling {
            source_active: row
                .try_get("source_active")
                .map_err(|_| "allocation source state rejected")?,
            state: row
                .try_get("state")
                .map_err(|_| "allocation state rejected")?,
            methods: row
                .try_get("method_signatures")
                .map_err(|_| "allocation methods rejected")?,
            events: row
                .try_get("event_signatures")
                .map_err(|_| "allocation events rejected")?,
        };
        if ceilings.insert(id, value).is_some() {
            return Err("allocation projection ambiguous".into());
        }
    }
    let mut desired = BTreeSet::new();
    for asset in &configuration.assets {
        let Some((binding_id, ceiling)) = asset
            .runtime_binding_id
            .as_ref()
            .and_then(|id| ceilings.get(id).map(|ceiling| (id, ceiling)))
        else {
            continue;
        };
        if ceiling.permits(AllocationResourceKind::Method, &asset.canonical_signature) {
            let address = format!(
                "0x{}",
                asset
                    .contract_address
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
            desired.insert(
                AllocationBinding {
                    participant: &asset.tenant_id,
                    privacy: &asset.privacy_domain_id,
                    chain: &asset.chain_id,
                    network: &asset.network_id,
                    genesis: asset.genesis_digest.as_str(),
                    address: &address,
                    code: asset.code_digest.as_str(),
                    abi: asset.abi_digest.as_str(),
                }
                .key_for_binding(
                    binding_id,
                    AllocationResourceKind::Method,
                    &asset.canonical_signature,
                )
                .map_err(|_| "allocation method identity rejected")?,
            );
        }
    }
    for resource in &configuration.visibility_resources {
        let VisibilitySelector::Event {
            runtime_binding_id,
            event_signature,
            ..
        } = &resource.selector
        else {
            continue;
        };
        let Some(ceiling) = ceilings.get(runtime_binding_id) else {
            continue;
        };
        if ceiling.permits(AllocationResourceKind::Event, event_signature) {
            let b = resource
                .contract_binding
                .as_ref()
                .ok_or("allocation event binding unavailable")?;
            desired.insert(
                AllocationBinding {
                    participant: &resource.participant_id,
                    privacy: &resource.privacy_domain_id,
                    chain: &b.chain_id,
                    network: &b.network_id,
                    genesis: &b.genesis_digest,
                    address: &b.contract_address,
                    code: &b.code_digest,
                    abi: &b.abi_digest,
                }
                .key_for_binding(
                    runtime_binding_id,
                    AllocationResourceKind::Event,
                    event_signature,
                )
                .map_err(|_| "allocation event identity rejected")?,
            );
        }
    }
    Ok(desired)
}
