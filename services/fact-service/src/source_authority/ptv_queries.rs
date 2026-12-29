//! Scoped target custody uses the existing source transaction, after its root
//! and configuration fences. No pooled connection or independent commit.
use super::*;
pub(super) struct BoundPtvMethod {
    pub binding_revision: u64,
    pub method_revision: u64,
    pub chain_id: String,
    pub network_id: String,
    pub genesis_digest: Digest,
    pub contract_address: String,
    pub abi_digest: Digest,
    pub canonical_signature: String,
    pub selector: String,
    pub recipient_policy: pc_policy_core::ptv::PtvRecipientPolicy,
    pub fact_profile: pc_policy_core::ptv::PtvFactAdmissionProfile,
}
pub(super) async fn lock_original_method(
    tx: &mut Transaction<'_, Postgres>,
    scope: &pc_facts_core::ptv_index::PtvIndexScope,
    source: &pc_policy_core::ptv::PtvContractSource,
    policy_generation: &Digest,
) -> Result<BoundPtvMethod> {
    let method=sqlx::query("select * from openpc.lock_ptv_source_method($3::text::uuid,$4::text::uuid,$5)
        where openpc.current_participant_id()=$1::text::uuid and openpc.current_privacy_domain_id()=$2::text::uuid")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&source.contract_method_policy_id)
        .bind(&source.runtime_binding_id)
        .bind(format!("sha256:{}", policy_generation.as_str())).fetch_one(&mut **tx).await?;
    let profile_json: serde_json::Value =
        sqlx::query_scalar("select openpc.lock_ptv_method_profile($1::text::uuid)")
            .bind(&source.contract_method_policy_id)
            .fetch_one(&mut **tx)
            .await?;
    let fact_profile =
        serde_json::from_value(profile_json).map_err(|_| SourceAuthorityError::Binding)?;
    Ok(BoundPtvMethod {
        binding_revision: u64::try_from(method.try_get::<i64, _>("binding_revision")?)
            .map_err(|_| SourceAuthorityError::Binding)?,
        method_revision: u64::try_from(method.try_get::<i64, _>("method_revision")?)
            .map_err(|_| SourceAuthorityError::Binding)?,
        chain_id: method.try_get("chain_id")?,
        network_id: method.try_get("network_id")?,
        genesis_digest: digest(method.try_get("genesis_digest")?)?,
        contract_address: method.try_get("contract_address")?,
        abi_digest: digest(method.try_get("abi_digest")?)?,
        canonical_signature: method.try_get("canonical_signature")?,
        selector: method.try_get("selector")?,
        fact_profile,
        recipient_policy: serde_json::from_value(method.try_get("ptv_recipient_policy")?)
            .map_err(|_| SourceAuthorityError::Binding)?,
    })
}
pub(super) async fn lock_target(
    tx: &mut Transaction<'_, Postgres>,
    scope: &pc_facts_core::ptv_index::PtvIndexScope,
) -> Result<pc_runtime_types::TargetState> {
    let state: String = sqlx::query_scalar(
        "select openpc.lock_ptv_source_target($3::text::uuid)
        where openpc.current_participant_id()=$1::text::uuid and openpc.current_privacy_domain_id()=$2::text::uuid",
    )
    .bind(&scope.participant_id)
    .bind(&scope.privacy_domain_id)
    .bind(&scope.runtime_target_id)
    .fetch_one(&mut **tx)
    .await?;
    serde_json::from_value(serde_json::Value::String(state))
        .map_err(|_| SourceAuthorityError::Binding)
}

pub(super) async fn begin_source(
    tx: &mut Transaction<'_, Postgres>,
    scope: &CandidateReadScope,
) -> Result<()> {
    sqlx::query("set local statement_timeout='5s'")
        .execute(&mut **tx)
        .await?;
    sqlx::query("set local lock_timeout='3s'")
        .execute(&mut **tx)
        .await?;
    sqlx::query("set local idle_in_transaction_session_timeout='45s'")
        .execute(&mut **tx)
        .await?;
    sqlx::query("select openpc.set_request_context('PARTICIPANT',$1,$2,$3,'ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1',false)")
        .bind(scope.participant).bind(scope.privacy).bind(scope.operation).execute(&mut **tx).await?;
    // Wait only before taking Participant/module/row fences. The existing
    // three-second lock timeout bounds this initial lifecycle acquisition;
    // current-source checks later in this transaction reenter the same lock.
    sqlx::query("select pg_advisory_xact_lock(hashtextextended('evidence-lifecycle:'||openpc.current_participant_id()::text,0))")
        .execute(&mut **tx)
        .await?;
    sqlx::query("select openpc.lock_fact_workload_context()")
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub(super) async fn lock_profile_input(
    tx: &mut Transaction<'_, Postgres>,
    profile: &str,
    target: &str,
) -> Result<sqlx::postgres::PgRow> {
    Ok(sqlx::query("select input_id::text,configuration_digest from openpc.lock_ptv_profile_source($1::text::uuid,$2::text::uuid)")
        .bind(profile).bind(target).fetch_one(&mut **tx).await?)
}
pub(super) async fn read_profile_configuration(
    tx: &mut Transaction<'_, Postgres>,
    input: &str,
) -> Result<Vec<u8>> {
    Ok(sqlx::query_scalar("select configuration_cbor from control.runtime_configuration_input_current where runtime_configuration_input_id=$1::text::uuid and active")
        .bind(input).fetch_one(&mut **tx).await?)
}
pub(super) async fn lock_provider(
    tx: &mut Transaction<'_, Postgres>,
    provider: &str,
    digest: &str,
) -> Result<(u64, String)> {
    let row=sqlx::query("select valid_until_ns,endpoint_secret_ref from openpc.lock_ptv_qualified_provider($1::text::uuid,$2)")
        .bind(provider).bind(digest).fetch_one(&mut **tx).await?;
    let until: i64 = row.try_get("valid_until_ns")?;
    Ok((
        u64::try_from(until).map_err(|_| SourceAuthorityError::Expired)?,
        row.try_get("endpoint_secret_ref")?,
    ))
}
