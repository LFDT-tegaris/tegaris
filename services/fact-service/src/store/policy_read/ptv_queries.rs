//! Read-only scoped Fact custody; use the caller's retained shared-fence client.
use super::*;
use pc_facts_core::ptv_index::PtvIndexScope;
pub(super) async fn acquire(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
    budget: u64,
) -> Result<(), FactStoreError> {
    set_context(tx, &scope.participant_id, &scope.privacy_domain_id).await?;
    sqlx::query(
        "select set_config('lock_timeout',$1,true),set_config('statement_timeout',$1,true)",
    )
    .bind(format!("{budget}ms"))
    .execute(&mut **tx)
    .await?;
    sqlx::query("select facts.acquire_policy_read_fence($1,$2)")
        .bind(&scope.participant_id)
        .bind(&scope.privacy_domain_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub(super) async fn now(tx: &mut Transaction<'_, Postgres>) -> Result<u64, FactStoreError> {
    let time: i64 =
        sqlx::query_scalar("select floor(extract(epoch from clock_timestamp())*1000)::bigint")
            .fetch_one(&mut **tx)
            .await?;
    u64::try_from(time).map_err(|_| FactStoreError::Lifecycle)
}
pub(super) async fn head(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
) -> Result<Option<sqlx::postgres::PgRow>, FactStoreError> {
    Ok(sqlx::query("select original_cose,signed_digest,expires_at_ms,entries,not_before_ms
        from facts.ptv_index_publication where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3
          and chain_id=$4::text::numeric order by sequence desc limit 1")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string()).fetch_optional(&mut **tx).await?)
}
pub(super) async fn records(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
    entries: &serde_json::Value,
    load_originals: bool,
) -> Result<Vec<sqlx::postgres::PgRow>, FactStoreError> {
    // Lease fences retain the same joins and eligibility predicates without
    // transferring the entire signed history from PostgreSQL each time.
    macro_rules! eligible { ($fields:literal) => { concat!("select ",$fields,",
        (f.state='FINALIZED' and f.complete and f.finality_verified and gate.state='READY' and gate.shard_verified
          and checkpoint.state='COMPLETE' and checkpoint.last_sequence>=inbox.source_sequence
          and not exists(select 1 from facts.occurrence_conflict c join facts.semantic_occurrence o
            on o.participant_id=c.participant_id and o.privacy_domain_id=c.privacy_domain_id and o.occurrence_digest=c.occurrence_digest
            where o.candidate_id=f.candidate_id)) eligible
        from jsonb_array_elements($5::jsonb) entry
        join facts.ptv_transaction_lookup lookup on lookup.transaction_hash=entry->>'transactionHash'
          and lookup.runtime_binding_id=entry->>'runtimeBindingId' and lookup.fact_digest=decode(substr(entry->>'factDigest',8),'hex')
        join facts.canonical_fact f using(candidate_id,participant_id,privacy_domain_id)
        join facts.admission_inbox inbox using(candidate_id,participant_id,privacy_domain_id,generation_id)
        join facts.source_checkpoint checkpoint using(participant_id,privacy_domain_id,source_profile_id)
        join facts.candidate_feed_receipt r using(candidate_id,participant_id,privacy_domain_id)
        join facts.fact_lineage lineage using(candidate_id,participant_id,privacy_domain_id)
        join facts.canonical_identity_allocation a using(candidate_id,participant_id,privacy_domain_id,generation_id)
        join facts.canonical_generation g using(participant_id,privacy_domain_id,fact_profile_id,generation_id)
        join facts.readiness_gate gate using(participant_id,privacy_domain_id,generation_id)
        where lookup.participant_id=$1 and lookup.privacy_domain_id=$2 and lookup.runtime_target_id=$3 and lookup.chain_id=$4::text::numeric
        order by entry->>'transactionHash'") }; }
    let query = if load_originals {
        eligible!("f.*,f.state::text lifecycle_state,r.canonical_provenance,r.partition_id,r.candidate_sequence,r.source_generation_id,
        lineage.provenance_digest,a.fact_id record_fact_id,a.fact_profile_id record_profile_id,a.delta_sequence::text record_sequence,
        g.canonical_generation::text record_generation,gate.shard_cose_sign1")
    } else {
        eligible!("f.fresh_until_ms")
    };
    Ok(sqlx::query(query)
        .bind(&scope.participant_id)
        .bind(&scope.privacy_domain_id)
        .bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string())
        .bind(entries)
        .fetch_all(&mut **tx)
        .await?)
}

/// Exact immutable publication custody, distinct from selection of the latest head.
pub(super) async fn installed(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
    digest: &pc_runtime_types::Digest,
) -> Result<Option<sqlx::postgres::PgRow>, FactStoreError> {
    let mut rows = sqlx::query("select original_cose,signed_digest,expires_at_ms,entries,not_before_ms
        from facts.ptv_index_publication where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3
        and chain_id=$4::text::numeric and signed_digest=decode($5,'hex')")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string()).bind(digest.as_str()).fetch_all(&mut **tx).await?;
    if rows.len() > 1 {
        return Err(FactStoreError::Lifecycle);
    }
    Ok(rows.pop())
}
