use super::*;
use pc_facts_core::ptv_index::PtvIndexScope;
use sqlx::postgres::PgRow;
pub(super) async fn index_due(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
    covered: bool,
    source_digest: &str,
) -> Result<bool, FactStoreError> {
    // A newly published index must not postpone the existing renewal time of
    // another Fact it still contains. Refresh those Facts before their expiry.
    Ok(sqlx::query_scalar("with head as (
        select * from facts.ptv_index_publication where participant_id=$1 and privacy_domain_id=$2
          and runtime_target_id=$3 and chain_id=$4::text::numeric order by sequence desc limit 1
      ) select not exists(select 1 from head) or exists(
        select 1 from facts.ptv_current_occurrence c
        where c.participant_id=$1 and c.privacy_domain_id=$2 and c.runtime_target_id=$3 and c.chain_id=$4::text::numeric
          and not $5::boolean and c.renew_at_ms<=floor(extract(epoch from statement_timestamp())*1000)::bigint)
        or exists(select 1 from head
        where floor(extract(epoch from statement_timestamp())*1000)::bigint>=not_before_ms+(expires_at_ms-not_before_ms)/2
          or (head.coverage is not null)<>$5::boolean
          or head.source_digest<>decode(substr($6,8),'hex'))
        or exists(select 1 from facts.ptv_current_occurrence c
          where c.participant_id=$1 and c.privacy_domain_id=$2 and c.runtime_target_id=$3
            and c.chain_id=$4::text::numeric and not c.published)")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string()).bind(covered).bind(source_digest).fetch_one(&mut **tx).await?)
}
pub(super) async fn replay(
    tx: &mut Transaction<'_, Postgres>,
    participant: &str,
    privacy: &str,
    candidate: &str,
) -> Result<Option<Vec<u8>>, FactStoreError> {
    Ok(sqlx::query_scalar(
        "select payload_digest from facts.admission_inbox
        where participant_id=$1 and privacy_domain_id=$2 and candidate_id=$3",
    )
    .bind(participant)
    .bind(privacy)
    .bind(candidate)
    .fetch_optional(&mut **tx)
    .await?)
}

/// The caller holds the existing exclusive Fact policy/publication fence. Select
/// the actual current observation first; an ineligible successor cannot revive
/// the captured predecessor. This is a compare-and-swap check, not new lineage.
pub(super) async fn require_refresh_predecessor(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
    subject: &pc_facts_core::FactSubject,
    expected_digest: &str,
    original_cose: &[u8],
) -> Result<(), FactStoreError> {
    let pc_facts_core::FactSubject::TransactionVisibility {
        transaction_hash,
        runtime_binding_id,
        ..
    } = subject
    else {
        return Err(FactStoreError::Lifecycle);
    };
    let matched: Option<bool> = sqlx::query_scalar("select
          'sha256:'||encode(l.fact_digest,'hex')=$6 and l.source_cose=$7
          and l.runtime_binding_id=$8 and f.state='FINALIZED'
          and coalesce(r.state='READY' and r.shard_verified,false)
          and not exists(select 1 from facts.occurrence_conflict c join facts.semantic_occurrence o
            on o.participant_id=c.participant_id and o.privacy_domain_id=c.privacy_domain_id and o.occurrence_digest=c.occurrence_digest
            where o.candidate_id=l.candidate_id)
        from facts.ptv_transaction_lookup l join facts.canonical_fact f using(candidate_id,participant_id,privacy_domain_id)
        join facts.canonical_identity_allocation a using(candidate_id,participant_id,privacy_domain_id,generation_id)
        join facts.canonical_generation g using(participant_id,privacy_domain_id,fact_profile_id,generation_id)
        left join facts.readiness_gate r using(participant_id,privacy_domain_id,generation_id)
        where l.participant_id=$1 and l.privacy_domain_id=$2 and l.runtime_target_id=$3
          and l.chain_id=$4::text::numeric and l.transaction_hash=$5
        order by g.canonical_generation desc,a.delta_sequence desc limit 1")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string()).bind(transaction_hash).bind(expected_digest)
        .bind(original_cose).bind(runtime_binding_id).fetch_optional(&mut **tx).await?;
    if matched != Some(true) {
        return Err(FactStoreError::PtvPredecessorChanged);
    }
    Ok(())
}
pub(super) async fn next_sequence(
    tx: &mut Transaction<'_, Postgres>,
    participant: &str,
    privacy: &str,
    profile: &str,
) -> Result<u64, FactStoreError> {
    let previous: i64 = sqlx::query_scalar(
        "select coalesce((select last_sequence from facts.source_checkpoint
        where participant_id=$1 and privacy_domain_id=$2 and source_profile_id=$3),0)",
    )
    .bind(participant)
    .bind(privacy)
    .bind(profile)
    .fetch_one(&mut **tx)
    .await?;
    let next = previous
        .checked_add(1)
        .ok_or(FactStoreError::SequenceRace)?;
    u64::try_from(next).map_err(|_| FactStoreError::SequenceRace)
}

pub(super) async fn now_ms(tx: &mut Transaction<'_, Postgres>) -> Result<u64, FactStoreError> {
    let now: i64 =
        sqlx::query_scalar("select floor(extract(epoch FROM clock_timestamp())*1000)::bigint")
            .fetch_one(&mut **tx)
            .await?;
    u64::try_from(now).map_err(|_| FactStoreError::Lifecycle)
}
pub(super) async fn head(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
) -> Result<(u64, Option<String>), FactStoreError> {
    let row=sqlx::query("select sequence, signed_digest from facts.ptv_index_publication
        where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 and chain_id=$4::text::numeric
        order by sequence desc limit 1")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string()).fetch_optional(&mut **tx).await?;
    row.map_or(Ok((1, None)), |row| {
        let next = row
            .try_get::<i64, _>("sequence")?
            .checked_add(1)
            .ok_or(FactStoreError::Lifecycle)?;
        Ok((
            u64::try_from(next).map_err(|_| FactStoreError::Lifecycle)?,
            Some(crate::signing::shard::digest_text(
                &row.try_get::<Vec<u8>, _>("signed_digest")?,
            )),
        ))
    })
}
pub(super) async fn transactions(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
    changed_only: bool,
) -> Result<Vec<PgRow>, FactStoreError> {
    Ok(sqlx::query("select l.transaction_hash,l.runtime_binding_id,l.candidate_id,
          r.shard_cose_sign1, coalesce(r.state='READY' and r.shard_verified,false) ready,
          exists(select 1 from facts.occurrence_conflict c join facts.semantic_occurrence o
            on o.participant_id=c.participant_id and o.privacy_domain_id=c.privacy_domain_id and o.occurrence_digest=c.occurrence_digest
            where o.candidate_id=l.candidate_id) conflicting
        from facts.ptv_current_occurrence h
        join facts.ptv_transaction_lookup l using(candidate_id,participant_id,privacy_domain_id)
        join facts.canonical_fact f using(candidate_id,participant_id,privacy_domain_id)
        left join facts.readiness_gate r using(participant_id,privacy_domain_id,generation_id)
        where h.participant_id=$1 and h.privacy_domain_id=$2 and h.runtime_target_id=$3 and h.chain_id=$4::text::numeric
        and (not $6::boolean or not h.published) order by h.transaction_hash limit $5")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string()).bind((pc_facts_core::ptv_index::MAX_COVERED_ENTRIES+1) as i64).bind(changed_only).fetch_all(&mut **tx).await?)
}

/// Limit before loading source bytes. The commit rechecks the signed predecessor
/// under the lifecycle lock in case another worker advanced this hash.
pub(super) async fn due_sources(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
    now: i64,
) -> Result<Vec<PgRow>, FactStoreError> {
    Ok(sqlx::query("with due as materialized (
        select candidate_id, participant_id, privacy_domain_id,renew_at_ms,transaction_hash
        from facts.ptv_current_occurrence
        where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 and chain_id=$4::text::numeric
          and renew_at_ms<=$5 order by renew_at_ms,transaction_hash limit 4
      ) select l.transaction_hash,l.candidate_id,l.source_cose,l.source_verified_at_ms,
          coalesce(r.state='READY' and r.shard_verified,false) ready,
          exists(select 1 from facts.occurrence_conflict c join facts.semantic_occurrence o
            on o.participant_id=c.participant_id and o.privacy_domain_id=c.privacy_domain_id and o.occurrence_digest=c.occurrence_digest
            where o.candidate_id=l.candidate_id) conflicting
        from due h join facts.ptv_transaction_lookup l using(candidate_id,participant_id,privacy_domain_id)
        join facts.canonical_fact f using(candidate_id,participant_id,privacy_domain_id)
        left join facts.readiness_gate r using(participant_id,privacy_domain_id,generation_id)
        order by f.fresh_until_ms,h.transaction_hash")
        .bind(&scope.participant_id).bind(&scope.privacy_domain_id).bind(&scope.runtime_target_id)
        .bind(scope.chain_id.to_string()).bind(now).fetch_all(&mut **tx).await?)
}
