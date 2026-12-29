use super::{CLAIM_SECONDS, Candidate, database_failure};
use sqlx::{Postgres, Row, Transaction, postgres::PgRow};

pub(super) struct Renewal {
    operation_id: String,
    predecessor_id: String,
}

pub(super) fn from_candidate(row: &PgRow) -> Result<Option<Renewal>, String> {
    match (
        row.get("renewal_operation_id"),
        row.get("predecessor_observation_id"),
    ) {
        (None, None) => Ok(None),
        (Some(operation_id), Some(predecessor_id)) => Ok(Some(Renewal {
            operation_id,
            predecessor_id,
        })),
        _ => Err("provider renewal custody incomplete".into()),
    }
}

pub(super) async fn due_candidate(
    tx: &mut Transaction<'_, Postgres>,
    participant: &str,
    privacy: &str,
) -> Result<Option<PgRow>, String> {
    sqlx::query(r#"
      select p.provider_profile_id::text,p.revision,p.behavior_fingerprint,
        p.endpoint_secret_ref,p.chain_id,c.runtime_configuration_input_id::text input_id,
        'sha256:'||encode(c.configuration_digest,'hex') source_configuration_digest,
        original.configuration_digest,authority.operation_id::text renewal_operation_id,
        coalesce(latest.observation_id,original.observation_id)::text predecessor_observation_id
      from control.provider_profile p
      join control.provider_probe_observation original
        on original.participant_id=p.participant_id and original.privacy_domain_id=p.privacy_domain_id
       and original.provider_profile_id=p.provider_profile_id and original.observation_id=p.qualification_observation_id
      join control.runtime_configuration_input_current_metadata c
        on c.participant_id=p.participant_id and c.privacy_domain_id=p.privacy_domain_id
       and (original.configuration_digest='sha256:'||encode(c.configuration_digest,'hex')
         or (c.resource_bindings @> jsonb_build_array(jsonb_build_object(
            'kind','PtvFactAdmissionProfile','profile',jsonb_build_object('providers',jsonb_build_array(
              jsonb_build_object('providerProfileId',p.provider_profile_id::text,
                'providerProfileDigest',substr(p.behavior_fingerprint,8))))))
          and not c.resource_bindings @> jsonb_build_array(jsonb_build_object(
            'kind','ProviderProfile','id',p.provider_profile_id::text))))
      cross join lateral openpc.provider_renewal_authority(p.provider_profile_id,p.revision,p.behavior_fingerprint,
        original.configuration_digest,original.observation_digest) authority
      left join lateral (
        select o.observation_id,o.created_at,o.valid_until from control.provider_probe_observation o
        where o.participant_id=p.participant_id and o.privacy_domain_id=p.privacy_domain_id
          and o.provider_profile_id=p.provider_profile_id and o.source_revision=p.revision
          and o.configuration_digest=original.configuration_digest and o.state='OBSERVED'
          and o.renewal_operation_id is not null
        order by o.completed_at desc,o.observation_id desc limit 1
      ) latest on true
      where p.participant_id=$1::text::uuid and p.privacy_domain_id=$2::text::uuid
        and p.state in ('QUALIFIED','ACTIVE') and p.revision=original.observed_revision+2
        and original.state='OBSERVED' and original.input_digest=p.behavior_fingerprint
        and authority.valid_until>clock_timestamp()
        and coalesce(latest.valid_until,original.valid_until)<authority.valid_until
        and clock_timestamp()>=
          coalesce(latest.created_at,original.created_at)+
          (coalesce(latest.valid_until,original.valid_until)-coalesce(latest.created_at,original.created_at))/2
        and not exists (
          select 1 from control.provider_probe_observation recent
          where recent.predecessor_observation_id=coalesce(latest.observation_id,original.observation_id)
            and (recent.state='RUNNING' and recent.lease_until>clock_timestamp()
              or recent.state='FAILED' and recent.completed_at>clock_timestamp()-interval '1 minute')
        )
      order by coalesce(latest.valid_until,original.valid_until),p.provider_profile_id
      for update of p skip locked limit 1"#)
        .bind(participant).bind(privacy)
        .fetch_optional(&mut **tx).await
        .map_err(|error| database_failure("provider renewal candidate unavailable", error))
}

impl Renewal {
    pub(super) async fn claim(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        candidate: &Candidate,
    ) -> Result<PgRow, String> {
        sqlx::query(r#"
          insert into control.provider_probe_observation
            (participant_id,privacy_domain_id,provider_profile_id,source_revision,input_digest,configuration_digest,
             lease_token,lease_until,renewal_operation_id,predecessor_observation_id)
          values(openpc.current_participant_id(),openpc.current_privacy_domain_id(),$1::text::uuid,$2,$3,$4,uuidv7(),
            clock_timestamp()+make_interval(secs=>$5::integer),$6::text::uuid,$7::text::uuid)
          on conflict(predecessor_observation_id) where renewal_operation_id is not null and state in ('RUNNING','OBSERVED')
          do update set lease_token=uuidv7(),lease_until=clock_timestamp()+make_interval(secs=>$5::integer)
          where provider_probe_observation.state='RUNNING' and provider_probe_observation.lease_until<=clock_timestamp()
            and provider_probe_observation.renewal_operation_id=excluded.renewal_operation_id
          returning observation_id::text,lease_token::text"#)
            .bind(&candidate.provider_id).bind(candidate.source_revision).bind(&candidate.input_digest)
            .bind(format!("sha256:{}", candidate.configuration_digest.as_str())).bind(CLAIM_SECONDS)
            .bind(&self.operation_id).bind(&self.predecessor_id)
            .fetch_one(&mut **tx).await
            .map_err(|error| database_failure("provider renewal lease rejected", error))
    }

    pub(super) async fn is_current(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        candidate: &Candidate,
    ) -> Result<bool, String> {
        Ok(authorization_expiry(tx, candidate, self, None)
            .await?
            .is_some())
    }
}

pub(super) async fn compatible(
    tx: &mut Transaction<'_, Postgres>,
    candidate: &Candidate,
    observation: &serde_json::Value,
) -> Result<Option<i64>, String> {
    let renewal = candidate
        .renewal
        .as_ref()
        .ok_or("provider renewal custody missing")?;
    authorization_expiry(tx, candidate, renewal, Some(observation)).await
}

async fn authorization_expiry(
    tx: &mut Transaction<'_, Postgres>,
    candidate: &Candidate,
    renewal: &Renewal,
    observation: Option<&serde_json::Value>,
) -> Result<Option<i64>, String> {
    sqlx::query_scalar(r#"
      select floor(extract(epoch from authority.valid_until)*1000)::bigint
      from control.provider_profile p
      join control.provider_probe_observation original on original.observation_id=p.qualification_observation_id
       and original.participant_id=p.participant_id and original.privacy_domain_id=p.privacy_domain_id
       and original.provider_profile_id=p.provider_profile_id
      cross join lateral openpc.provider_renewal_authority(p.provider_profile_id,p.revision,p.behavior_fingerprint,
        original.configuration_digest,original.observation_digest) authority
      where p.provider_profile_id=$1::text::uuid and p.participant_id=openpc.current_participant_id()
        and p.privacy_domain_id=openpc.current_privacy_domain_id()
        and p.revision=$2 and p.behavior_fingerprint=$3 and original.configuration_digest=$4
        and p.endpoint_secret_ref=$5 and p.chain_id=$6 and p.state in ('QUALIFIED','ACTIVE')
        and p.revision=original.observed_revision+2 and original.state='OBSERVED'
        and authority.operation_id=$7::text::uuid and authority.valid_until>clock_timestamp()
        and exists(select 1 from control.runtime_configuration_input_current_metadata c
          where c.participant_id=p.participant_id and c.privacy_domain_id=p.privacy_domain_id
            and 'sha256:'||encode(c.configuration_digest,'hex')=$9)
        and ($8::jsonb is null or (
          original.observation->>'corpus_digest'=$8->>'corpus_digest'
          and original.observation->>'plan_digest'=$8->>'plan_digest'
          and original.observation->'connection'->>'configuration_digest'=$8->'connection'->>'configuration_digest'
          and original.observation->>'admission_scope'=$8->>'admission_scope'
          and original.observation->>'historical_reorg_conformance'=$8->>'historical_reorg_conformance'))
      for update of p"#)
        .bind(&candidate.provider_id).bind(candidate.source_revision).bind(&candidate.input_digest)
        .bind(format!("sha256:{}", candidate.configuration_digest.as_str()))
        .bind(&candidate.endpoint_secret_ref).bind(&candidate.chain_id).bind(&renewal.operation_id)
        .bind(observation)
        .bind(format!("sha256:{}", candidate.source_configuration_digest.as_str()))
        .fetch_optional(&mut **tx).await
        .map_err(|error| database_failure("provider renewal authority unavailable", error))
}
