//! Exact signed source publication and bounded profile evidence.
use super::*;

/// Prevent a concurrent publisher from replacing this exact head between
/// native activation and admission. The worker has no UPDATE grant on it.
pub(super) async fn pin_for_activation(
    pool: &PgPool,
    config: &Config,
    work: &ClaimedWork,
    capsule: &RuntimeCapsule,
) -> WorkerResult<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await.map_err(|_| RUNTIME_ARTIFACT_BUSY)?;
    set_context(&mut tx, config).await?;
    sqlx::query("set local transaction_timeout='10s'")
        .execute(&mut *tx)
        .await
        .map_err(|_| "identity pin deadline unavailable")?;
    let matched: bool = sqlx::query_scalar(
        "select openpc.lock_runtime_activation_identity($1::text::uuid,$2::text::uuid,decode($3,'hex'))",
    )
    .bind(&capsule.target_runtime_id)
    .bind(&work.work_id)
    .bind(capsule.identity_snapshot_manifest_digest.as_str())
    .fetch_one(&mut *tx).await
    .map_err(|error| owned_transaction_error_at(error, "activation identity pin unavailable"))?;
    if !matched {
        return Err("activation identity changed before native effect".into());
    }
    Ok(tx)
}

pub(super) async fn superseded_while_withdrawn(
    tx: &mut Transaction<'_, Postgres>,
    work: &ClaimedWork,
    capsule: &RuntimeCapsule,
) -> WorkerResult<bool> {
    sqlx::query_scalar(r#"select exists(
        select 1 from control.identity_runtime_snapshot_head h
        join control.identity_runtime_snapshot s using(participant_id,privacy_domain_id,target_runtime_id,snapshot_id)
        where h.participant_id=openpc.current_participant_id() and h.privacy_domain_id=openpc.current_privacy_domain_id()
          and h.target_runtime_id=$1::text::uuid and s.manifest_digest<>decode($2,'hex')
          and openpc.runtime_activation_withdrawn(h.target_runtime_id,$3::text::uuid,$4::text::uuid))"#)
        .bind(&capsule.target_runtime_id).bind(capsule.identity_snapshot_manifest_digest.as_str())
        .bind(&work.work_id).bind(&work.operation_id)
        .fetch_one(&mut **tx).await
        .map_err(|error| owned_transaction_error_at(error, "activation identity head unavailable"))
}

#[derive(Clone, Debug)]
pub(super) struct IdentityPublication {
    pub(super) manifest_digest: Digest,
    pub(super) manifest_cose: Vec<u8>,
    pub(super) profile_digest: Digest,
    pub(super) profile_cose: Vec<u8>,
    human_profile: Option<(Digest, Vec<u8>)>,
    pub(super) contents: Vec<Vec<u8>>,
    pub(super) expires_at_ns: u64,
}

impl IdentityPublication {
    pub(super) fn add_profile_components(
        &self,
        artifacts: &mut BTreeMap<Digest, Vec<u8>>,
        components: &mut Vec<ArtifactComponent>,
    ) -> WorkerResult<()> {
        add_component(
            artifacts,
            components,
            "openpc.identity.runtime-profile",
            "identity-profile",
            (3010, 2),
            self.profile_digest.clone(),
            self.profile_cose.clone(),
        )?;
        if let Some((digest, cose)) = &self.human_profile {
            add_component(
                artifacts,
                components,
                "openpc.identity.human-runtime-profile",
                "identity-profile",
                (3010, 2),
                digest.clone(),
                cose.clone(),
            )?;
        }
        Ok(())
    }
}

pub(super) async fn load_identity_publication(
    pool: &PgPool,
    config: &Config,
    target_id: &str,
    now_ns: u64,
) -> WorkerResult<IdentityPublication> {
    let mut transaction = pool
        .begin()
        .await
        .map_err(|_| "identity publication transaction unavailable".to_owned())?;
    set_context(&mut transaction, config).await?;
    let row = sqlx::query(
        r#"select s.snapshot_id::text,s.manifest_digest,s.manifest_cose,
                  s.profile_digest,s.profile_cose,s.profile_registry_digest,s.expires_at_ns::text
             from control.identity_runtime_snapshot_head h
             join control.identity_runtime_snapshot s
               on s.snapshot_id=h.snapshot_id and s.participant_id=h.participant_id
              and s.privacy_domain_id=h.privacy_domain_id
              and s.target_runtime_id=h.target_runtime_id
            where h.participant_id=$1::text::uuid
              and h.privacy_domain_id=$2::text::uuid
              and h.target_runtime_id=$3::text::uuid
              and s.expires_at_ns>$4::numeric"#,
    )
    .bind(&config.participant_id)
    .bind(&config.privacy_domain_id)
    .bind(target_id)
    .bind(now_ns.to_string())
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| match error {
        sqlx::Error::RowNotFound => activation_lifetime::NEEDS_FRESH_SOURCES.to_owned(),
        sqlx::Error::Database(ref db)
            if db
                .code()
                .as_deref()
                .is_some_and(|code| matches!(code, "40001" | "55P03" | "57014")) =>
        {
            RUNTIME_ARTIFACT_BUSY.to_owned()
        }
        sqlx::Error::Database(_) => "identity runtime publication query rejected".to_owned(),
        _ => "identity runtime publication read unavailable".to_owned(),
    })?;
    let snapshot_id: String = row
        .try_get("snapshot_id")
        .map_err(|_| "identity publication invalid".to_owned())?;
    let contents: Vec<Vec<u8>> = sqlx::query_scalar(
        r#"select payload from control.identity_runtime_snapshot_content
            where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid
              and snapshot_id=$3::text::uuid
            order by case content_kind when 'SHARD' then 0 when 'ROLE_ASSIGNMENTS' then 1 else 2 end,
                     ordinal,content_digest"#,
    )
    .bind(&config.participant_id)
    .bind(&config.privacy_domain_id)
    .bind(&snapshot_id)
    .fetch_all(&mut *transaction)
    .await
    .map_err(|_| "identity publication content unavailable".to_owned())?;
    if contents.is_empty() {
        return Err("identity publication content empty".into());
    }
    let expires_at_ns: String = row
        .try_get("expires_at_ns")
        .map_err(|_| "identity publication validity invalid".to_owned())?;
    let mut publication = IdentityPublication {
        human_profile: None,
        manifest_digest: digest_from_database(
            &row.try_get::<Vec<u8>, _>("manifest_digest")
                .map_err(|_| "identity manifest digest invalid".to_owned())?,
            "identity manifest",
        )?,
        manifest_cose: row
            .try_get("manifest_cose")
            .map_err(|_| "identity manifest unavailable".to_owned())?,
        profile_digest: digest_from_database(
            &row.try_get::<Vec<u8>, _>("profile_digest")
                .map_err(|_| "identity profile digest invalid".to_owned())?,
            "identity profile",
        )?,
        profile_cose: row
            .try_get("profile_cose")
            .map_err(|_| "identity profile unavailable".to_owned())?,
        contents,
        expires_at_ns: expires_at_ns
            .parse()
            .map_err(|_| "identity publication validity invalid".to_owned())?,
    };
    let registry: Option<Vec<u8>> = row
        .try_get("profile_registry_digest")
        .map_err(|_| "identity registry invalid")?;
    if let Some(registry) = registry {
        let profiles=sqlx::query("select profile_digest,profile_cose from control.identity_runtime_snapshot_profile where participant_id=$1::text::uuid and privacy_domain_id=$2::text::uuid and snapshot_id=$3::text::uuid order by profile_digest limit 3")
          .bind(&config.participant_id).bind(&config.privacy_domain_id).bind(&snapshot_id).fetch_all(&mut *transaction).await.map_err(|_|"identity profile evidence unavailable")?;
        if profiles.len() != 2 {
            return Err("identity profile registry incomplete".into());
        }
        let signer = format!(
            "sha256:{}",
            Digest::of(&config.identity_runtime_public_key).as_str()
        );
        let human_digest = pc_policy_core::identity_profiles::r1_profile_digest(true, &signer);
        let workload_raw: Vec<u8> = row
            .try_get("profile_digest")
            .map_err(|_| "identity profile digest invalid")?;
        let workload_digest: [u8; 32] = workload_raw
            .as_slice()
            .try_into()
            .map_err(|_| "identity profile digest invalid")?;
        let expected = pc_policy_core::identity_profiles::r1_profile_registry_digest(&[
            workload_digest,
            human_digest,
        ])
        .map_err(|_| "identity registry invalid")?;
        if registry != expected {
            return Err("identity registry digest mismatch".into());
        }
        let mut primary_seen = false;
        for profile in profiles {
            let digest: Vec<u8> = profile
                .try_get("profile_digest")
                .map_err(|_| "identity profile digest invalid")?;
            let cose: Vec<u8> = profile
                .try_get("profile_cose")
                .map_err(|_| "identity profile evidence invalid")?;
            if cose.is_empty() || cose.len() > 32768 {
                return Err("identity profile evidence capacity".into());
            }
            if digest == workload_digest && cose == publication.profile_cose && !primary_seen {
                primary_seen = true;
            } else if digest == human_digest && publication.human_profile.is_none() {
                publication.human_profile = Some((
                    digest_from_database(&digest, "human identity profile")?,
                    cose,
                ));
            } else {
                return Err("identity profile registry mismatch".into());
            }
        }
        if !primary_seen || publication.human_profile.is_none() {
            return Err("identity profile registry incomplete".into());
        }
    }
    transaction
        .commit()
        .await
        .map_err(|_| "identity publication commit failed".to_owned())?;
    Ok(publication)
}
