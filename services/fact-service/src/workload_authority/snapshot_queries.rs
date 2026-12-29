//! Scoped reads use the Fact admission owner's existing Control transaction.
use super::*;
use sqlx::{Postgres, Row, Transaction};

pub(super) struct Publication {
    pub manifest_digest: Vec<u8>,
    pub manifest_payload: Vec<u8>,
    pub manifest_cose: Vec<u8>,
    pub profile_payload: Vec<u8>,
    pub profile_cose: Vec<u8>,
    pub profile_digest: Vec<u8>,
    pub profile_registry_digest: Option<Vec<u8>>,
    pub expires_at_ns: String,
}
pub(super) async fn read_publication(
    tx: &mut Transaction<'_, Postgres>,
    participant: Uuid,
    privacy: Uuid,
    target: Uuid,
    snapshot: Uuid,
) -> Result<Publication> {
    let row=sqlx::query("select manifest_digest,manifest_payload,manifest_cose,profile_payload,profile_cose,profile_digest,
 profile_registry_digest,expires_at_ns::text from control.identity_runtime_snapshot
 where participant_id=$1 and privacy_domain_id=$2 and target_runtime_id=$3 and snapshot_id=$4
 and octet_length(manifest_payload)+octet_length(manifest_cose)<=262144
 and octet_length(profile_payload)+octet_length(profile_cose)<=65536")
 .bind(participant).bind(privacy).bind(target).bind(snapshot).fetch_optional(&mut **tx).await?.ok_or(WorkloadAuthorityError::Authority)?;
    Ok(Publication {
        manifest_digest: row.try_get("manifest_digest")?,
        manifest_payload: row.try_get("manifest_payload")?,
        manifest_cose: row.try_get("manifest_cose")?,
        profile_payload: row.try_get("profile_payload")?,
        profile_cose: row.try_get("profile_cose")?,
        profile_digest: row.try_get("profile_digest")?,
        profile_registry_digest: row.try_get("profile_registry_digest")?,
        expires_at_ns: row.try_get("expires_at_ns")?,
    })
}
pub(super) async fn read_profiles(
    tx: &mut Transaction<'_, Postgres>,
    participant: Uuid,
    privacy: Uuid,
    snapshot: Uuid,
) -> Result<Vec<IdentityAssertionEvidence>> {
    let rows=sqlx::query("select profile_payload,profile_cose from control.identity_runtime_snapshot_profile
 where participant_id=$1 and privacy_domain_id=$2 and snapshot_id=$3
 and octet_length(profile_payload)+octet_length(profile_cose)<=65536 order by profile_digest limit 3")
 .bind(participant).bind(privacy).bind(snapshot).fetch_all(&mut **tx).await?;
    if rows.len() != 2 {
        return Err(WorkloadAuthorityError::Authority);
    }
    rows.into_iter()
        .map(|row| {
            Ok(IdentityAssertionEvidence {
                payload_cbor: row.try_get("profile_payload")?,
                cose_sign1: row.try_get("profile_cose")?,
            })
        })
        .collect()
}
pub(super) struct Content {
    pub digest: Vec<u8>,
    pub kind: String,
    pub payload: Vec<u8>,
}
pub(super) async fn read_content(
    tx: &mut Transaction<'_, Postgres>,
    participant: Uuid,
    privacy: Uuid,
    snapshot: Uuid,
) -> Result<Vec<Content>> {
    let (count,total):(i64,i64)=sqlx::query_as("select count(*),coalesce(sum(octet_length(payload)),0)::bigint from control.identity_runtime_snapshot_content where participant_id=$1 and privacy_domain_id=$2 and snapshot_id=$3")
 .bind(participant).bind(privacy).bind(snapshot).fetch_one(&mut **tx).await?;
    if !(1..=8192).contains(&count) || !(1..=4_194_304).contains(&total) {
        return Err(WorkloadAuthorityError::Authority);
    }
    let rows = sqlx::query(
        "select content_digest,content_kind,payload from control.identity_runtime_snapshot_content
 where participant_id=$1 and privacy_domain_id=$2 and snapshot_id=$3 order by content_kind,ordinal",
    )
    .bind(participant)
    .bind(privacy)
    .bind(snapshot)
    .fetch_all(&mut **tx)
    .await?;
    rows.into_iter()
        .map(|row| {
            Ok(Content {
                digest: row.try_get("content_digest")?,
                kind: row.try_get("content_kind")?,
                payload: row.try_get("payload")?,
            })
        })
        .collect()
}
