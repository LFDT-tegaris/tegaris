use super::*;
use pc_facts_core::ptv_index::PtvIndexScope;
pub(super) async fn bind_transaction(
    tx: &mut Transaction<'_, Postgres>,
    material: &[u8],
    cose: &[u8],
    capability: &MutationCapability,
) -> Result<(), FactStoreError> {
    sqlx::query("select facts.bind_ptv_transaction($1,$2,$3,$4)")
        .bind(material)
        .bind(cose)
        .bind(capability.nonce.as_slice())
        .bind(capability.mac.as_slice())
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub(super) async fn lock_scope(
    tx: &mut Transaction<'_, Postgres>,
    scope: &PtvIndexScope,
) -> Result<(), FactStoreError> {
    sqlx::query("select facts.lock_ptv_publication_scope($1,$2)")
        .bind(&scope.participant_id)
        .bind(&scope.privacy_domain_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
pub(super) async fn commit(
    tx: &mut Transaction<'_, Postgres>,
    material: &[u8],
    cose: &[u8],
    capability: &MutationCapability,
) -> Result<(), FactStoreError> {
    sqlx::query("select facts.commit_ptv_index($1,$2,$3,$4)")
        .bind(material)
        .bind(cose)
        .bind(capability.nonce.as_slice())
        .bind(capability.mac.as_slice())
        .execute(&mut **tx)
        .await?;
    Ok(())
}
