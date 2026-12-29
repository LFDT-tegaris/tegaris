//! Read ACK evidence only after original admission committed. This does not
//! manufacture a new Fact, delivery state, currentness or consumer ACK.
use super::*;
use base64ct::{Base64, Encoding};
pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    source: &AuthorizedPtvPublication,
    candidate: &str,
    verifier: &FactSignatureVerifier,
) -> Result<crate::PtvAdmissionReceipt, FactStoreError> {
    let row = super::super::signed_record::load(
        tx,
        &source.scope.participant_id,
        &source.scope.privacy_domain_id,
        candidate,
    )
    .await?;
    let record = super::super::signed_record::verify(
        &row,
        verifier,
        &source.scope.participant_id,
        &source.scope.privacy_domain_id,
    )?
    .ok_or(FactStoreError::Lifecycle)?;
    if record.identity.fact_schema_id != pc_facts_core::PTV_FACT_SCHEMA_ID {
        return Err(FactStoreError::Lifecycle);
    }
    let receipt = crate::PtvAdmissionReceipt {
        fact_cose_base64: Base64::encode_string(&row.try_get::<Vec<u8>, _>("cose_sign1")?),
        provenance_cbor_base64: Base64::encode_string(
            &row.try_get::<Vec<u8>, _>("canonical_provenance")?,
        ),
    };
    Ok(receipt)
}
