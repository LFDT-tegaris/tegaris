//! Validate immutable transfer provenance before admitting a retained interval.
//! Serving still requires the successor's live historical Event policy.
use openpc_runtime_agent::privacy_explorer::event_bindings::EventBindingInterval;
use sqlx::PgPool;
use uuid::Uuid;

use super::contract_source::READ_CONTRACT_BINDING;

pub(super) async fn verify_transfers(
    pool: &PgPool,
    participant: Uuid,
    privacy: Uuid,
    intervals: &[EventBindingInterval],
) -> Option<()> {
    for interval in intervals {
        let Some(source) = &interval.retained else {
            continue;
        };
        if source.participant_id == participant || source.revision == 0 {
            return None;
        }
        let mut tx = pool.begin().await.ok()?;
        sqlx::query(
            "select openpc.set_request_context('PARTICIPANT',$1,$2,uuidv7(),$3,true)",
        )
        .bind(source.participant_id)
        .bind(source.privacy_domain_id)
        .bind(READ_CONTRACT_BINDING)
        .execute(&mut *tx)
        .await
        .ok()?;
        // The deferred transfer guard already requires an exact copy of code,
        // network, address and ABI. Read only the matching immutable mapping.
        let successor_abi: Uuid = sqlx::query_scalar(
            r#"select (mapping->>'successorAbiArtifactId')::uuid
               from control.contract_administration_transfer t
               cross join lateral jsonb_array_elements(t.binding_map) mapping
               cross join lateral jsonb_array_elements(t.prior_definition->'bindings') prior
               cross join lateral jsonb_array_elements(t.prior_definition->'abiArtifacts') abi
               where t.operation_id=$1 and t.participant_id=$2 and t.privacy_domain_id=$3
                 and t.successor_participant_id=$4 and t.successor_privacy_domain_id=$5
                 and mapping->>'sourceBindingId'=$6 and mapping->>'successorBindingId'=$7
                 and prior->>'runtime_binding_id'=mapping->>'sourceBindingId'
                 and prior->>'revision'=$8 and prior->>'state'='BOUND'
                 and prior->>'contract_address'=$9
                 and abi->>'abi_artifact_id'=prior->>'abi_artifact_id'
                 and abi->>'abi_digest'=$10"#,
        )
        .bind(source.transfer_id)
        .bind(source.participant_id)
        .bind(source.privacy_domain_id)
        .bind(participant)
        .bind(privacy)
        .bind(source.binding_id.to_string())
        .bind(interval.binding_id.to_string())
        .bind(source.revision.to_string())
        .bind(&interval.address)
        .bind(&interval.abi_digest)
        .fetch_one(&mut *tx)
        .await
        .ok()?;
        sqlx::query("select openpc.set_request_context('PARTICIPANT',$1,$2,uuidv7(),$3,true)")
            .bind(participant)
            .bind(privacy)
            .bind(READ_CONTRACT_BINDING)
            .execute(&mut *tx)
            .await
            .ok()?;
        sqlx::query(
            r#"select 1 from control.contract_runtime_binding
               where participant_id=$1 and privacy_domain_id=$2 and runtime_binding_id=$3
                 and abi_artifact_id=$4 and revision=$5 and state='BOUND'
                 and quarantined_at is null"#,
        )
        .bind(participant)
        .bind(privacy)
        .bind(interval.binding_id)
        .bind(successor_abi)
        .bind(i64::try_from(interval.revision).ok()?)
        .fetch_one(&mut *tx)
        .await
        .ok()?;
        tx.commit().await.ok()?;
    }
    Some(())
}
