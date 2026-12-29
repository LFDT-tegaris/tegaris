//! Read the current approved ABI through Control custody, pinned to the signed
//! runtime method and privacy scope before any Explorer projection.
use openpc_runtime_agent::privacy_explorer::{
    reader_owner::{ExplorerContractAbiOwner, ReadFuture},
    reader_response::ReaderError,
};
use pc_policy_core::invocation::ValidatedInvocationPolicy;
use pc_runtime_types::Digest;
use sqlx::PgPool;

pub(super) const READ_CONTRACT_BINDING: &str = "ACT-CONTRACT_RUNTIME_BINDINGS_READ_RESOURCE-V1";

pub(super) struct ControlContractAbiOwner(pub PgPool);

impl ExplorerContractAbiOwner for ControlContractAbiOwner {
    fn method_abi<'a>(&'a self, policy: &'a ValidatedInvocationPolicy) -> ReadFuture<'a, Vec<u8>> {
        Box::pin(read_approved_explorer_method_abi(&self.0, policy))
    }
}

async fn read_approved_explorer_method_abi(
    pool: &PgPool,
    policy: &ValidatedInvocationPolicy,
) -> Result<Vec<u8>, ReaderError> {
    use ReaderError::TemporarilyUnavailable;
    let method = policy.artifact();
    let current = policy
        .configured_identity()
        .map_err(|_| TemporarilyUnavailable)?;
    let revision = current
        .runtime_binding_revision()
        .map_err(|_| TemporarilyUnavailable)?;
    let mut tx = pool.begin().await.map_err(|_| TemporarilyUnavailable)?;
    sqlx::query(
        "select openpc.set_request_context('PARTICIPANT',$1::text::uuid,$2::text::uuid,uuidv7(),$3,false)",
    )
    .bind(&method.tenant_id)
    .bind(&method.privacy_domain_id)
    .bind(READ_CONTRACT_BINDING)
    .execute(&mut *tx)
    .await
    .map_err(|_| TemporarilyUnavailable)?;
    // The deployment uses Control's existing read-only role. One scoped
    // statement pins the approved version and original ABI bytes. Only the
    // exact version in the currently active signed policy can be used.
    let (chain, network, genesis, address, code, abi, bytes) = sqlx::query_as::<_, (
        String, String, String, String, String, String, Vec<u8>,
    )>(
        r#"select binding.chain_id,binding.network_id,binding.genesis_digest,binding.contract_address,
           binding.code_digest,artifact.abi_digest,artifact.canonical_abi_bytes
           from control.contract_runtime_binding binding join control.abi_artifact artifact
           on artifact.participant_id=binding.participant_id and artifact.privacy_domain_id=binding.privacy_domain_id
           and artifact.abi_artifact_id=binding.abi_artifact_id
           where binding.runtime_binding_id=$1::text::uuid and binding.participant_id=$2::text::uuid
             and binding.privacy_domain_id=$3::text::uuid and binding.state='BOUND'
             and binding.quarantined_at is null and binding.revision=$4::text::bigint
             and octet_length(artifact.canonical_abi_bytes) between 2 and 131072"#,
    ).bind(current.runtime_binding_id()).bind(&method.tenant_id).bind(&method.privacy_domain_id)
        .bind(revision.to_string()).fetch_optional(&mut *tx).await
        .map_err(|_| TemporarilyUnavailable)?.ok_or(TemporarilyUnavailable)?;
    let address =
        pc_policy_core::wallet_rpc::wallet_address(&address).map_err(|_| TemporarilyUnavailable)?;
    let lower_digest = |value: &str| {
        Digest::parse(value.strip_prefix("sha256:").unwrap_or(value))
            .map_err(|_| TemporarilyUnavailable)
    };
    if chain != method.chain_id
        || network != method.network_id
        || lower_digest(&genesis)? != method.genesis_digest
        || lower_digest(&code)? != method.code_digest
        || lower_digest(&abi)? != method.abi_digest
        || address != method.contract_address
        || Digest::of(&bytes) != method.abi_digest
    {
        return Err(TemporarilyUnavailable);
    }
    tx.commit().await.map_err(|_| TemporarilyUnavailable)?;
    Ok(bytes)
}
