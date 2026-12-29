/** The caller supplies a fixed SQL alias and a reference column from its read
 * model. Recipient scope is part of every join, including the source verifier. */
export function availableRecipientAllocation(
  alias: string,
  field: 'runtime_binding_id' | 'logical_contract_id' | 'abi_artifact_id',
  methodSignature?: string,
): string {
  return `exists (
    select 1 from control.platform_contract_projection projection
    join control.platform_contract_allocation allocation
      on allocation.allocation_id=projection.allocation_id
      and allocation.platform_context_id=projection.platform_context_id
      and allocation.recipient_participant_id=projection.recipient_participant_id
      and allocation.recipient_privacy_domain_id=projection.recipient_privacy_domain_id
    where projection.recipient_participant_id=${alias}.participant_id
      and projection.recipient_privacy_domain_id=${alias}.privacy_domain_id
      and projection.${field}=${alias}.${field}
      and allocation.state='ACTIVE'
      and (cardinality(allocation.method_signatures) > 0 or cardinality(allocation.event_signatures) > 0)
      and openpc.platform_allocation_source_active(projection.runtime_binding_id)
      ${methodSignature ? `and ${methodSignature}=any(allocation.method_signatures)` : ''}
  )`;
}
