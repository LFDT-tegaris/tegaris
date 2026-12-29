import type { PoolClient } from 'pg';
import { contractReadActions } from '../../../../packages/security-kernel/src/contract-read-actions.js';
import { participantAdministrativeReadActions } from '../../../../packages/security-kernel/src/administrative-operations.js';
import type { EventPolicyAuthoring } from '../event-policy-contract.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import type { PublicApprovalScope } from './public-approval-store.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';

/** Check read access to the binding and predecessor in the same fenced transaction.
 * Permission to create a policy, a catalogue selection or a known digest does
 * not grant access to either source. */
export async function assertEventAuthoringSourceReads(
  client: PoolClient,
  scope: PublicApprovalScope,
  input: Pick<EventPolicyAuthoring, 'runtimeBindingId' | 'predecessor'>,
): Promise<void> {
  const selected = await client.query<{ bindingAllowed: boolean; predecessorAllowed: boolean }>(
    `select exists(select 1 from control.contract_runtime_binding binding
       where binding.participant_id=$1 and binding.privacy_domain_id=$2
         and binding.runtime_binding_id=$3
         and ${resourceReadAuthoritySql(contractReadActions.binding, 'binding.runtime_binding_id')}) as "bindingAllowed",
       ($6::uuid is null or exists(select 1 from control.policy_version version
         where version.participant_id=$1 and version.privacy_domain_id=$2
           and version.policy_version_id=$6
           and ${resourceReadAuthoritySql(participantAdministrativeReadActions.policyVersion, 'version.policy_version_id')})) as "predecessorAllowed"`,
    [
      scope.participantId,
      scope.privacyDomainId,
      input.runtimeBindingId.slice(-36),
      scope.principalId,
      scope.authority.sessionId,
      input.predecessor?.policyVersionId ?? null,
    ],
  );
  const row = selected.rows[0];
  if (selected.rowCount !== 1 || row?.bindingAllowed !== true || row.predecessorAllowed !== true)
    throw new ContractError(
      policyErrors.unavailableAuthority,
      'Event authoring source unavailable',
    );
}
