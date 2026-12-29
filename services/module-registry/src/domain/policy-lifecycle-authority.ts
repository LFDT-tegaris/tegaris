import type { PoolClient } from 'pg';
import { policyLifecycleOperationForAction } from '@openpc/security-kernel';
import type { BoundAuthority } from '../../../identity-service/src/db/authority-fence.js';
import { fenceFoundationMutation } from '../../../identity-service/src/domain/foundation-mutation-fence.js';
import { ContractError, policyErrors } from './errors.js';

/** Same-transaction policy narrowing after the exact current grant fence.
 * Preparation stays preparation; this does not replace version approval,
 * release provenance or generation activation checks. */
export async function fencePolicyLifecycleMutation(
  client: PoolClient,
  participantId: string,
  authority: BoundAuthority,
): Promise<void> {
  const operation = policyLifecycleOperationForAction(authority.actionIntentId);
  if (!operation || process.env.OPENPC_LOCAL_RUNTIME !== '1') return;
  const trustKeyFile = process.env.POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE;
  if (!trustKeyFile || authority.catalogOperationId !== operation.catalogOperationId)
    throw new ContractError(policyErrors.unavailableAuthority);
  await fenceFoundationMutation(client, {
    participantId,
    envelopeId: authority.authorityEnvelopeId,
    trustKeyFile,
    actionIntentId: operation.actionIntentId,
    catalogOperationId: operation.catalogOperationId,
  });
}
