import type { Pool } from 'pg';
import { z } from 'zod';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { stageMutationCandidateInTransaction } from '../db/mutation-candidate-store.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { assertFoundationCeremonyActor } from './foundation-policy-actor.js';
import { assertFoundationPolicyUpdateRequest } from './foundation-policy-update-authorization.js';
import { lockFoundationPolicy, readActiveFoundationPolicy } from './foundation-policy-store.js';
import { foundationPolicySchema } from './foundation-policy.js';
import { IdentityKernel, IdentityKernelError } from './identity-kernel.js';
import { localOperationId } from './local-operation-id.js';
import { authorizeLocalPolicyAction } from './policy-authorization.js';
import type { InitialPlatformConfig } from './platform-initial-store.js';

export const foundationPolicyProposalSchema = z.strictObject({
  predecessorDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  readActions: foundationPolicySchema.shape.readActions,
  approvalActions: foundationPolicySchema.shape.approvalActions,
  mutations: foundationPolicySchema.shape.mutations,
  idempotencyKey: z.string().min(1).max(128),
});

/** Stage an immutable candidate; no signature, approval or activation occurs here. */
export async function stageFoundationPolicyUpdate(
  pool: Pool,
  kernel: IdentityKernel,
  config: InitialPlatformConfig,
  sessionToken: string,
  input: z.infer<typeof foundationPolicyProposalSchema>,
) {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  const session = await kernel.sessionSnapshot(sessionToken);
  const current = await runScopedTransaction(
    pool,
    {
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      actionIntentId: foundationPolicyAdministration.updateAction,
    },
    localOperationId,
    async (client) => {
      await assertFoundationCeremonyActor(client, config, session);
      return lockFoundationPolicy(client, config, false);
    },
  );
  if (
    current.state !== 'ACTIVE' ||
    input.predecessorDigest !== `sha256:${current.digest.toString('hex')}`
  )
    throw denied();
  const candidate = foundationPolicySchema.parse({
    ...current.policy,
    revision: current.policy.revision + 1,
    predecessorDigest: input.predecessorDigest,
    readActions: input.readActions,
    approvalActions: input.approvalActions,
    mutations: input.mutations,
  });
  const expectedRevision = String(current.policy.revision);
  const request = {
    sessionToken,
    privacyDomainId: config.privacyDomainId,
    actionIntentId: foundationPolicyAdministration.updateAction,
    catalogOperationId: foundationPolicyAdministration.updateOperation,
    resourceId: current.policyId,
    stepUpRequired: false,
    proposedMutation: { candidate, expectedRevision },
  };
  const authority = await authorizeLocalPolicyAction(pool, kernel, request);
  const candidateDigest = canonicalAuthorizationDigest(candidate);
  const actionIntentDigest = await runScopedTransaction(
    pool,
    {
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      actionIntentId: foundationPolicyAdministration.updateAction,
    },
    localOperationId,
    async (client) => {
      const live = await readActiveFoundationPolicy(client, {
        participantId: config.participantId,
        envelopeId: authority.authorityEnvelopeId,
        trustKeyFile: config.trustKeyFile,
      });
      await assertFoundationPolicyUpdateRequest(client, request, authority, live);
      const action = await client.query<{ semantic_digest: Buffer }>(
        'select semantic_digest from control.action_intent where action_intent_id=$1',
        [foundationPolicyAdministration.updateAction],
      );
      if (action.rowCount !== 1) throw denied();
      await stageMutationCandidateInTransaction(client, {
        participantId: config.participantId,
        privacyDomainId: config.privacyDomainId,
        actionIntentId: foundationPolicyAdministration.updateAction,
        actionIntentDigest: `sha256:${action.rows[0]!.semantic_digest.toString('hex')}`,
        catalogOperationId: foundationPolicyAdministration.updateOperation,
        resourceType: foundationPolicyAdministration.resourceType,
        operationClass: 'UPDATE',
        resourceId: current.policyId,
        serverGeneratedResourceId: false,
        expectedRevision,
        idempotencyKey: input.idempotencyKey,
        candidateDigest,
        candidate,
        authorization: { ...authority, privacyDomainId: config.privacyDomainId },
      });
      return `sha256:${action.rows[0]!.semantic_digest.toString('hex')}`;
    },
  );
  return {
    policyId: current.policyId,
    candidateDigest,
    expectedRevision,
    candidate,
    actionIntentDigest,
  };
}
