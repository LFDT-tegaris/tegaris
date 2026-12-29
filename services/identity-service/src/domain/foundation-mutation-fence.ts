import type { PoolClient } from 'pg';
import { hasCurrentFoundationMutationCandidate } from '../db/foundation-mutation-reads.js';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

import { evaluateFoundationPolicy } from './foundation-policy-decision.js';
import { readActiveFoundationPolicy } from './foundation-policy-store.js';
import { IdentityKernelError } from './identity-errors.js';

/** Recheck the approval's exact candidate against the current signed policy. */
export async function fenceFoundationApproval(
  client: PoolClient,
  input: {
    participantId: string;
    envelopeId: string;
    trustKeyFile: string;
    actionIntentId: string;
    candidateActionIntentId: string;
    candidateOperationId: string;
    candidateCreatedAt: Date;
  },
): Promise<void> {
  const current = await readActiveFoundationPolicy(client, input);
  if (
    input.candidateCreatedAt < current.activatedAt ||
    evaluateFoundationPolicy(
      current.policy,
      {
        kind: 'APPROVAL',
        actionIntentId: input.actionIntentId,
        candidateActionIntentId: input.candidateActionIntentId,
        candidateOperationId: input.candidateOperationId,
      },
      Date.now(),
    ).decision !== 'ALLOW'
  )
    throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
}

/** Recheck the signed policy in the transaction that stages or commits a mutation. */
export async function fenceFoundationMutation(
  client: PoolClient,
  input: {
    participantId: string;
    envelopeId: string;
    trustKeyFile: string;
    actionIntentId: string;
    catalogOperationId: string;
    candidate?: {
      privacyDomainId: string;
      makerPrincipalId: string;
      digest: Buffer;
    };
  },
): Promise<Awaited<ReturnType<typeof readActiveFoundationPolicy>>> {
  const current = await readActiveFoundationPolicy(client, input);
  if (
    evaluateFoundationPolicy(
      current.policy,
      {
        kind: 'MUTATION',
        actionIntentId: input.actionIntentId,
        catalogOperationId: input.catalogOperationId,
      },
      Date.now(),
    ).decision !== 'ALLOW'
  )
    throw new IdentityKernelError(onboardingErrors.invalidAuthentication);

  if (input.candidate) {
    if (
      !(await hasCurrentFoundationMutationCandidate(client, {
        participantId: input.participantId,
        ...input.candidate,
        actionIntentId: input.actionIntentId,
        catalogOperationId: input.catalogOperationId,
        activatedAt: current.activatedAt,
      }))
    )
      throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
  }
  return current;
}
