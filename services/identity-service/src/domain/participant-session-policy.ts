import type { PoolClient } from 'pg';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { evaluateFoundationPolicy } from './foundation-policy-decision.js';
import { readActiveFoundationPolicy } from './foundation-policy-store.js';
import { IdentityKernelError } from './identity-errors.js';

/** The local foundation policy may narrow a verified session-entry grant. */
export async function requireParticipantSessionPolicy(
  client: PoolClient,
  input: {
    participantId: string;
    envelopeId: string;
    actionIntentId: string;
    trustKeyFile: string;
  },
): Promise<void> {
  const policy = await readActiveFoundationPolicy(client, input).catch((error: unknown) => {
    if (error instanceof IdentityKernelError)
      throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
    throw error;
  });
  const decision = evaluateFoundationPolicy(
    policy.policy,
    {
      kind: 'READ_OR_SESSION',
      actionIntentId: input.actionIntentId,
    },
    Date.now(),
  );
  if (decision.decision === 'UNAVAILABLE')
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  if (decision.decision !== 'ALLOW')
    throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
}

export function localParticipantSessionPolicy(
  actionIntentId: string = onboardingActions.createSession,
) {
  if (process.env.OPENPC_LOCAL_RUNTIME !== '1') return undefined;
  const trustKeyFile = process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE;
  if (!trustKeyFile) throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  return (client: PoolClient, participantId: string, envelopeId: string) =>
    requireParticipantSessionPolicy(client, {
      participantId,
      envelopeId,
      actionIntentId,
      trustKeyFile,
    });
}
