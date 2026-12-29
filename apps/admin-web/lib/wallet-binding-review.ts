import { z } from 'zod';
import { onboardingActions } from '../../../packages/security-kernel/src/onboarding-identifiers';
import { deploymentSnapshot, digestJson } from './deployment-transaction';
import { sameSimulationActor, type SimulationActor } from './event-simulation';
import { verifySessionActor } from './verify-session-actor';

const chain = z
  .string()
  .regex(/^[1-9][0-9]{0,19}$/u)
  .refine((value) => BigInt(value) <= 18446744073709551615n);
export const walletCandidate = z.strictObject({
  walletBindingId: z.uuidv7(),
  subjectId: z.uuidv7(),
  chainId: chain,
  walletAddress: z.string().regex(/^0x[0-9a-f]{40}$/u),
  participantId: z.uuidv7(),
});
const walletResult = walletCandidate.extend({
  privacyDomainId: z.uuidv7(),
  state: z.enum(['ACTIVE', 'REVOKED']),
  bindingEpoch: z.string(),
  revision: z.string(),
  operationId: z.uuidv7(),
  permissionEffect: z.literal('NONE_WITHOUT_EFFECTIVE_AUTHORITY'),
});
const walletSnapshot = deploymentSnapshot.extend({ kind: z.literal('wallet-binding') });
export type WalletBindingSnapshot = z.infer<typeof walletSnapshot>;
export async function readWalletBindingSnapshot(
  actor: SimulationActor,
  id: string,
  signal: AbortSignal,
) {
  const response = await fetch(
    `/api/v1/ui/transaction-workbench?${new URLSearchParams({ approvalId: id })}`,
    { cache: 'no-store', signal },
  );
  const value = walletSnapshot.parse(response.ok ? await response.json() : undefined);
  const body = walletCandidate.parse(value.candidate.candidate);
  const approval = `urn:openpc:resource:${id}`;
  if (
    !sameSimulationActor(value.actor, actor) ||
    value.approval.approvalRequestId !== approval ||
    value.candidate.approvalRequestId !== approval ||
    value.approval.actionIntentId !== onboardingActions.updateParticipant ||
    value.candidate.actionIntentId !== onboardingActions.updateParticipant ||
    body.participantId !== actor.participantId ||
    value.candidate.resourceRef !== `urn:openpc:resource:${body.walletBindingId}` ||
    value.candidate.expectedRevision !== '0' ||
    value.approval.candidateDigest !== value.candidate.candidateDigest ||
    value.candidate.candidateDigest !== (await digestJson(body)) ||
    value.candidate.redactedFields.length !== 0 ||
    value.operation ||
    (value.result && value.candidate.state !== 'CONSUMED')
  )
    throw Error('Wallet binding review changed');
  if (value.result) {
    const result = walletResult.parse(value.result);
    if (
      result.walletBindingId !== body.walletBindingId ||
      result.subjectId !== body.subjectId ||
      result.chainId !== body.chainId ||
      result.walletAddress !== body.walletAddress ||
      result.participantId !== actor.participantId ||
      result.privacyDomainId !== actor.privacyDomainId ||
      value.candidate.operationRef !== `urn:openpc:operation:${result.operationId}`
    )
      throw Error('Wallet binding result changed');
  }
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return value;
}
