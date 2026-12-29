import type { PoolClient } from 'pg';
import {
  readRuntimeAuthorityGraph,
  sourceDigest,
  type HumanAuthoritySource,
  type SourceValue,
} from './runtime-authority-graph.js';

/** Advisory source under the simulation owner's Participant fence. Resolve a
 * stable human identity to its real scoped membership; never mint a workload,
 * session, wallet proof or execution credential for simulation. */
export async function readHumanPolicyPrediction(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  identitySubjectId: string,
  evaluatedAtMs: number,
) {
  if (!Number.isSafeInteger(evaluatedAtMs) || evaluatedAtMs < 0)
    throw new Error('Invalid human prediction clock');
  const graph = await readRuntimeAuthorityGraph(client, participantId, privacyDomainId);
  const actors = graph.actors.filter(
    (actor): actor is HumanAuthoritySource =>
      actor.kind === 'USER' && actor.identitySubjectId === identitySubjectId,
  );
  if (actors.length !== 1) throw new Error('Human prediction membership unavailable');
  const actor = actors[0]!;
  const principal = actor.principal as Readonly<Record<string, SourceValue>>;
  if (
    principal.state !== 'ACTIVE' ||
    principal.kind !== 'USER' ||
    principal.participant_id !== participantId ||
    principal.principal_id !== actor.principalId
  )
    throw new Error('Human prediction principal unavailable');
  const source = {
    participant: graph.participant,
    privacy: graph.privacy,
    identitySubjectId: actor.identitySubjectId,
    principalId: actor.principalId,
    membership: actor.membership,
    principal: actor.principal,
    paths: actor.paths,
    envelopes: actor.envelopes,
    revocations: actor.revocations,
    walletBindings: actor.walletBindings,
  };
  return {
    principalId: actor.principalId,
    input: {
      ...source,
      sourceDigest: sourceDigest(source).toString('hex'),
      evaluatedAtNs: (BigInt(evaluatedAtMs) * 1_000_000n).toString(),
    },
    nextTransitionNs: graph.nextTransitionNs,
  };
}

export type HumanPolicyPredictionInput = Awaited<
  ReturnType<typeof readHumanPolicyPrediction>
>['input'];
