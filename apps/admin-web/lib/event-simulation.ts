import { z } from 'zod';

export const simulationActor = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
  contextEpoch: z.string(),
});
export type SimulationActor = z.infer<typeof simulationActor>;
export const sameSimulationActor = (a: SimulationActor, b: SimulationActor) =>
  a.sessionId === b.sessionId &&
  a.principalId === b.principalId &&
  a.participantId === b.participantId &&
  a.privacyDomainId === b.privacyDomainId &&
  a.contextEpoch === b.contextEpoch;
export const readerChoice = z.object({
  identitySubjectId: z.uuidv7(),
  principalId: z.uuidv7(),
  displayLabel: z.string().min(1),
  assignmentId: z.uuidv7(),
  roleId: z.string(),
  roleName: z.string(),
  walletBindingId: z.uuidv7().nullable(),
  chainId: z.string().nullable(),
  walletAddress: z.string().nullable(),
});
export type ReaderChoice = z.infer<typeof readerChoice>;
export const readerPage = z.object({
  actor: simulationActor,
  items: z.array(readerChoice),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
});
export async function loadReaderPage(
  actor: SimulationActor,
  search: string,
  limit: number,
  signal: AbortSignal,
  cursor?: string | null,
) {
  const params = new URLSearchParams({
    method: 'eth_getLogs',
    search,
    limit: String(limit),
  });
  if (cursor) params.set('cursor', cursor);
  const response = await fetch(`/api/v1/ui/human-simulation-authorities?${params}`, {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('Readers unavailable.');
  const page = readerPage.parse(await response.json());
  if (!sameSimulationActor(page.actor, actor)) throw Error('Reader context changed.');
  const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
  if (!current.ok) throw Error('Reader context unavailable.');
  const session = simulationActor
    .extend({ authenticated: z.literal(true), contextMode: z.literal('PARTICIPANT') })
    .parse(await current.json());
  if (!sameSimulationActor(session, actor)) throw Error('Reader context changed.');
  return page;
}
export const simulationResult = z.object({
  simulationId: z.uuid(),
  policyVersionId: z.uuid(),
  authorityLabel: z.literal('SIMULATION_ONLY'),
  completedAt: z.string(),
  evaluation: z.object({
    truthState: z.string(),
    permissions: z.array(z.string()),
  }),
});
export type SimulationResult = z.infer<typeof simulationResult>;
export function uuidV7() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let timestamp = Date.now();
  for (let i = 5; i >= 0; i--) {
    bytes[i] = timestamp & 255;
    timestamp = Math.floor(timestamp / 256);
  }
  bytes[6] = (bytes[6] & 15) | 112;
  bytes[8] = (bytes[8] & 63) | 128;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
export type SimulationAction = {
  operationId: string;
  method: string;
  path: string;
  actionIntentDigest: string;
};
export async function loadSimulationAction(
  actor: SimulationActor,
  signal: AbortSignal,
): Promise<SimulationAction> {
  const requestId = uuidV7(),
    correlationId = uuidV7();
  const response = await fetch('/api/v1/ui/process-domains/policy-author-compose-simulate', {
    cache: 'no-store',
    credentials: 'same-origin',
    signal,
    headers: {
      'OpenPC-API-Version': '1',
      'OpenPC-Participant-ID': `urn:openpc:participant:${actor.participantId}`,
      'X-Request-ID': requestId,
      'X-Correlation-ID': correlationId,
    },
  });
  if (!response.ok) throw Error('Simulation authority is unavailable.');
  if (
    response.headers.get('x-request-id') !== requestId ||
    response.headers.get('x-correlation-id') !== correlationId
  )
    throw Error('Simulation authority response could not be verified.');
  const snapshot = z
    .object({
      authorityGeneration: z.string(),
      truthState: z.literal('SUCCESS'),
      completeness: z.literal('COMPLETE'),
      freshness: z.object({ state: z.literal('CURRENT') }),
      scope: z.object({
        plane: z.literal('PARTICIPANT'),
        participantId: z.string(),
        privacyDomainId: z.string(),
      }),
      authorizedActions: z.array(
        z.object({
          operationId: z.string(),
          method: z.string(),
          path: z.string(),
          actionIntentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
        }),
      ),
    })
    .parse(await response.json());
  if (
    snapshot.scope.participantId !== `urn:openpc:participant:${actor.participantId}` ||
    snapshot.scope.privacyDomainId !== `urn:openpc:privacy-domain:${actor.privacyDomainId}` ||
    snapshot.authorityGeneration !== actor.contextEpoch
  )
    throw Error('Simulation authority belongs to a different workspace.');
  const action = snapshot.authorizedActions.find(
    (item) => item.operationId === 'simulatePolicyVersion',
  );
  if (
    !action ||
    action.method !== 'POST' ||
    action.path !== '/api/v1/ui/process-domains/policy-author-compose-simulate/actions/simulate'
  )
    throw Error('Simulation action is not available.');
  return action;
}
