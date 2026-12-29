import { z } from 'zod';
import { uuidV7 } from './workbench-shared/lib/uuid-v7';

const simulationActor = z.object({
  sessionId: z.string(),
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
  contextEpoch: z.string(),
});
type SimulationActor = z.infer<typeof simulationActor>;
type SimulationAction = { path: string; actionIntentDigest: string };
const sameSimulationActor = (a: SimulationActor, b: SimulationActor) =>
  a.sessionId === b.sessionId &&
  a.principalId === b.principalId &&
  a.participantId === b.participantId &&
  a.privacyDomainId === b.privacyDomainId &&
  a.contextEpoch === b.contextEpoch;
const simulationResult = z.object({
  simulationId: z.uuid(),
  policyVersionId: z.uuid(),
  authorityLabel: z.literal('SIMULATION_ONLY'),
  completedAt: z.string(),
  evaluation: z.object({
    truthState: z.string(),
    permissions: z.array(z.string()),
  }),
});

export class UnknownSimulationAttempt extends Error {
  constructor(
    public readonly requestId: string,
    public readonly correlation: string,
  ) {
    super('The original simulation outcome is unknown.');
  }
}

/** Caller must hold the attempt's cross-tab lock and confirm that no original exists. */
export async function executeSimulation({
  actor,
  action,
  versionId,
  attemptKey,
  requestBody,
  isCurrent,
  keyPrefix = 'event-policy-simulate',
}: {
  actor: SimulationActor;
  action: SimulationAction;
  versionId: string;
  attemptKey: string;
  requestBody: unknown;
  isCurrent: () => boolean;
  keyPrefix?: 'event-policy-simulate' | 'ptv-policy-simulate' | 'policy-simulate';
}) {
  const bootstrapResponse = await fetch('/api/v1/ui/policy-session?action=simulate', {
    cache: 'no-store',
    credentials: 'same-origin',
  });
  if (!bootstrapResponse.ok) throw Error('Simulation setup is unavailable.');
  const bootstrap = z
    .object({
      path: z.string(),
      actionIntentDigest: z.string(),
      csrfToken: z.string().min(1),
    })
    .parse(await bootstrapResponse.json());
  if (bootstrap.path !== action.path || bootstrap.actionIntentDigest !== action.actionIntentDigest)
    throw Error('Simulation authority changed.');
  async function checkContext() {
    const response = await fetch('/api/v1/ui/local-session', {
      cache: 'no-store',
    });
    if (!response.ok) throw Error('Session unavailable.');
    const current = simulationActor
      .extend({
        authenticated: z.literal(true),
        contextMode: z.literal('PARTICIPANT'),
      })
      .parse(await response.json());
    if (!sameSimulationActor(actor, current) || !isCurrent()) throw Error('Workspace changed.');
  }
  await checkContext();
  const requestId = uuidV7(),
    correlation = uuidV7(),
    key = `${keyPrefix}-${uuidV7()}`;
  // Signed deployment bytes are needed only for the request. Keep a marker
  // for an uncertain original without persisting those bytes in browser storage.
  let retainedBody = requestBody;
  if (
    typeof requestBody === 'object' &&
    requestBody !== null &&
    !Array.isArray(requestBody) &&
    'signedTransaction' in requestBody
  ) {
    const { signedTransaction: _signedTransaction, ...rest } = requestBody as Record<
      string,
      unknown
    >;
    retainedBody = { ...rest, signedTransaction: '[redacted]' };
  }
  const original = {
    requestId,
    correlation,
    key,
    versionId,
    requestBody: retainedBody,
    originalActor: actor,
    actionIntentDigest: action.actionIntentDigest,
  };
  localStorage.setItem(attemptKey, JSON.stringify({ ...original, state: 'submitted' }));
  try {
    const response = await fetch(action.path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'Idempotency-Key': key,
        'OpenPC-Action-Intent-Digest': action.actionIntentDigest,
        'OpenPC-API-Version': '1',
        'OpenPC-Participant-ID': `urn:openpc:participant:${actor.participantId}`,
        'X-CSRF-Token': bootstrap.csrfToken,
        'X-Request-ID': requestId,
        'X-Correlation-ID': correlation,
      },
      body: JSON.stringify(requestBody),
    });
    // The BFF can emit a 4xx after forwarding; no non-success response
    // currently proves that the original owner operation did not commit.
    if (!response.ok) throw Error('unknown');
    const value = simulationResult.parse(await response.json());
    if (value.policyVersionId !== versionId) throw Error('unknown');
    await checkContext();
    localStorage.removeItem(attemptKey);
    return value;
  } catch {
    try {
      localStorage.setItem(attemptKey, JSON.stringify({ ...original, state: 'unknown' }));
    } catch {
      /* The submitted original was retained before dispatch. */
    }
    throw new UnknownSimulationAttempt(requestId, correlation);
  }
}
