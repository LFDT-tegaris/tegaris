import { z } from 'zod';
import { uiProblemCodes, type AuthorizedAction } from '@openpc/ui-shell';
import { uuidV7 } from './uuid-v7';

const digestPattern = /^sha256:[0-9a-f]{64}$/u;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;

export class RejectedPolicyDocument extends Error {
  constructor(readonly traceId: string) {
    super('Policy document rejected before version creation');
  }
}

export async function invokePolicyCommand(
  intent: string,
  action: AuthorizedAction,
  body: unknown,
  participantRef: string,
  idempotencyKey: string,
  beforePost?: () => Promise<void>,
) {
  const bootstrapResponse = await fetch(
    `/api/v1/ui/policy-session?action=${encodeURIComponent(intent)}`,
    { cache: 'no-store', credentials: 'same-origin' },
  );
  if (!bootstrapResponse.ok) throw new Error('Policy action bootstrap failed.');
  const bootstrap = z
    .object({
      path: z.string(),
      actionIntentDigest: z.string().regex(digestPattern),
      csrfToken: z.string().min(1),
    })
    .parse(await bootstrapResponse.json());
  if (
    bootstrap.path !== action.path ||
    bootstrap.actionIntentDigest !== action.actionIntentDigest ||
    !digestPattern.test(bootstrap.actionIntentDigest)
  )
    throw new Error('Policy action binding failed.');
  await beforePost?.();
  const requestId = uuidV7();
  const response = await fetch(action.path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': idempotencyKey,
      'OpenPC-Action-Intent-Digest': action.actionIntentDigest,
      'OpenPC-API-Version': '1',
      'OpenPC-Participant-ID': participantRef,
      'X-CSRF-Token': bootstrap.csrfToken,
      'X-Request-ID': requestId,
      'X-Correlation-ID': uuidV7(),
    },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const problem = await response.json().catch(() => undefined);
    if (
      intent === 'create-version' &&
      response.status === 400 &&
      problem?.type === 'https://errors.openpc.local/invalid-request' &&
      problem.code === uiProblemCodes.invalidRequest &&
      problem.status === 400 &&
      problem.title === 'Policy document rejected before version creation' &&
      problem.truthState === 'FAILED' &&
      problem.retryable === false &&
      typeof problem.traceId === 'string' &&
      uuidPattern.test(problem.traceId)
    )
      throw new RejectedPolicyDocument(problem.traceId);
    throw new Error('The policy owner rejected the action.');
  }
  return z.record(z.string(), z.unknown()).parse(await response.json());
}
