import type { PoolClient } from 'pg';
import { explorerFlowDigest, explorerFlowStateCustody, explorerFlowToken } from './flow-custody.js';
import { explorerFlowAction, explorerFlowResume, explorerFlowStart } from './login-contract.js';
import {
  cancelExplorerFlow,
  createExplorerFlow,
  explorerFlowExpired,
  rotateExplorerFlowCsrf,
} from './flow-store.js';
import { matchesExplorerClient, type ExplorerRegistration } from './registration.js';

export async function startExplorerLoginFlow(
  client: PoolClient,
  registration: ExplorerRegistration,
  stateCustody: ReturnType<typeof explorerFlowStateCustody>,
  request: unknown,
) {
  const input = explorerFlowStart.safeParse(request);
  if (!input.success || !matchesExplorerClient(registration, input.data)) return undefined;
  const flow_id = explorerFlowToken();
  const custody = explorerFlowToken();
  const csrf_token = explorerFlowToken();
  const expiresAt = await createExplorerFlow(client, registration, input.data, {
    flowDigest: explorerFlowDigest(flow_id),
    custodyDigest: explorerFlowDigest(custody),
    csrfDigest: explorerFlowDigest(csrf_token),
    sealedState: await stateCustody.seal(flow_id, registration.registration_id, input.data.state),
    pkceChallenge: input.data.code_challenge,
  });
  if (!expiresAt) return undefined;
  return { flow_id, custody, csrf_token, expires_at: Math.floor(expiresAt.getTime() / 1000) };
}

export const ExplorerFlowResumeStatus = {
  Invalid: 'invalid',
  Denied: 'denied',
  Resumed: 'resumed',
} as const;

export async function resumeExplorerLoginFlow(
  client: PoolClient,
  registration: ExplorerRegistration,
  request: unknown,
) {
  const input = explorerFlowResume.safeParse(request);
  if (!input.success) return { status: ExplorerFlowResumeStatus.Invalid } as const;
  const csrf_token = explorerFlowToken();
  const custody = {
    flowDigest: explorerFlowDigest(input.data.flow_id),
    custodyDigest: explorerFlowDigest(input.data.custody),
  };
  const context = await rotateExplorerFlowCsrf(
    client,
    registration,
    custody,
    explorerFlowDigest(csrf_token),
  );
  if (context) return { status: ExplorerFlowResumeStatus.Resumed, csrf_token, context } as const;
  if (await explorerFlowExpired(client, registration, custody)) {
    return { status: ExplorerFlowResumeStatus.Invalid } as const;
  }
  return { status: ExplorerFlowResumeStatus.Denied } as const;
}

export async function cancelExplorerLoginFlow(
  client: PoolClient,
  registration: ExplorerRegistration,
  stateCustody: ReturnType<typeof explorerFlowStateCustody>,
  request: unknown,
) {
  const input = explorerFlowAction.safeParse(request);
  if (!input.success) return undefined;
  const sealed = await cancelExplorerFlow(
    client,
    registration,
    {
      flowDigest: explorerFlowDigest(input.data.flow_id),
      custodyDigest: explorerFlowDigest(input.data.custody),
    },
    explorerFlowDigest(input.data.csrf_token),
  );
  if (!sealed) return undefined;
  const callbackState = await stateCustody.open(
    input.data.flow_id,
    registration.registration_id,
    sealed,
  );
  if (!callbackState) return undefined;
  const query = new URLSearchParams({ error: 'access_denied', state: callbackState });
  return `${registration.redirect_uri}?${query}`;
}
