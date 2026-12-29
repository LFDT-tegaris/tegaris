import { NextResponse, type NextRequest } from 'next/server';
import { runtimePublicationSchema } from '../../../../lib/workbench-shared/lib/runtime-publication';
import { runtimePublicationReadAction } from '../../../../../../packages/security-kernel/src/runtime-identity-profiles';
import {
  identityCsrfResult,
  identityOwnerHeaders,
  localOwnerFetch,
  safeProblem,
  type IdentitySession,
  type LocalConfig,
} from './local-runtime';
import { isResponse, ownerJson } from './local-governance-api';

export async function prepareRuntimePublication(
  request: NextRequest,
  runtime: LocalConfig,
  session: IdentitySession,
  targetRuntimeId: string,
  actor: Record<string, string>,
) {
  const csrf = await identityCsrfResult(runtime, session, runtimePublicationReadAction);
  if (csrf.status !== 'ready')
    return safeProblem(csrf.status === 'denied' ? 'PC-AUTH-0005' : 'PC-INTEGRATION-5001', request);
  const response = await localOwnerFetch(
    `${runtime.identityUrl}/api/v1/identity/runtime-publications`,
    {
      method: 'POST',
      cache: 'no-store',
      headers: {
        ...identityOwnerHeaders(runtime, session, request.headers.get('origin')!),
        'X-CSRF-Token': csrf.csrfToken,
      },
      body: JSON.stringify({ targetRuntimeId }),
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(30_000)]),
    },
  ).catch(() => undefined);
  const result = await ownerJson(response, runtimePublicationSchema, request);
  if (isResponse(result)) return result;
  return NextResponse.json(
    { actor, publication: result },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
