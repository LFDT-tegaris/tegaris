import type { NextRequest } from 'next/server';
import {
  decodeBffSession,
  localOwnerFetch,
  sessionCookie,
  type IdentitySession,
  type LocalConfig,
} from './local-runtime';

export type SessionValidation =
  | { readonly status: 'authenticated'; readonly session: IdentitySession }
  | { readonly status: 'denied' }
  | { readonly status: 'unavailable' };

/** Transport failure is not proof that the browser's session was revoked. */
export async function readLocalSession(
  request: NextRequest,
  runtime: LocalConfig,
  options?: { readonly view?: 'full' | 'actor'; readonly recordActivity?: boolean },
): Promise<SessionValidation> {
  const local = decodeBffSession(request.cookies.get(sessionCookie)?.value, runtime.cookieKey);
  if (!local) return { status: 'denied' };
  const response = await localOwnerFetch(
    `${runtime.identityUrl}/internal/v1/local/session/validate`,
    {
      method: 'POST',
      cache: 'no-store',
      headers: {
        'Authorization': `Bearer ${runtime.identityToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sessionToken: local.sessionToken,
        ...(options?.view ? { view: options.view } : {}),
        ...(options?.recordActivity === undefined
          ? {}
          : { recordActivity: options.recordActivity }),
      }),
    },
  ).catch(() => undefined);
  if (response?.status === 401) return { status: 'denied' };
  if (!response?.ok) return { status: 'unavailable' };
  const value = (await response.json().catch(() => undefined)) as
    Omit<IdentitySession, 'sessionToken'> | undefined;
  if (
    !value ||
    !value.sessionId ||
    !value.principalId ||
    !value.participantId ||
    !['PLATFORM', 'PARTICIPANT'].includes(value.contextMode) ||
    local.sessionToken !== `${value.participantId}.${value.sessionId}`
  )
    return { status: 'unavailable' };
  if (value.role !== local.role) return { status: 'denied' };
  return { status: 'authenticated', session: { ...value, sessionToken: local.sessionToken } };
}
