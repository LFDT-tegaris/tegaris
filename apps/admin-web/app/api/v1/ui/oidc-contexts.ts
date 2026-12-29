import { configuredDurationMs } from '../../../../../../packages/security-kernel/src/test-ttl-policy';
import { NextResponse, type NextRequest } from 'next/server';
import { z } from 'zod';

import { openBffPayload, sealBffPayload, type LocalConfig } from './local-runtime';

const cookieName = '__Host-openpc_oidc_contexts';
const lifetimeMs = 5 * 60 * 1000;
const contextSchema = z.strictObject({
  participantId: z.uuid(),
  kind: z.enum(['PLATFORM', 'PARTICIPANT']),
  label: z.string().min(1).max(160).optional(),
});
export const contextSelectionSchema = z.strictObject({
  status: z.literal('context_selection_required'),
  identityDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  contexts: z.array(contextSchema).min(2).max(64),
});
const storedSchema = contextSelectionSchema.omit({ contexts: true }).extend({
  contexts: z
    .array(z.union([contextSchema, z.string().regex(/^[A-Za-z0-9_-]{22}[pt]$/u)]))
    .min(2)
    .max(64),
  origin: z.url(),
  issuedAt: z.number().int().nonnegative(),
  expiresAt: z.number().int().positive().optional(),
});
export type ContextSelection = z.infer<typeof contextSelectionSchema>;

export function readOidcContexts(request: NextRequest, runtime: LocalConfig) {
  const parsed = storedSchema.safeParse(
    openBffPayload(request.cookies.get(cookieName)?.value, runtime.cookieKey, 'oidc-contexts'),
  );
  if (
    !parsed.success ||
    new URL(parsed.data.origin).host !== request.headers.get('host') ||
    parsed.data.issuedAt > Date.now() ||
    Date.now() >= (parsed.data.expiresAt ?? parsed.data.issuedAt + lifetimeMs)
  ) {
    return undefined;
  }
  const contexts = parsed.data.contexts.map((context) => {
    if (typeof context !== 'string') return context;
    const hex = Buffer.from(context.slice(0, 22), 'base64url').toString('hex');
    const participantId = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    return {
      participantId,
      kind: context.endsWith('p') ? ('PLATFORM' as const) : ('PARTICIPANT' as const),
    };
  });
  return { ...parsed.data, contexts };
}

export function setOidcContexts(
  response: NextResponse,
  selection: ContextSelection,
  origin: string,
  runtime: LocalConfig,
) {
  const issuedAt = Date.now();
  const expiresAt = issuedAt + configuredDurationMs('oidcTransactionMs', lifetimeMs);
  let payload = sealBffPayload(
    { ...selection, origin, issuedAt, expiresAt },
    runtime.cookieKey,
    'oidc-contexts',
  );
  // Large memberships still fit a browser cookie; labels are presentation only.
  if (payload.length > 3700) {
    const contexts = selection.contexts.map(
      ({ participantId, kind }) =>
        `${Buffer.from(participantId.replaceAll('-', ''), 'hex').toString('base64url')}${kind === 'PLATFORM' ? 'p' : 't'}`,
    );
    payload = sealBffPayload(
      { ...selection, contexts, origin, issuedAt, expiresAt },
      runtime.cookieKey,
      'oidc-contexts',
    );
  }
  if (payload.length > 3700) throw new Error('OIDC context selection exceeds cookie limit');
  response.cookies.set(cookieName, payload, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: Math.floor((expiresAt - issuedAt) / 1000),
  });
}

export function clearOidcContexts(response: NextResponse) {
  response.cookies.set(cookieName, '', {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: 0,
  });
}
