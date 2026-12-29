import { z } from 'zod';

import { foundationConfirmationAction } from '../../../../../../packages/security-kernel/src/foundation-policy-contract';
import { csrf } from './local-governance-api';
import { localOwnerFetch, type IdentitySession, type LocalConfig } from './local-runtime';

/** Read the current signed foundation from its owner for a Participant proposal. */
export async function readFoundationScope(runtime: LocalConfig, session: IdentitySession) {
  const token = await csrf(runtime, session, foundationConfirmationAction);
  if (!token) return undefined;
  const origin = new URL(runtime.publicApiUrl);
  const response = await localOwnerFetch(
    `${runtime.identityUrl}/internal/v1/local/foundation-policy`,
    {
      method: 'POST',
      cache: 'no-store',
      headers: {
        'Authorization': `Bearer ${runtime.identityToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sessionToken: session.sessionToken,
        csrfToken: token,
        origin: origin.origin,
        host: origin.host,
        request: { command: 'READ' },
      }),
    },
  ).catch(() => undefined);
  if (!response?.ok) return undefined;
  const parsed = z
    .object({
      state: z.literal('ACTIVE'),
      intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
      validUntil: z.iso.datetime(),
    })
    .safeParse(await response.json().catch(() => undefined));
  return parsed.success ? parsed.data : undefined;
}
