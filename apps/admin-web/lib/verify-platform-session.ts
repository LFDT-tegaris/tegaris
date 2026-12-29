import { z } from 'zod';

const session = z.object({
  authenticated: z.literal(true),
  contextMode: z.literal('PLATFORM'),
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  privacyDomainId: z.uuid().nullish(),
  contextEpoch: z.string(),
});

/** Never present a Platform owner response after its browser context has changed. */
export async function verifyPlatformSession(
  expected: readonly (string | null | undefined)[],
  signal: AbortSignal,
) {
  if (expected.length !== 6 || !expected[0] || !expected[2] || !expected[3] || !expected[5])
    throw new Error('Platform session unavailable');
  const response = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
  const current = session.parse(response.ok ? await response.json() : undefined);
  const actual = [
    current.sessionId,
    current.contextMode,
    current.principalId,
    current.participantId,
    current.privacyDomainId,
    current.contextEpoch,
  ];
  if (expected.some((value, index) => (value ?? '') !== (actual[index] ?? '')))
    throw new Error('Platform session changed');
}
