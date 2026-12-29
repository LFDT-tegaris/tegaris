import type { Pool } from 'pg';
import { expect, it, vi } from 'vitest';
import { PostgresIdentityRepository } from './identity-kernel.js';

it('rejects mixed session, privacy domain, action or resource before accessing the database', async () => {
  const participantId = '018f0000-0000-7000-8000-000000000101';
  const sessionId = '018f0000-0000-7000-8000-000000000701';
  const actor = {
    platform: false,
    participantId,
    principalId: 'principal',
    sessionToken: `${participantId}.${sessionId}`,
  };
  const authority = {
    participantId,
    privacyDomainId: 'privacy',
    principalId: 'principal',
    sessionId,
    actionIntentId: 'ACT-PARTICIPANTS_READ_RESOURCE-V1',
    resourceId: 'resource',
  };
  const connect = vi.fn();
  const repository = new PostgresIdentityRepository({ connect } as unknown as Pool);
  for (const patch of [
    { sessionId: 'other' },
    { privacyDomainId: 'other' },
    { actionIntentId: 'other' },
    { resourceId: 'other' },
  ]) {
    await expect(
      repository.principalSummaries(actor, [
        { principalId: 'resource', authority: authority as never },
        { principalId: 'resource', authority: { ...authority, ...patch } as never },
      ]),
    ).rejects.toMatchObject({ code: 'PC-IDENTITY-1008' });
  }
  expect(connect).not.toHaveBeenCalled();
});
