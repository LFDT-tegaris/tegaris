import { expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { readParticipantInvitationSummary } from './participant-invitations.js';

it('returns only table fields, derives expiry, and does not fetch recipient or acceptance', async () => {
  const query = vi.fn().mockResolvedValue({
    rows: [
      {
        invitation_id: 'invitation',
        display_name: 'Operator',
        state: 'PENDING',
        expires_at: new Date('2026-01-01T00:00:00Z'),
        created_at: new Date('2025-01-01T00:00:00Z'),
        observed_at: new Date('2026-02-01T00:00:00Z'),
      },
    ],
  });
  const item = await readParticipantInvitationSummary(
    { query } as unknown as PoolClient,
    'participant',
    'privacy',
    'invitation',
  );
  expect(item).toEqual({
    invitationId: 'invitation',
    displayName: 'Operator',
    state: 'EXPIRED',
    createdAt: '2025-01-01T00:00:00.000Z',
    expiresAt: '2026-01-01T00:00:00.000Z',
  });
  expect(query.mock.calls[0]![1]).toEqual(['participant', 'privacy', 'invitation']);
  expect(query.mock.calls[0]![0]).not.toMatch(/recipient_|invitation_acceptance/);
});
