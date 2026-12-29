import { expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { invitationAction, invitationOperationIds } from '../contracts/invitation-operations.js';
import { readInvitationProposalSummary } from './invitation-proposals.js';

it('returns a minimal invitation summary only for the bound, intact candidate', async () => {
  const invitationId = '018f0000-0000-7000-8000-000000000801';
  const candidate = {
    change: { mutation: 'REVOKE' as const, invitationId },
    expectedRevision: '1',
    issuer: 'https://example.test',
    audience: 'test',
  };
  const digest = canonicalAuthorizationDigest(candidate);
  const query = vi
    .fn()
    .mockResolvedValue({
      rowCount: 1,
      rows: [
        {
          maker_principal_id: 'maker',
          expected_revision: '1',
          state: 'READY',
          candidate_document: candidate,
          catalog_operation_id: invitationOperationIds.REVOKE,
          action_intent_id: invitationAction(candidate),
        },
      ],
    });
  const summary = await readInvitationProposalSummary(
    { query } as unknown as PoolClient,
    'participant',
    'domain',
    invitationId,
    digest,
    'approval',
  );
  expect(summary).toEqual({
    candidateDigest: digest,
    approvalRequestId: 'approval',
    makerPrincipalId: 'maker',
    mutation: 'REVOKE',
    label: null,
    state: 'READY',
  });
  expect(summary).not.toHaveProperty('candidate');
  await expect(
    readInvitationProposalSummary(
      { query } as unknown as PoolClient,
      'participant',
      'domain',
      invitationId,
      `sha256:${'00'.repeat(32)}`,
      'approval',
    ),
  ).rejects.toMatchObject({ code: 'PC-IDENTITY-1008' });
});
