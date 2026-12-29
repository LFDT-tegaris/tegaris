import { expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { readWorkloadProposalSummary } from './workload-lifecycle-readback.js';

it('checks the workload candidate and approval binding without disclosing the candidate', async () => {
  const credentialId = '018f0000-0000-7000-8000-000000000801';
  const candidate = { credentialId, state: 'REVOKED' };
  const digest = canonicalAuthorizationDigest(candidate);
  const query = vi
    .fn()
    .mockResolvedValue({
      rowCount: 1,
      rows: [
        {
          maker_principal_id: 'maker',
          state: 'READY',
          expires_at: new Date('2026-01-01T00:00:00Z'),
          candidate_document: candidate,
          catalog_operation_id: 'ID-OP-WORKLOAD-REVOKE',
        },
      ],
    });
  const summary = await readWorkloadProposalSummary(
    { query } as unknown as PoolClient,
    'participant',
    'domain',
    credentialId,
    digest,
    'approval',
  );
  expect(summary).toEqual({
    candidateDigest: digest,
    approvalRequestId: 'approval',
    makerPrincipalId: 'maker',
    resourceId: credentialId,
    catalogOperationId: 'ID-OP-WORKLOAD-REVOKE',
    state: 'READY',
    expiresAt: '2026-01-01T00:00:00.000Z',
  });
  expect(summary).not.toHaveProperty('candidate');
  await expect(
    readWorkloadProposalSummary(
      { query } as unknown as PoolClient,
      'participant',
      'domain',
      credentialId,
      `sha256:${'00'.repeat(32)}`,
      'approval',
    ),
  ).rejects.toMatchObject({ code: 'PC-IDENTITY-1008' });
});
