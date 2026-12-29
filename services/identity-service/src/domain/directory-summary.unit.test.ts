import { expect, it, vi } from 'vitest';
import type { PoolClient } from 'pg';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { directoryCandidateOperation } from '../contracts/directory-operations.js';
import { readDirectoryProposalSummary } from './directory-proposals.js';

it('checks the bound directory candidate without returning it to the list', async () => {
  const connectorId = '018f0000-0000-7000-8000-000000000801';
  const candidate = {
    change: { mutation: 'SUSPEND' as const, connectorId },
    expectedRevision: '1',
    profileDigest: `sha256:${'01'.repeat(32)}`,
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
          catalog_operation_id: directoryCandidateOperation(candidate),
        },
      ],
    });
  const summary = await readDirectoryProposalSummary(
    { query } as unknown as PoolClient,
    'participant',
    'domain',
    connectorId,
    digest,
    'approval',
  );
  expect(summary).toEqual({
    candidateDigest: digest,
    approvalRequestId: 'approval',
    makerPrincipalId: 'maker',
    catalogOperationId: 'ID-OP-DIRECTORY-CONNECTOR-SUSPEND',
    state: 'READY',
  });
  expect(summary).not.toHaveProperty('candidate');
  await expect(
    readDirectoryProposalSummary(
      { query } as unknown as PoolClient,
      'participant',
      'domain',
      connectorId,
      `sha256:${'00'.repeat(32)}`,
      'approval',
    ),
  ).rejects.toMatchObject({ code: 'PC-IDENTITY-1008' });
});
