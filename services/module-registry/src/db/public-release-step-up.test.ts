import { createHash } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { describe, expect, it, vi } from 'vitest';
import { canonicalJson } from '../domain/digest.js';
import type { PublicApprovalScope, ApprovalDecisionAuthority } from './public-approval-store.js';
import { publishPublicReleaseBundle } from './public-release-store.js';

vi.mock('./public-approval-store.js', () => ({
  inScope: async (pool: Pool, _scope: unknown, operation: (db: PoolClient) => unknown) =>
    operation((await pool.connect()) as PoolClient),
  assertActionIntent: vi.fn(async () => Buffer.alloc(32)),
  reserveOperation: vi.fn(async () => undefined),
  completeOperation: vi.fn(async () => ({ state: 'SUCCEEDED' })),
}));

const id = (n: number) => `018f0000-0000-7000-8000-${String(n).padStart(12, '0')}`;
const scope = {
  participantId: id(101),
  privacyDomainId: id(201),
  principalId: id(112),
  operationId: id(501),
  actionIntentId: 'ACT-POLICY_ACTIVATE_PUBLISH-V1',
} as PublicApprovalScope;
const authority = {
  sessionId: id(701),
  participantEpoch: '1',
  principalEpoch: '1',
} as unknown as ApprovalDecisionAuthority;

describe('release publication current one-use step-up', () => {
  it.each([0, 1, 2])('requires exactly one owning proof (owner returned %i)', async (count) => {
    const queries: string[] = [];
    const query = vi.fn(async (sql: string) => {
      queries.push(sql);
      if (sql.includes('from control.policy_release_bundle'))
        return {
          rowCount: 1,
          rows: [
            {
              createdByPrincipalId: id(111),
              policyVersionId: id(601),
              state: 'DRAFT',
              revision: '1',
              manifestDigest: Buffer.alloc(32, 1),
              dependencyClosureDigest: Buffer.alloc(32, 2),
            },
          ],
        };
      if (sql.includes('from control.approval_request'))
        return { rowCount: 1, rows: [{ approvalRequestId: id(801) }] };
      if (sql.includes('from control.mfa_challenge'))
        return {
          rowCount: count,
          rows: Array.from({ length: count }, () => ({
            mfaChallengeId: id(901),
            evidenceCbor: Buffer.from('receipt'),
            evidenceDigest: Buffer.alloc(32),
            coseSign1: Buffer.from('signature'),
            assertionBindingDigest: Buffer.alloc(32),
          })),
        };
      if (sql.includes('update control.policy_release_bundle'))
        return { rowCount: 1, rows: [{ revision: '2' }] };
      if (sql.includes('insert into control.outbox_aggregate_head'))
        return { rowCount: 1, rows: [{ sequence: '1' }] };
      return { rowCount: 1, rows: [] };
    });
    const pool = { connect: async () => ({ query }) } as unknown as Pool;
    const input =
      'sha256:' +
      createHash('sha256')
        .update(
          canonicalJson({
            actionIntentId: scope.actionIntentId,
            targetRef: 'urn:openpc:resource:' + id(601),
            manifestDigest: 'sha256:' + Buffer.alloc(32, 1).toString('hex'),
            dependencyClosureDigest: 'sha256:' + Buffer.alloc(32, 2).toString('hex'),
            expectedRevision: '1',
          }),
        )
        .digest('hex');
    const result = publishPublicReleaseBundle(pool, scope, authority, id(601), '1', input);
    if (count === 1) await expect(result).resolves.toEqual({ state: 'SUCCEEDED' });
    else {
      await expect(result).rejects.toThrow();
      expect(queries.some((sql) => sql.includes('update control.policy_release_bundle'))).toBe(
        false,
      );
      expect(queries.some((sql) => sql.includes('update control.mfa_challenge'))).toBe(false);
    }
    const proof = queries.find((sql) => sql.includes('from control.mfa_challenge'))!;
    expect(proof).toContain('proof_session.step_up_mfa_challenge_id=challenge.mfa_challenge_id');
    expect(proof).toContain("challenge.consumed_at>=clock_timestamp()-interval '5 minutes'");
    expect(proof).toContain('(challenge.used_at is null or challenge.used_operation_id=$7)');
    expect(proof).toContain('limit 2 for update of challenge');
  });
});
