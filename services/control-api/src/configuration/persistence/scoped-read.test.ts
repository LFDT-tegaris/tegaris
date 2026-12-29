import type { Pool, PoolClient } from 'pg';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  AuthorityFenceError,
  fenceBoundAuthorities,
} from '../../../../identity-service/src/db/authority-fence.js';
import { ScopedConfigurationRead, type ReadContext } from './scoped-read.js';

vi.mock('../../../../identity-service/src/db/authority-fence.js', async (importOriginal) => {
  const original =
    await importOriginal<typeof import('../../../../identity-service/src/db/authority-fence.js')>();
  return { ...original, fenceBoundAuthorities: vi.fn() };
});

const context: ReadContext = {
  resourceType: 'runtime-targets',
  resourceId: 'target',
  actionIntentId: 'ACT-RUNTIME_TARGETS_READ_RESOURCE-V1',
  authorization: {
    evidenceKind: 'READ_CONTEXT',
    participantId: 'participant',
    privacyDomainId: 'privacy',
    principalId: 'principal',
    sessionId: 'session',
    sessionEpoch: '2',
    participantEpoch: '3',
    principalEpoch: '4',
    assignmentId: 'assignment',
    assignmentEpoch: '5',
    authorityEnvelopeId: 'envelope',
    authorityEpoch: '6',
    delegationEpoch: '7',
    evidenceCbor: Buffer.alloc(0),
    evidenceDigest: Buffer.alloc(0),
    coseSign1: Buffer.alloc(0),
  },
};

function harness(admitted = true) {
  const events: string[] = [];
  const query = vi.fn(async (sql: string) => {
    events.push(sql);
    if (sql.includes('from control.assignment assignment')) {
      const bound = context.authorization;
      return {
        rowCount: 1,
        rows: [
          {
            participantEpoch: bound.participantEpoch,
            principalEpoch: bound.principalEpoch,
            assignmentId: bound.assignmentId,
            assignmentRowVersion: bound.assignmentEpoch,
            authorityEnvelopeId: bound.authorityEnvelopeId,
            authorityEpoch: bound.authorityEpoch,
            delegationEpoch: bound.delegationEpoch,
            sessionEpoch: bound.sessionEpoch,
          },
        ],
      };
    }
    return { rowCount: sql.includes('from control.action_intent') && !admitted ? 0 : 1, rows: [] };
  });
  const release = vi.fn();
  const client = { query, release } as unknown as PoolClient;
  const connect = vi.fn(async () => client);
  vi.mocked(fenceBoundAuthorities).mockImplementation(async () => {
    events.push('authority-fence');
    return {};
  });
  return {
    reader: new ScopedConfigurationRead({ connect } as unknown as Pool),
    events,
    query,
    release,
    connect,
    client,
  };
}

beforeEach(() => vi.resetAllMocks());

describe('current runtime custody reads', () => {
  it('fences runtime authority before reading current guarded metadata and again before commit', async () => {
    const h = harness();
    const result = await h.reader.executeCurrent(context, async () => {
      h.events.push('candidate-read');
      return 'candidate';
    });
    expect(result).toBe('candidate');
    expect(h.events[0]).toBe('begin isolation level read committed');
    const firstFence = h.events.indexOf('authority-fence');
    const read = h.events.indexOf('candidate-read');
    const lastFence = h.events.lastIndexOf('authority-fence');
    expect(h.events).not.toContain('select openpc.lock_runtime_artifact_disposition()');
    expect(firstFence).toBeLessThan(read);
    expect(read).toBeLessThan(lastFence);
    expect(h.events.at(-1)).toBe('commit');
    expect(fenceBoundAuthorities).toHaveBeenCalledWith(h.client, 'participant', [
      expect.objectContaining({
        sessionEpoch: '2',
        assignmentRowVersion: '5',
        authorityEpoch: '6',
        actionIntentId: context.actionIntentId,
        resourceId: 'target',
        privacyDomainId: 'privacy',
      }),
    ]);
  });

  it('preserves the disposition producer fences for evidence reads', async () => {
    const h = harness();
    await h.reader.executeCurrent(
      {
        ...context,
        resourceType: 'evidence-deletions',
        actionIntentId: 'ACT-EVIDENCE_DELETIONS_READ_RUNTIME_SOURCE-V1',
      },
      async () => 'plan',
    );
    expect(h.events.indexOf('select openpc.lock_runtime_artifact_disposition()')).toBeLessThan(
      h.events.indexOf('authority-fence'),
    );
  });

  it('rolls back a retired or busy runtime source without retrying or releasing its candidate', async () => {
    const h = harness();
    await expect(
      h.reader.executeCurrent(context, async () => {
        throw Object.assign(new Error('PC-DATA-6007'), { code: 'P0001' });
      }),
    ).rejects.toMatchObject({ message: 'PC-DATA-6007' });
    expect(h.events.at(-1)).toBe('rollback');
    expect(h.events).not.toContain('commit');
    expect(h.connect).toHaveBeenCalledTimes(1);
  });

  it.each([
    { resourceType: 'providers' },
    { actionIntentId: 'ACT-RUNTIME_TARGETS_UPDATE_RESOURCE-V1' },
  ])('rejects a scope outside the exact read allowlist before connecting: %j', async (override) => {
    const h = harness();
    await expect(
      h.reader.executeCurrent({ ...context, ...override }, async () => 'candidate'),
    ).rejects.toMatchObject({ code: 'PC-AUTH-0005' });
    expect(h.connect).not.toHaveBeenCalled();
  });

  it('rolls back without reading when the assignment no longer admits the read', async () => {
    const h = harness(false);
    const read = vi.fn();
    await expect(h.reader.executeCurrent(context, read)).rejects.toMatchObject({
      code: 'PC-AUTH-0005',
    });
    expect(read).not.toHaveBeenCalled();
    expect(h.events.at(-1)).toBe('rollback');
    expect(h.events).not.toContain('commit');
  });

  it('withholds the candidate when authority expires before commit', async () => {
    const h = harness();
    vi.mocked(fenceBoundAuthorities)
      .mockResolvedValueOnce({})
      .mockRejectedValueOnce(new AuthorityFenceError());
    await expect(h.reader.executeCurrent(context, async () => 'candidate')).rejects.toMatchObject({
      code: 'PC-AUTH-0005',
    });
    expect(h.events.at(-1)).toBe('rollback');
    expect(h.events).not.toContain('commit');
    expect(h.connect).toHaveBeenCalledTimes(1);
  });

  it('rejects missing session epoch without releasing an observation', async () => {
    const h = harness();
    const read = vi.fn();
    const authorization = { ...context.authorization };
    delete authorization.sessionEpoch;
    await expect(
      h.reader.executeCurrent({ ...context, authorization }, read),
    ).rejects.toMatchObject({ code: 'PC-AUTH-0005' });
    expect(read).not.toHaveBeenCalled();
    expect(h.events.at(-1)).toBe('rollback');
  });

  it('keeps ordinary reads in their read-only repeatable snapshot', async () => {
    const h = harness();
    await h.reader.execute(context, async () => 'record');
    expect(h.events[0]).toBe('begin isolation level repeatable read read only');
    expect(fenceBoundAuthorities).not.toHaveBeenCalled();
    expect(h.events).not.toContain('select openpc.lock_runtime_artifact_disposition()');
  });
});
