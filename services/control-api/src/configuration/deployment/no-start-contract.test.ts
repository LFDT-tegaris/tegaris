import { expect, it } from 'vitest';
import { deploymentSubmissionResponseSchema } from './submission-contract.js';
import { deploymentProjectionReadbackSchema } from './result-contract.js';

const id = '018f0000-0000-7000-8000-000000000701';
const closed = {
  deploymentSubmissionId: `urn:openpc:resource:${id}`,
  operationId: `urn:openpc:operation:${id}`,
  state: 'FAILED',
  truthState: 'FAILED',
  revision: '8',
  runtimePermission: 'NONE',
  attempt: null,
  occurrence: null,
  invalidation: null,
  association: null,
  associationCurrent: false,
  resultSchemaVersion: 'PC-DEPLOYMENT-NO-START-CLOSURE-1',
  noStartClosure: {
    state: 'CLOSED_NO_START',
    broadcasts: 0,
    resultDigest: 'ab'.repeat(32),
    observedAt: '2026-10-17T08:00:00Z',
    sequence: '8',
  },
};

it('represents a native no-start terminal separately from deployment success and chain evidence', () => {
  expect(deploymentSubmissionResponseSchema.parse(closed)).toEqual(closed);
  for (const delta of [
    { state: 'SUCCEEDED', truthState: 'SUCCESS' },
    { occurrence: {} },
    { attempt: {} },
    { association: {} },
    { associationCurrent: true },
    { constructorCigl: {} },
    { noStartClosure: { ...closed.noStartClosure, broadcasts: 1 } },
    { resultSchemaVersion: 'PC-DEPLOYMENT-JOURNAL-PROJECTION-2' },
    { resultSchemaVersion: undefined },
    { noStartClosure: undefined },
    { noStartClosure: { ...closed.noStartClosure, permission: 'SUBMIT' } },
  ]) {
    expect(deploymentSubmissionResponseSchema.safeParse({ ...closed, ...delta }).success).toBe(
      false,
    );
  }
});
it('keeps purpose-separated closure readback non-authorizing with no fabricated occurrence', () => {
  const proof = {
    identity: 'PC-DEPLOYMENT-NO-START-CLOSURE-1',
    authority: 'NONE',
    resultDigest: 'ab'.repeat(32),
    sequence: '8',
    observedAt: '2026-10-17T08:00:00Z',
    status: {
      operationId: `urn:openpc:operation:${id}`,
      signedTransactionHash: '0x' + 'cd'.repeat(32),
      attemptId: id,
      evidenceDigest: 'ef'.repeat(32),
      state: 'REJECTED',
      truthState: 'NOT_BROADCAST',
    },
    outcome: { attempt: null, occurrence: null, invalidation: null },
    association: null,
  };
  expect(deploymentProjectionReadbackSchema.parse(proof)).toEqual(proof);
  expect(
    deploymentProjectionReadbackSchema.safeParse({ ...proof, authority: 'OBSERVATION_ONLY' })
      .success,
  ).toBe(false);
  expect(
    deploymentProjectionReadbackSchema.safeParse({
      ...proof,
      constructorCigl: { outcome: 'MATCHED' },
    }).success,
  ).toBe(false);
  for (const delta of [
    { outcome: { attempt: {}, occurrence: null, invalidation: null } },
    { association: {} },
    { status: { ...proof.status, state: 'CONFIRMED', truthState: 'SUCCESS' } },
  ])
    expect(deploymentProjectionReadbackSchema.safeParse({ ...proof, ...delta }).success).toBe(
      false,
    );
});
