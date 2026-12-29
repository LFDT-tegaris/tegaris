import { expect, it } from 'vitest';
import { initialMutationCandidateLifetimeMs } from './mutation-candidate-store.js';
const qa = {
  OPENPC_LOCAL_RUNTIME: '1',
  OPENPC_LOCAL_RUNTIME_QA_FIXTURE: '1',
  OPENPC_LOCAL_QA_DURATION_PROFILE: 'LOCAL_QA_10X',
};
it('issues five-hour initial QA candidates while preserving the normal thirty-minute baseline', () => {
  expect(initialMutationCandidateLifetimeMs({})).toBe(1_800_000);
  expect(initialMutationCandidateLifetimeMs(qa)).toBe(18_000_000);
});
it('rejects an unadmitted extended candidate profile', () => {
  for (const e of [
    { ...qa, OPENPC_LOCAL_RUNTIME: '0' },
    { ...qa, OPENPC_LOCAL_RUNTIME_QA_FIXTURE: '0' },
    { ...qa, OPENPC_LOCAL_QA_DURATION_PROFILE: 'unknown' },
  ])
    expect(() => initialMutationCandidateLifetimeMs(e)).toThrow();
});
