import { describe, expect, it } from 'vitest';
import { currentWorkloadCredentialBinding, scopedPermission } from './runtime-authority-graph.js';

describe('runtime permission projection', () => {
  it.each([null, 'retained-recovery-evidence'])(
    'omits empty recovery provenance while retaining real recovery metadata (%s)',
    (recovery_case_id) => {
      const constraints = {
        authority_envelope_id: 'call-envelope',
        runtime_capability_ids: ['CALL_RESULT_DISCLOSURE'],
        resource_ids: ['runtime-binding'],
        risk_classes: ['LOW'],
        maker_checker_required: false,
        step_up_required: false,
        state: 'ACTIVE',
      };
      expect(
        scopedPermission(
          { ...constraints, recovery_case_id, privacy_domain_ids: ['selected', 'foreign'] },
          'selected',
        ),
      ).toEqual({
        ...constraints,
        privacy_domain_ids: ['selected'],
        ...(recovery_case_id === null ? {} : { recovery_case_id }),
      });
    },
  );
});

const credential = (workloadId: string, state = 'ACTIVE', valid_now = true) => ({
  principalId: 'principal',
  workloadId,
  source: { state, valid_now },
});

describe('current workload credential identity', () => {
  it('retains same-audience rollover and revoked history in the selected binding', () => {
    const rows = [credential('workload-a'), credential('workload-a', 'REVOKED')];
    expect(currentWorkloadCredentialBinding(rows)).toEqual({
      workloadId: 'workload-a',
      credentials: rows,
    });
  });
  it('preserves a genuine ambiguity between concurrently valid audiences', () => {
    expect(() => currentWorkloadCredentialBinding([credential('a'), credential('b')])).toThrow(
      'Ambiguous workload principal binding',
    );
  });
  it.each([
    ['REVOKED', true],
    ['ACTIVE', false],
    ['PENDING', true],
  ] as const)(
    'does not let %s historical or invalid credentials establish an audience',
    (state, valid) => {
      const live = credential('workload-a');
      expect(
        currentWorkloadCredentialBinding([live, credential('workload-b', state, valid)]),
      ).toEqual({ workloadId: 'workload-a', credentials: [live] });
      expect(
        currentWorkloadCredentialBinding([credential('workload-b', state, valid)]),
      ).toBeUndefined();
    },
  );
});
