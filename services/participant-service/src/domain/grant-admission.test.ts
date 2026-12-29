import { describe, expect, it } from 'vitest';
import type { PermissionSet } from './authority-kernel.js';
import { grantPathsConflict, grantsOverlap } from './grant-admission.js';

const now = new Date('2026-09-14T00:00:00Z');
const grant: PermissionSet = {
  participantId: 'participant-a',
  privacyDomainIds: ['privacy-a'],
  actionIntentIds: ['READ'],
  resourceIds: ['resource-a'],
  riskClasses: ['LOW'],
  validFrom: now,
  validUntil: new Date('2026-09-20T00:00:00Z'),
  makerCheckerRequired: true,
  stepUpRequired: true,
  onwardDelegationDepth: 2,
};
describe('grant conflict admission scope', () => {
  it('rejects wildcard intersections and overlapping future windows, including unbounded grants', () => {
    expect(grantsOverlap(grant, { ...grant, resourceIds: ['*'] }, now)).toBe(true);
    expect(
      grantsOverlap(
        grant,
        { ...grant, validFrom: new Date('2026-09-19T00:00:00Z'), validUntil: null },
        now,
      ),
    ).toBe(true);
    expect(grantsOverlap({ ...grant, validUntil: null }, { ...grant, validUntil: null }, now)).toBe(
      true,
    );
  });
  it('preserves disjoint participant, privacy, resource, action and half-open time scopes', () => {
    for (const change of [
      { participantId: 'participant-b' },
      { privacyDomainIds: ['privacy-b'] },
      { actionIntentIds: ['UPDATE'] },
      { resourceIds: ['resource-b'] },
      { validFrom: grant.validUntil!, validUntil: null },
      { validFrom: new Date('2026-09-01T00:00:00Z'), validUntil: now },
    ])
      expect(grantsOverlap(grant, { ...grant, ...change }, now)).toBe(false);
  });
  it('keeps administrative intent and runtime capability authority separate', () => {
    const runtime = {
      ...grant,
      actionIntentIds: [],
      capabilityIds: ['CALL_RESULT_DISCLOSURE'] as const,
    };
    expect(grantsOverlap(grant, runtime, now)).toBe(false);
    expect(grantsOverlap(runtime, runtime, now)).toBe(true);
    expect(
      grantsOverlap(runtime, { ...runtime, capabilityIds: ['GAS_ESTIMATE_DISCLOSURE'] }, now),
    ).toBe(false);
    expect(grantsOverlap(runtime, { ...runtime, riskClasses: ['HIGH'] }, now)).toBe(false);
    expect(grantsOverlap(grant, { ...grant, riskClasses: ['HIGH'] }, now)).toBe(true);
  });

  it('admits distinct runtime role paths without treating either role as an administrative grant', () => {
    const runtime = {
      ...grant,
      actionIntentIds: [],
      capabilityIds: ['SIGNED_TRANSACTION_SUBMISSION'] as const,
      riskClasses: ['HIGH'],
    };
    expect(grantsOverlap(runtime, runtime, now)).toBe(true);
    expect(grantPathsConflict(runtime, runtime, now, 'rpc-role', 'deployment-role')).toBe(false);
    expect(grantPathsConflict(runtime, runtime, now, 'deployment-role', 'rpc-role')).toBe(false);
    for (const [a, b] of [
      ['rpc-role', 'rpc-role'],
      ['rpc-role', undefined],
      [undefined, 'deployment-role'],
      [undefined, undefined],
    ])
      expect(grantPathsConflict(runtime, runtime, now, a, b)).toBe(true);
  });

  it('preserves administrative uniqueness for different roles and different risk labels', () => {
    expect(grantPathsConflict(grant, grant, now, 'maker-role', 'other-role')).toBe(true);
    expect(grantPathsConflict(grant, { ...grant, riskClasses: ['HIGH'] }, now, 'a', 'b')).toBe(
      true,
    );
    const mixed = { ...grant, capabilityIds: ['SIGNED_TRANSACTION_SUBMISSION'] as const };
    expect(grantPathsConflict(mixed, mixed, now, 'a', 'b')).toBe(true);
    expect(
      grantPathsConflict(mixed, { ...mixed, actionIntentIds: ['UPDATE'] }, now, 'a', 'b'),
    ).toBe(false);
  });

  it('retains disjointness and half-open expiry independently of role names', () => {
    const runtime = {
      ...grant,
      actionIntentIds: [],
      capabilityIds: ['CALL_RESULT_DISCLOSURE'] as const,
    };
    for (const change of [
      { participantId: 'other' },
      { privacyDomainIds: ['other'] },
      { resourceIds: ['other'] },
      { riskClasses: ['HIGH'] },
      { capabilityIds: ['SIGNED_TRANSACTION_SUBMISSION'] as const },
      { validUntil: now },
    ])
      expect(grantPathsConflict(runtime, { ...runtime, ...change }, now, 'same', 'same')).toBe(
        false,
      );
  });
});
