import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { encodeEnvelopeScope } from './identity-envelope/codec.js';
import type { EnvelopeScope } from './identity-envelope/types.js';
import {
  readRuntimeCeilingAdmission,
  runtimeCeilingAdmissionPreimage,
  selectRuntimeCeilingBound,
} from './runtime-ceiling.js';

const uuid = (suffix: string) => `00000000-0000-7000-8000-00000000000${suffix}`;
const ref = (suffix: string) => `urn:openpc:resource:${uuid(suffix)}`;
const scope: EnvelopeScope = {
  administration: {
    participantIds: [],
    privacyDomainIds: [],
    resourceIds: [],
    actionIntentIds: [],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: [],
  },
  runtime: {
    participantIds: [uuid('2')],
    privacyDomainIds: [uuid('3')],
    resourceIds: [ref('4'), ref('5')],
    riskClasses: ['LOW'],
    capabilityIds: ['CALL_RESULT_DISCLOSURE'],
    dataClasses: [],
    targetProfileIds: [],
  },
  validFromNs: '1000000000',
  validUntilNs: '99000000000',
  makerCheckerRequired: false,
  stepUpRequired: false,
  onwardDelegationDepth: 0,
};
const writer: EnvelopeScope = {
  ...scope,
  runtime: {
    ...scope.runtime,
    resourceIds: [ref('4'), ref('6')],
    capabilityIds: ['OPERATION_STATUS_DISCLOSURE', 'SIGNED_TRANSACTION_SUBMISSION'],
    riskClasses: ['HIGH'],
  },
};
function admission(scoped: boolean) {
  const input = {
    ceilingId: uuid('1'),
    participantId: uuid('7'),
    privacyDomainId: uuid('8'),
    platformContextId: uuid('9'),
    platformEpoch: '1',
    platformDigest: Buffer.alloc(32),
    targetParticipantId: uuid('2'),
    targetPrivacyDomainId: uuid('3'),
    operationId: uuid('a'),
    predecessorId: uuid('b'),
    scope,
    grants: scoped
      ? [
          {
            resourceIds: writer.runtime.resourceIds,
            capabilityIds: writer.runtime.capabilityIds,
            riskClasses: writer.runtime.riskClasses,
          },
        ]
      : [],
  };
  const admissionCbor = runtimeCeilingAdmissionPreimage(input);
  return {
    ...input,
    scopeCbor: encodeEnvelopeScope(scope),
    admissionCbor,
    admissionDigest: createHash('sha256').update(admissionCbor).digest(),
  };
}
describe('scoped runtime ceiling', () => {
  it('preserves the old Reader bound and admits the exact Writer bound', () => {
    const legacy = readRuntimeCeilingAdmission(admission(false));
    const expanded = readRuntimeCeilingAdmission(admission(true));
    expect(legacy.grants).toEqual([]);
    expect(selectRuntimeCeilingBound(expanded, { usable: scope, grantable: scope })).toEqual(
      legacy.scope,
    );
    expect(selectRuntimeCeilingBound(expanded, { usable: writer, grantable: writer })).toEqual(
      writer,
    );
  });
  it('rejects combining scopes to extend resources or to widen the grantable facet', () => {
    const expanded = readRuntimeCeilingAdmission(admission(true));
    const unrelated = { ...writer, runtime: { ...writer.runtime, resourceIds: [ref('5')] } };
    expect(() =>
      selectRuntimeCeilingBound(expanded, { usable: unrelated, grantable: unrelated }),
    ).toThrow();
    expect(() =>
      selectRuntimeCeilingBound(expanded, { usable: writer, grantable: scope }),
    ).toThrow();
  });
  it('binds the added risks in the existing admission digest', () => {
    const original = admission(true);
    const admissionCbor = runtimeCeilingAdmissionPreimage({
      ...original,
      grants: [{ ...original.grants[0]!, riskClasses: ['STANDARD'] }],
    });
    expect(() => readRuntimeCeilingAdmission({ ...original, admissionCbor })).toThrow();
  });
});
