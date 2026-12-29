import { createHash } from 'node:crypto';
import { decodeCbor, encodeCbor, type CborValue } from './canonical-cbor.js';
import { uuidBytes } from './business-transition/payload.js';
import {
  assertEnvelopeScopeNarrowing,
  decodeEnvelopeScope,
  encodeEnvelopeScope,
} from './identity-envelope/codec.js';
import type { EnvelopeScope } from './identity-envelope/types.js';

export type RuntimeCeilingGrant = Pick<
  EnvelopeScope['runtime'],
  'resourceIds' | 'capabilityIds' | 'riskClasses'
>;

export interface RuntimeCeilingAdmission {
  readonly ceilingId: string;
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly platformContextId: string;
  readonly platformEpoch: string;
  readonly platformDigest: Buffer;
  readonly targetParticipantId: string;
  readonly targetPrivacyDomainId: string;
  readonly predecessorId?: string | null;
  readonly scope: EnvelopeScope;
  readonly grants?: readonly RuntimeCeilingGrant[];
  readonly operationId: string;
}
export function runtimeCeilingAdmissionPreimage(input: RuntimeCeilingAdmission): Buffer {
  if (
    !/^[1-9][0-9]{0,19}$/u.test(input.platformEpoch) ||
    BigInt(input.platformEpoch) > 18446744073709551615n ||
    !Buffer.isBuffer(input.platformDigest) ||
    input.platformDigest.length !== 32
  )
    throw new Error('Invalid runtime ceiling context');
  const fields = new Map<number, CborValue>([
    [
      0,
      input.grants?.length
        ? 'pc.identity.platform-runtime-ceiling.v3'
        : input.predecessorId
          ? 'pc.identity.platform-runtime-ceiling.v2'
          : 'pc.identity.platform-runtime-ceiling.v1',
    ],
    [1, uuidBytes(input.ceilingId)],
    [2, uuidBytes(input.participantId)],
    [3, uuidBytes(input.privacyDomainId)],
    [4, uuidBytes(input.platformContextId)],
    [5, BigInt(input.platformEpoch)],
    [6, input.platformDigest],
    [7, uuidBytes(input.targetParticipantId)],
    [8, uuidBytes(input.targetPrivacyDomainId)],
    [9, encodeEnvelopeScope(input.scope)],
    [10, uuidBytes(input.operationId)],
  ]);
  if (input.predecessorId) fields.set(11, uuidBytes(input.predecessorId));
  if (input.grants?.length) {
    if (!input.predecessorId) throw new Error('Scoped grants require a predecessor');
    fields.set(
      12,
      input.grants.map(({ resourceIds, capabilityIds, riskClasses }) => [
        resourceIds,
        capabilityIds,
        riskClasses,
      ]),
    );
  }
  return encodeCbor(fields);
}
export function runtimeCeilingAdmissionDigest(input: RuntimeCeilingAdmission): Buffer {
  return createHash('sha256').update(runtimeCeilingAdmissionPreimage(input)).digest();
}

function scopedBound(base: EnvelopeScope, grant: RuntimeCeilingGrant): EnvelopeScope {
  return {
    ...base,
    administration: {
      participantIds: [],
      privacyDomainIds: [],
      resourceIds: [],
      dataClasses: [],
      targetProfileIds: [],
      riskClasses: [],
      actionIntentIds: [],
    },
    runtime: { ...base.runtime, ...grant },
  };
}

export function readRuntimeCeilingAdmission(
  row: Omit<RuntimeCeilingAdmission, 'scope' | 'grants'> & {
    scopeCbor: Buffer;
    admissionCbor: Buffer;
    admissionDigest: Buffer;
  },
) {
  const scope = decodeEnvelopeScope(row.scopeCbor);
  const document = decodeCbor(row.admissionCbor);
  if (!(document instanceof Map)) throw new Error('Invalid ceiling admission');
  const entries = document.get(12) ?? [];
  if (!Array.isArray(entries)) throw new Error('Invalid ceiling grants');
  const grants = entries.map((entry: unknown): RuntimeCeilingGrant => {
    if (
      !Array.isArray(entry) ||
      entry.length !== 3 ||
      !entry.every(
        (values, index) =>
          Array.isArray(values) &&
          (values.length > 0 ||
            (index === 1 &&
              Array.isArray(entry[2]) &&
              entry[2].length === 1 &&
              entry[2][0] === 'LOW')) &&
          values.every(
            (value, i) => typeof value === 'string' && (i === 0 || values[i - 1] < value),
          ),
      )
    )
      throw new Error('Invalid ceiling grant');
    const [resourceIds, capabilityIds, riskClasses] = entry as [
      RuntimeCeilingGrant['resourceIds'],
      RuntimeCeilingGrant['capabilityIds'],
      RuntimeCeilingGrant['riskClasses'],
    ];
    const grant = { resourceIds, capabilityIds, riskClasses };
    encodeEnvelopeScope(scopedBound(scope, grant));
    return grant;
  });
  if (
    !runtimeCeilingAdmissionPreimage({ ...row, scope, grants }).equals(row.admissionCbor) ||
    !createHash('sha256').update(row.admissionCbor).digest().equals(row.admissionDigest)
  )
    throw new Error('Invalid ceiling admission binding');
  return { scope, grants };
}

export function selectRuntimeCeilingBound(
  ceiling: ReturnType<typeof readRuntimeCeilingAdmission>,
  permission: Pick<import('./identity-envelope/types.js').EnvelopeProposal, 'usable' | 'grantable'>,
): EnvelopeScope {
  for (const bound of [
    ceiling.scope,
    ...ceiling.grants.map((grant) => scopedBound(ceiling.scope, grant)),
  ]) {
    try {
      assertEnvelopeScopeNarrowing(bound, permission.usable);
      assertEnvelopeScopeNarrowing(bound, permission.grantable);
      return bound;
    } catch {
      // A single approved bound must cover both facets.
    }
  }
  throw new Error('Permission exceeds the runtime ceiling');
}
