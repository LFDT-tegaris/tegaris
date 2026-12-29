import { moduleInventoryLimit } from '../domain/module-release-limits.js';
import { createHash } from 'node:crypto';
import { businessTransitionProfileForOperation } from '@openpc/security-kernel';
import {
  transitionStatePreimage,
  type CborValue,
} from '@openpc/security-kernel/business-transition/state';
import { decodeCbor, encodeCbor } from '../../../../packages/security-kernel/src/canonical-cbor.js';
import { uuidBytes } from '../../../../packages/security-kernel/src/business-transition/payload.js';
import type { MutationContext } from '../../../control-api/src/configuration/persistence/types.js';
import { moduleSuccessorOperation } from '../module-successor-contract.js';
import { ContractError, moduleErrors } from '../domain/errors.js';
import type { AdmissionState } from './module-admission-state.js';
import { moduleLifecycleProjection } from './module-lifecycle-state.js';
import type { ModuleSuccessorMetadata } from './module-successor-reads.js';

export interface ModuleSuccessorMemberState {
  readonly installationId: string;
  readonly beforeVersionId: string;
  readonly afterVersionId: string;
  readonly beforeConfigurationId: string;
  readonly afterConfigurationId: string;
  readonly beforeOperationId: string;
  readonly before: AdmissionState;
  readonly after: AdmissionState;
}

/** Member base projections omit cohort metadata. Including their own membership
 * digest here would create a circular digest dependency. The anchor signs it. */
export function encodeModuleSuccessorMembers(members: readonly ModuleSuccessorMemberState[]) {
  return encodeCbor(
    members.map(
      (member) =>
        new Map<number, CborValue>([
          [0, member.before.moduleId],
          [1, uuidBytes(member.installationId)],
          [2, uuidBytes(member.beforeVersionId)],
          [3, uuidBytes(member.afterVersionId)],
          [4, BigInt(member.before.revision)],
          [5, BigInt(member.after.revision)],
          [6, uuidBytes(member.beforeConfigurationId)],
          [7, uuidBytes(member.afterConfigurationId)],
          [8, BigInt(member.before.generation)],
          [9, BigInt(member.after.generation)],
          [10, moduleLifecycleProjection(member.before)],
          [11, moduleLifecycleProjection(member.after)],
          [12, uuidBytes(member.beforeOperationId)],
        ]),
    ),
  );
}

function projection(state: AdmissionState, metadata?: ModuleSuccessorMetadata) {
  const value = moduleLifecycleProjection(state);
  if (metadata) {
    for (const [key, bytes] of [
      [11, metadata.membersDigest],
      [12, metadata.preservationDigest],
      [13, metadata.comparisonDigest],
      [14, metadata.sourceDigest],
      [15, metadata.successorDigest],
    ] as const) {
      if (!Buffer.isBuffer(bytes) || bytes.length !== 32)
        throw new ContractError(moduleErrors.incompatibleRelease);
      value.set(key, bytes);
    }
  }
  return value;
}

export function bindModuleSuccessorTransition(
  context: MutationContext,
  before: AdmissionState,
  after: AdmissionState,
  previous: ModuleSuccessorMetadata | undefined,
  next: ModuleSuccessorMetadata,
) {
  const profile = businessTransitionProfileForOperation(
    moduleSuccessorOperation.catalogOperationId,
  );
  if (
    profile?.profileId !== 'pc.control.module.upgrade' ||
    context.catalogOperationId !== moduleSuccessorOperation.catalogOperationId ||
    context.actionIntentId !== moduleSuccessorOperation.actionIntentId ||
    context.aggregateType !== profile.aggregateType ||
    before.state !== 'ENABLED' ||
    after.state !== 'ENABLED' ||
    !before.active ||
    !after.active ||
    before.revision !== context.expectedRevision ||
    BigInt(after.revision) !== BigInt(before.revision) + 1n ||
    BigInt(after.revision) > 18446744073709551615n ||
    BigInt(after.generation) !== BigInt(before.generation) + 1n ||
    before.moduleId !== after.moduleId ||
    before.manifestDigest.equals(after.manifestDigest) ||
    !before.activeManifestDigest?.equals(before.manifestDigest) ||
    !after.activeManifestDigest?.equals(after.manifestDigest) ||
    !Buffer.isBuffer(before.evaluationDigest) ||
    before.evaluationDigest.length !== 32 ||
    !Buffer.isBuffer(after.evaluationDigest) ||
    after.evaluationDigest.length !== 32
  )
    throw new ContractError(moduleErrors.incompatibleRelease);
  const bind = (state: AdmissionState, metadata: ModuleSuccessorMetadata | undefined) => {
    const revision = BigInt(state.revision);
    const preimage = transitionStatePreimage(
      {
        profileDigest: Buffer.from(profile.profileDigest.slice(7), 'hex'),
        participantId: context.authorization.participantId,
        privacyDomainId: context.authorization.privacyDomainId,
        aggregateType: profile.aggregateType,
        aggregateId: context.resourceId,
      },
      1,
      revision,
      projection(state, metadata),
    );
    return {
      preimage,
      reference: {
        existence: 1 as const,
        revision,
        stateDigest: createHash('sha256').update(preimage).digest(),
      },
    };
  };
  return { before: bind(before, previous), after: bind(after, next) };
}

/** Compare a current member with the real anchor receipt. No invented receipt
 * or generation is created for a non-anchor installation. */
export function verifyModuleSuccessorMemberReceipt(input: {
  readonly participantId: string;
  readonly privacyDomainId: string;
  readonly installationId: string;
  readonly versionId: string;
  readonly configurationId: string;
  readonly state: AdmissionState;
  readonly membersCbor: Buffer;
  readonly metadata: ModuleSuccessorMetadata;
  readonly profileDigest: Buffer;
  readonly anchorId: string;
  readonly anchorRevision: string;
  readonly afterPreimage: Buffer;
}): void {
  const fail = () => {
    throw new ContractError(moduleErrors.incompatibleRelease);
  };
  const profile = businessTransitionProfileForOperation(
    moduleSuccessorOperation.catalogOperationId,
  );
  if (
    !profile ||
    !input.profileDigest.equals(Buffer.from(profile.profileDigest.slice(7), 'hex')) ||
    !createHash('sha256').update(input.membersCbor).digest().equals(input.metadata.membersDigest)
  )
    fail();
  const members = decodeCbor(input.membersCbor);
  if (!Array.isArray(members) || members.length < 1 || members.length > moduleInventoryLimit)
    return fail();
  let previous = '';
  const ids = new Set<string>();
  let current: ReadonlyMap<number, CborValue> | undefined;
  let anchor: ReadonlyMap<number, CborValue> | undefined;
  for (const member of members) {
    if (
      !(member instanceof Map) ||
      member.size !== 13 ||
      [...Array(13).keys()].some((key) => !member.has(key))
    )
      return fail();
    const name = member.get(0);
    const id = member.get(1);
    if (
      typeof name !== 'string' ||
      name <= previous ||
      !Buffer.isBuffer(id) ||
      id.length !== 16 ||
      ids.has(id.toString('hex'))
    )
      return fail();
    previous = name;
    ids.add(id.toString('hex'));
    if (id.equals(uuidBytes(input.installationId))) current = member;
    if (id.equals(uuidBytes(input.anchorId))) anchor = member;
  }
  if (
    !current ||
    !anchor ||
    current.get(0) !== input.state.moduleId ||
    !encodeCbor(current.get(3)!).equals(encodeCbor(uuidBytes(input.versionId))) ||
    !encodeCbor(current.get(7)!).equals(encodeCbor(uuidBytes(input.configurationId))) ||
    current.get(5) !== BigInt(input.state.revision) ||
    current.get(9) !== BigInt(input.state.generation) ||
    !encodeCbor(current.get(11)!).equals(encodeCbor(moduleLifecycleProjection(input.state))) ||
    anchor.get(5) !== BigInt(input.anchorRevision) ||
    !(anchor.get(11) instanceof Map)
  )
    return fail();
  const root = new Map(anchor.get(11) as ReadonlyMap<number, CborValue>);
  const metadata = input.metadata;
  for (const [key, value] of [
    [11, metadata.membersDigest],
    [12, metadata.preservationDigest],
    [13, metadata.comparisonDigest],
    [14, metadata.sourceDigest],
    [15, metadata.successorDigest],
  ] as const)
    root.set(key, value);
  const expected = transitionStatePreimage(
    {
      profileDigest: input.profileDigest,
      participantId: input.participantId,
      privacyDomainId: input.privacyDomainId,
      aggregateType: 'module-registration',
      aggregateId: input.anchorId,
    },
    1,
    BigInt(input.anchorRevision),
    root,
  );
  if (!expected.equals(input.afterPreimage)) fail();
}
