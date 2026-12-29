import { createHash } from 'node:crypto';
import { businessTransitionProfileForOperation } from '@openpc/security-kernel';
import { transitionStatePreimage } from '../../../../../packages/security-kernel/src/business-transition/state.js';
import type { CborValue } from '../../../../../packages/security-kernel/src/canonical-cbor.js';
import { uuidBytes } from '../../../../../packages/security-kernel/src/business-transition/payload.js';
import type { RuntimeCeilingRow } from '../../../../identity-service/src/db/runtime-ceiling-reads.js';
import {
  ConfigurationRepositoryError,
  configurationErrorCodes,
  type MutationContext,
} from '../persistence/types.js';
import { runtimeCeilingOperation } from './contract.js';

export function runtimeCeilingProjection(row: RuntimeCeilingRow) {
  return new Map<number, CborValue>([
    [0, uuidBytes(row.platformContextId)],
    [1, BigInt(row.platformEpoch)],
    [2, row.platformDigest],
    [3, uuidBytes(row.targetParticipantId)],
    [4, uuidBytes(row.targetPrivacyDomainId)],
    [5, createHash('sha256').update(row.scopeCbor).digest()],
    [6, row.admissionDigest],
    [7, 'ADMITTED'],
  ]);
}
export function bindRuntimeCeilingTransition(context: MutationContext, row: RuntimeCeilingRow) {
  const profile = businessTransitionProfileForOperation(runtimeCeilingOperation.catalogOperationId);
  if (
    !profile ||
    context.catalogOperationId !== profile.catalogOperationId ||
    context.aggregateType !== profile.aggregateType ||
    context.expectedRevision !== '0' ||
    context.resourceId !== row.ceilingId
  )
    throw new ConfigurationRepositoryError(configurationErrorCodes.conflict);
  const scope = {
    profileDigest: Buffer.from(profile.profileDigest.slice(7), 'hex'),
    participantId: row.participantId,
    privacyDomainId: row.privacyDomainId,
    aggregateType: profile.aggregateType,
    aggregateId: row.ceilingId,
  };
  const bind = (existence: 0 | 1) => {
    const preimage = transitionStatePreimage(
      scope,
      existence,
      BigInt(existence),
      existence === 0 ? new Map() : runtimeCeilingProjection(row),
    );
    return {
      preimage,
      reference: {
        existence,
        revision: BigInt(existence),
        stateDigest: createHash('sha256').update(preimage).digest(),
      },
    };
  };
  return { before: bind(0), after: bind(1) };
}
