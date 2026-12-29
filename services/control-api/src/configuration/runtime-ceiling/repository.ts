import { createHash } from 'node:crypto';
import type { Pool } from 'pg';
import { encodeEnvelopeScope } from '../../../../../packages/security-kernel/src/identity-envelope/codec.js';
import type { EnvelopeScope } from '../../../../../packages/security-kernel/src/identity-envelope/types.js';
import {
  assertFactProducerCeilingFacet,
  factProducerScope,
} from '../../../../../packages/security-kernel/src/identity-envelope/scope-facets.js';
import {
  readRuntimeCeilingAdmission,
  runtimeCeilingAdmissionPreimage,
} from '../../../../../packages/security-kernel/src/runtime-ceiling.js';
import { fenceEnvelopePlatformScope } from '../../../../identity-service/src/db/platform-envelope-scope.js';
import {
  fenceEnvelopeProposalParticipants,
  inEnvelopeParticipantScope,
} from '../../../../identity-service/src/db/identity-envelope-proposal.js';
import {
  assertRuntimeCeilingTarget,
  runtimeAdmissionClock,
  selectRuntimeCeiling,
  selectCurrentRuntimeCeiling,
  type RuntimeCeilingRow,
} from '../../../../identity-service/src/db/runtime-ceiling-reads.js';
import { insertRuntimeCeiling } from '../../../../identity-service/src/db/runtime-ceiling-writes.js';
import { AtomicConfigurationMutation } from '../persistence/atomic-mutation.js';
import type { ConfigurationBusinessEvidence } from '../persistence/business-receipt-writer.js';
import type { IdentityRuntimeVerifier } from '../../../../identity-service/src/domain/identity-runtime-crypto.js';
import {
  ConfigurationRepositoryError,
  configurationErrorCodes,
  type MutationContext,
} from '../persistence/types.js';
import { ScopedConfigurationRead, type ReadContext } from '../persistence/scoped-read.js';
import { bindRuntimeCeilingTransition } from './state.js';
import {
  admitRuntimeCeilingSchema,
  runtimeCeilingSourceSchema,
  runtimeCeilingViewSchema,
  type AdmitRuntimeCeiling,
} from './contract.js';

const denied = () => new ConfigurationRepositoryError(configurationErrorCodes.invalidContext);
/** Explicit bounded admission, including after expiry. No administrator handoff, key rotation,
 * automatic renewal or generic ceiling lifecycle is introduced here. */
export class RuntimeCeilingRepository {
  constructor(
    private readonly pool: Pool,
    private readonly identity?: IdentityRuntimeVerifier,
    private readonly evidence?: ConfigurationBusinessEvidence,
  ) {}

  source(context: ReadContext) {
    return new ScopedConfigurationRead(this.pool).executeCurrent(context, async (client) => {
      const root = await fenceEnvelopePlatformScope(
        client,
        context.authorization.participantId,
        context.authorization.authorityEnvelopeId,
      );
      if (
        root.platformContextId !== context.resourceId ||
        root.ownerParticipantId !== context.authorization.participantId ||
        root.installationPrivacyDomainId !== context.authorization.privacyDomainId
      )
        throw denied();
      return runtimeCeilingSourceSchema.parse({
        platformContextId: root.platformContextId,
        platformEpoch: root.platformAuthorityEpoch,
        platformDigest: root.platformAuthorityDigest,
        validFromNs: root.grantable.validFromNs,
        validUntilNs: root.grantable.validUntilNs,
        permissionEffect: 'NONE',
      });
    });
  }

  async admit(context: MutationContext, request: AdmitRuntimeCeiling) {
    const input = admitRuntimeCeilingSchema.parse(request);
    if (
      !this.identity ||
      !this.evidence ||
      input.resourceId !== context.resourceId ||
      context.expectedRevision !== '0'
    )
      throw denied();
    return new AtomicConfigurationMutation(this.pool, this.identity, this.evidence).execute(
      context,
      async (client, id, operationId) => {
        const proof = context.authorization;
        const root = await fenceEnvelopePlatformScope(
          client,
          proof.participantId,
          proof.authorityEnvelopeId,
        );
        if (
          root.ownerParticipantId !== proof.participantId ||
          root.installationPrivacyDomainId !== proof.privacyDomainId ||
          input.platformContextId !== root.platformContextId ||
          input.expectedPlatformEpoch !== root.platformAuthorityEpoch ||
          input.expectedPlatformDigest !== root.platformAuthorityDigest ||
          input.targetParticipantId === proof.participantId
        )
          throw denied();
        const owner = {
          participantId: proof.participantId,
          privacyDomainId: proof.privacyDomainId,
          operationId,
          actionIntentId: context.actionIntentId,
        };
        const targetValid = await inEnvelopeParticipantScope(
          client,
          owner,
          input.targetParticipantId,
          () =>
            assertRuntimeCeilingTarget(
              client,
              input.targetParticipantId,
              input.targetPrivacyDomainId,
            ),
        );
        if (!targetValid) throw denied();
        const now = await runtimeAdmissionClock(client);
        const from = Number(now.milliseconds),
          until = Date.parse(input.validUntil);
        if (
          !Number.isSafeInteger(until) ||
          until <= from ||
          BigInt(until) * 1_000_000n > BigInt(root.grantable.validUntilNs) ||
          BigInt(from) * 1_000_000n < BigInt(root.grantable.validFromNs)
        )
          throw denied();
        const scope: EnvelopeScope = {
          administration: factProducerScope(
            input.targetParticipantId,
            input.targetPrivacyDomainId,
            input.factPublicationTargetResourceIds ?? [],
          ),
          runtime: {
            participantIds: [input.targetParticipantId],
            privacyDomainIds: [input.targetPrivacyDomainId],
            resourceIds: input.resourceIds,
            capabilityIds: input.capabilityIds,
            riskClasses: input.riskClasses,
            dataClasses: [],
            targetProfileIds: [],
          },
          validFromNs: (BigInt(from) * 1_000_000n).toString(),
          validUntilNs: (BigInt(until) * 1_000_000n).toString(),
          makerCheckerRequired: false,
          stepUpRequired: false,
          onwardDelegationDepth: 0,
        };
        const addition = input.addition;
        const predecessor =
          addition &&
          (await selectRuntimeCeiling(client, {
            ...owner,
            ceilingId: addition.predecessorId,
          }));
        if (
          addition &&
          (!predecessor ||
            addition.predecessorDigest !== `sha256:${predecessor.admissionDigest.toString('hex')}`)
        )
          throw new ConfigurationRepositoryError(configurationErrorCodes.conflict, 409);
        const grants = predecessor ? readRuntimeCeilingAdmission(predecessor).grants : [];
        if (addition && 'kind' in addition) {
          grants.push({
            resourceIds: [...new Set(addition.allocations.map(({ binding }) => binding))].sort(),
            capabilityIds: addition.capabilityIds,
            riskClasses: addition.riskClasses,
          });
        }
        const admission = {
          ceilingId: id,
          participantId: proof.participantId,
          privacyDomainId: proof.privacyDomainId,
          platformContextId: root.platformContextId,
          platformEpoch: root.platformAuthorityEpoch,
          platformDigest: Buffer.from(root.platformAuthorityDigest.slice(7), 'hex'),
          targetParticipantId: input.targetParticipantId,
          targetPrivacyDomainId: input.targetPrivacyDomainId,
          scope,
          grants,
          predecessorId: input.addition?.predecessorId,
          operationId,
        };
        const admissionCbor = runtimeCeilingAdmissionPreimage(admission);
        const row = {
          ...admission,
          scopeCbor: encodeEnvelopeScope(scope),
          admissionCbor,
          admissionDigest: createHash('sha256').update(admissionCbor).digest(),
          validFrom: new Date(from).toISOString(),
          validUntil: new Date(until).toISOString(),
        };
        await insertRuntimeCeiling(client, row);
        return {
          result: undefined,
          revision: '1',
          outboxEventType: 'io.openpc.control.command.committed.v1',
          businessState: bindRuntimeCeilingTransition(context, row),
        };
      },
      undefined,
      undefined,
      async (client) => {
        const { operationId } = await runtimeAdmissionClock(client);
        await fenceEnvelopeProposalParticipants(
          client,
          {
            participantId: context.authorization.participantId,
            privacyDomainId: context.authorization.privacyDomainId,
            operationId,
            actionIntentId: context.actionIntentId,
          },
          input.targetParticipantId,
        );
        return {};
      },
    );
  }

  current(context: ReadContext, target: { participant: string; privacy: string }) {
    return new ScopedConfigurationRead(this.pool).executeCurrent(context, async (client) => {
      const root = await fenceEnvelopePlatformScope(
        client,
        context.authorization.participantId,
        context.authorization.authorityEnvelopeId,
      );
      if (
        root.platformContextId !== context.resourceId ||
        root.installationPrivacyDomainId !== context.authorization.privacyDomainId
      )
        throw denied();
      return this.view(
        await selectCurrentRuntimeCeiling(client, {
          platformContextId: root.platformContextId,
          platformEpoch: root.platformAuthorityEpoch,
          targetParticipantId: target.participant,
          targetPrivacyDomainId: target.privacy,
        }),
      );
    });
  }

  read(context: ReadContext) {
    return new ScopedConfigurationRead(this.pool).execute(context, async (client) => {
      const row = await selectRuntimeCeiling(client, {
        participantId: context.authorization.participantId,
        privacyDomainId: context.authorization.privacyDomainId,
        ceilingId: context.resourceId,
      });
      return this.view(row);
    });
  }

  private view(row: RuntimeCeilingRow | undefined) {
    if (!row) throw new ConfigurationRepositoryError(configurationErrorCodes.unavailableData, 404);
    const { scope, grants } = readRuntimeCeilingAdmission(row);
    assertFactProducerCeilingFacet(scope, row.targetParticipantId, row.targetPrivacyDomainId);
    return runtimeCeilingViewSchema.parse({
      resourceRef: `urn:openpc:resource:${row.ceilingId}`,
      participantId: row.participantId,
      privacyDomainId: row.privacyDomainId,
      platformContextId: row.platformContextId,
      platformEpoch: row.platformEpoch,
      platformDigest: `sha256:${row.platformDigest.toString('hex')}`,
      targetParticipantId: row.targetParticipantId,
      targetPrivacyDomainId: row.targetPrivacyDomainId,
      resourceIds: scope.runtime.resourceIds,
      factPublicationTargetResourceIds: scope.administration.resourceIds,
      capabilityIds: scope.runtime.capabilityIds,
      riskClasses: scope.runtime.riskClasses,
      validFrom: new Date(row.validFrom).toISOString(),
      validUntil: new Date(row.validUntil).toISOString(),
      admissionDigest: `sha256:${row.admissionDigest.toString('hex')}`,
      ...(row.predecessorId ? { predecessorId: row.predecessorId } : {}),
      ...(grants.length ? { grants } : {}),
      state: 'ADMITTED',
      revision: '1',
    });
  }
}
