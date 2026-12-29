import { randomBytes } from 'node:crypto';
import { platformContractCatalogueRead } from '../../../../../packages/security-kernel/src/platform-contract-catalogue-operations.js';
import { setTimeout as retryDelay } from 'node:timers/promises';

import type { Pool, PoolClient } from 'pg';
import {
  participantPolicyAuthoritySelectionSql,
  platformPolicyAuthoritySelectionSql,
  policyAuthoritySelectionSql,
} from '../../../../identity-service/src/db/policy-authority-selection.js';
import { participantSuperAdminFenceEligible } from '../../../../identity-service/src/db/participant-super-admin-fence.js';
import { platformSuperAdminFenceEligible } from '../../../../identity-service/src/db/platform-super-admin-fence.js';

import type { MutationAuthorization } from './types.js';
import { ConfigurationRepositoryError, isRuntimeSourceProducerContention } from './types.js';
import {
  AuthorityFenceError,
  fenceBoundAuthorities,
  type BoundAuthority,
} from '../../../../identity-service/src/db/authority-fence.js';

export interface ReadContext {
  readonly catalogOperationId?: string;
  readonly platformContextId?: string;
  readonly authorization: MutationAuthorization;
  readonly actionIntentId: string;
  readonly resourceType: string;
  readonly resourceId: string;
}

function uuidv7(): string {
  const bytes = randomBytes(16);
  let time = BigInt(Date.now());
  for (let index = 5; index >= 0; index -= 1) {
    bytes[index] = Number(time & 0xffn);
    time >>= 8n;
  }
  bytes[6] = (bytes[6]! & 0x0f) | 0x70;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export class ScopedConfigurationRead {
  constructor(private readonly pool: Pool) {}

  async execute<T>(context: ReadContext, read: (client: PoolClient) => Promise<T>): Promise<T> {
    return this.executeScoped(context, read, false);
  }

  /** The module admission lock is acquired during the read; use fresh statement snapshots. */
  async executeModuleRead<T>(
    context: ReadContext,
    read: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    return this.executeScoped(context, read, false, true);
  }

  /** Current custody plans take real authority and producer row fences. This
   * grants no mutation authority and never relaxes the ordinary read method. */
  async executeCurrent<T>(
    context: ReadContext,
    read: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    const evidenceCustodyRead =
      context.resourceType === 'evidence-deletions' &&
      [
        'ACT-EVIDENCE_DELETIONS_READ_RUNTIME_SOURCE-V1',
        'ACT-EVIDENCE_DELETIONS_READ_RESOURCE-V1',
      ].includes(context.actionIntentId);
    const runtimeCustodyRead =
      context.resourceType === 'runtime-targets' &&
      context.actionIntentId === 'ACT-RUNTIME_TARGETS_READ_RESOURCE-V1';
    const runtimeCeilingSourceRead =
      context.resourceType === 'participant' &&
      context.actionIntentId === 'ACT-PARTICIPANTS_READ_RESOURCE-V1';
    if (!evidenceCustodyRead && !runtimeCustodyRead && !runtimeCeilingSourceRead)
      throw new ConfigurationRepositoryError('PC-AUTH-0005');
    return this.executeScoped(context, read, true);
  }

  private async executeScoped<T>(
    context: ReadContext,
    read: (client: PoolClient) => Promise<T>,
    current: boolean,
    moduleRead = false,
  ): Promise<T> {
    const catalogue = platformContractCatalogueRead(context.catalogOperationId);
    if (
      catalogue &&
      (!context.platformContextId || catalogue.actionIntentId !== context.actionIntentId)
    )
      throw new ConfigurationRepositoryError('PC-AUTH-0005');
    const permissionResource = catalogue ? context.platformContextId! : context.resourceId;
    const operationId = uuidv7();
    for (let attempt = 0; attempt < (current ? 3 : 1); attempt += 1) {
      const client = await this.pool.connect();
      let producerGateComplete = !current;
      let discardClient = false;
      let currentAuthority: BoundAuthority | undefined;
      try {
        await client.query(
          current
            ? 'begin isolation level read committed'
            : moduleRead
              ? 'begin isolation level read committed read only'
              : 'begin isolation level repeatable read read only',
        );
        await client.query('set local row_security=on');
        await client.query(
          `select openpc.set_request_context('PARTICIPANT',$1,$2,$3,$4,true),openpc.assert_request_context(true)`,
          [
            context.authorization.participantId,
            context.authorization.privacyDomainId,
            operationId,
            context.actionIntentId,
          ],
        );
        const proof = context.authorization;
        const readAuthority =
          proof.sessionEpoch === undefined
            ? undefined
            : {
                principalId: proof.principalId,
                sessionId: proof.sessionId,
                sessionEpoch: proof.sessionEpoch,
                participantEpoch: proof.participantEpoch,
                principalEpoch: proof.principalEpoch,
                assignmentId: proof.assignmentId,
                assignmentRowVersion: proof.assignmentEpoch,
                authorityEnvelopeId: proof.authorityEnvelopeId,
                authorityEpoch: proof.authorityEpoch,
                delegationEpoch: proof.delegationEpoch,
                privacyDomainId: proof.privacyDomainId,
                actionIntentId: context.actionIntentId,
                resourceId: context.resourceId,
                ...(catalogue
                  ? {
                      catalogOperationId: catalogue.catalogOperationId,
                      proposedMutation: {
                        candidate: { platformContextId: context.platformContextId },
                        expectedRevision: '0',
                      },
                    }
                  : {}),
              };
        const classAuthority = readAuthority
          ? await participantSuperAdminFenceEligible(client, proof.participantId, readAuthority)
          : false;
        const platformClass = readAuthority
          ? await platformSuperAdminFenceEligible(client, proof.participantId, readAuthority)
          : false;
        const classReadAuthority = classAuthority || platformClass;
        if (current) {
          if (context.resourceType === 'evidence-deletions') {
            // Disposition plans require their complete producer fence sequence.
            // Runtime candidates instead use the nonblocking new-use guard in
            // runtime_configuration_input_current_metadata; this disposition
            // function intentionally does not authorize runtime-target reads.
            await client.query('select openpc.lock_runtime_artifact_disposition()');
          }
          producerGateComplete = true;
          const proof = context.authorization;
          if (proof.sessionEpoch === undefined)
            throw new ConfigurationRepositoryError('PC-AUTH-0005');
          currentAuthority = {
            principalId: proof.principalId,
            sessionId: proof.sessionId,
            sessionEpoch: proof.sessionEpoch,
            participantEpoch: proof.participantEpoch,
            principalEpoch: proof.principalEpoch,
            assignmentId: proof.assignmentId,
            assignmentRowVersion: proof.assignmentEpoch,
            authorityEnvelopeId: proof.authorityEnvelopeId,
            authorityEpoch: proof.authorityEpoch,
            delegationEpoch: proof.delegationEpoch,
            privacyDomainId: proof.privacyDomainId,
            actionIntentId: context.actionIntentId,
            resourceId: context.resourceId,
          };
          await fenceBoundAuthorities(client, proof.participantId, [currentAuthority]);
        }
        if (!current) {
          // Re-resolve authority in this actual read snapshot. Initial gateway
          // admission cannot carry an old root binding across an epoch change.
          const selected = await client.query<{
            participantEpoch: string;
            principalEpoch: string;
            assignmentId: string;
            assignmentRowVersion: string;
            authorityEnvelopeId: string;
            authorityEpoch: string;
            delegationEpoch: string;
            sessionEpoch: string;
          }>(
            platformClass
              ? platformPolicyAuthoritySelectionSql
              : classAuthority
                ? participantPolicyAuthoritySelectionSql
                : policyAuthoritySelectionSql,
            [
              context.authorization.participantId,
              context.authorization.privacyDomainId,
              context.actionIntentId,
              permissionResource,
              context.authorization.principalId,
              context.authorization.sessionId,
              false,
              false,
              platformClass,
              null,
              null,
            ],
          );
          const bound = context.authorization;
          const matching = selected.rows.filter((row) => row.assignmentId === bound.assignmentId);
          const live = matching[0];
          if (
            matching.length !== 1 ||
            !live ||
            live.participantEpoch !== bound.participantEpoch ||
            live.principalEpoch !== bound.principalEpoch ||
            live.assignmentId !== bound.assignmentId ||
            live.assignmentRowVersion !== bound.assignmentEpoch ||
            live.authorityEnvelopeId !== bound.authorityEnvelopeId ||
            live.authorityEpoch !== bound.authorityEpoch ||
            live.delegationEpoch !== bound.delegationEpoch ||
            (bound.sessionEpoch !== undefined && live.sessionEpoch !== bound.sessionEpoch)
          )
            throw new ConfigurationRepositoryError('PC-AUTH-0005');
        }
        const admitted = await client.query(
          `select 1 from control.action_intent ai
          join control.session s on s.participant_id=$1 and s.session_id=$2 and s.principal_id=$3
           and s.state='ACTIVE' and s.idle_expires_at>clock_timestamp()
           and s.absolute_expires_at>clock_timestamp()
          join control.assignment a on a.participant_id=s.participant_id and a.assignment_id=$4
           and a.principal_id=s.principal_id and a.state='ACTIVE' and a.valid_during @> clock_timestamp()
           and (ai.action_intent_id=any(a.action_intent_ids) or ${classReadAuthority}) and $5::text=any(a.privacy_domain_ids)
           and (openpc.administration_resource_permits(a.resource_ids,$6::text,ai.action_intent_id,
             s.participant_id,s.principal_id,s.session_id,a.authority_envelope_id) or ${classReadAuthority})
         where ai.action_intent_id=$7 and ai.resource_type=$8 and ai.operation_class='READ'
           and ai.idempotency_required=false`,
          [
            context.authorization.participantId,
            context.authorization.sessionId,
            context.authorization.principalId,
            context.authorization.assignmentId,
            context.authorization.privacyDomainId,
            permissionResource,
            context.actionIntentId,
            context.resourceType,
          ],
        );
        if (admitted.rowCount !== 1) {
          process.stderr.write(
            JSON.stringify({
              boundary: 'configuration_scoped_read',
              stage: 'action_scope',
              actionIntentId: context.actionIntentId,
              resourceType: context.resourceType,
              platformClass,
              participantClass: classAuthority,
              disposition: 'DENIED',
            }) + '\n',
          );
          throw new ConfigurationRepositoryError('PC-AUTH-0005');
        }
        const result = await read(client);
        // Row locks serialize revocation; elapsed validity must also remain live
        // when releasing the observation to the caller.
        if (currentAuthority)
          await fenceBoundAuthorities(client, context.authorization.participantId, [
            currentAuthority,
          ]);
        await client.query('commit');
        return result;
      } catch (error) {
        const rolledBack = await client.query('rollback').then(
          () => true,
          () => false,
        );
        discardClient = !rolledBack;
        if (
          current &&
          !producerGateComplete &&
          rolledBack &&
          isRuntimeSourceProducerContention(error)
        ) {
          if (attempt === 2) throw new ConfigurationRepositoryError('PC-DATA-6007');
        } else {
          if (error instanceof AuthorityFenceError)
            throw new ConfigurationRepositoryError('PC-AUTH-0005');
          throw error;
        }
      } finally {
        client.release(discardClient);
      }
      // The connection and partial producer fences are released before backoff.
      // Every admitted attempt rechecks the original current authority unchanged.
      await retryDelay(25 * 2 ** attempt);
    }
    throw new ConfigurationRepositoryError('PC-DATA-6007');
  }
}
