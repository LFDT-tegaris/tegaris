import type { Pool, PoolClient } from 'pg';
import { policyActivationRecoveryOperation } from '@openpc/security-kernel';
import { AtomicConfigurationMutation } from '../../../control-api/src/configuration/persistence/atomic-mutation.js';
import {
  ConfigurationRepositoryError,
  configurationErrorCodes,
  type MutationContext,
} from '../../../control-api/src/configuration/persistence/types.js';
import type { ConfigurationBusinessEvidence } from '../../../control-api/src/configuration/persistence/business-receipt-writer.js';
import type { IdentityRuntimeVerifier } from '../../../identity-service/src/domain/identity-runtime-crypto.js';
import { canonicalJson } from '../domain/digest.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import {
  activationRecoverySourceSchema,
  type RecoverPolicyActivation,
} from '../policy-activation-recovery-contract.js';
import { assertActionIntent, inScope, type PublicApprovalScope } from './public-approval-store.js';
import { releaseCandidate, type ActivationScope } from './public-activation-store.js';
import { readActivationRecoverySource } from './policy-activation-recovery-source.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';

function trustKey(
  name: 'POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE' | 'CONTROL_API_INITIAL_PLATFORM_TRUST_KEY_FILE',
) {
  const file = process.env[name];
  if (!file) throw new ContractError(policyErrors.unavailableAuthority);
  return file;
}

export function getPolicyActivationRecoverySource(
  pool: Pool,
  scope: PublicApprovalScope,
  id: string,
) {
  return inScope(pool, scope, async (client) => {
    await assertActionIntent(client, scope, 'READ', ['activation-occurrences']);
    const disclosure = await client.query<{ allowed: boolean }>(
      `select count(*)>0 and bool_and(${resourceReadAuthoritySql('ACT-RUNTIME_TARGETS_READ_RESOURCE-V1', 'target.runtime_target_id')}) as allowed
       from control.policy_activation_occurrence_target target
       where target.participant_id=$1 and target.privacy_domain_id=$2
         and target.activation_occurrence_id=$3 and target.phase='FORWARD'`,
      [
        scope.participantId,
        scope.privacyDomainId,
        id,
        scope.principalId,
        scope.authority.sessionId,
      ],
    );
    if (disclosure.rows[0]?.allowed !== true)
      throw new ContractError(policyErrors.unavailableAuthority);
    return readActivationRecoverySource(client, scope, id, {
      envelopeId: scope.authority.authorityEnvelopeId,
      trustKeyFile: trustKey('POLICY_INITIAL_PLATFORM_TRUST_KEY_FILE'),
    });
  });
}

/** Called only inside the shared approved-mutation transaction. Failed source
 * evidence remains in the reviewed candidate and immutable outbox; no historical
 * operation, authorization, receipt or native journal is rewritten. */
export async function recoverPolicyActivationInTransaction(
  client: PoolClient,
  context: MutationContext,
  operationId: string,
  input: RecoverPolicyActivation,
) {
  const operation = policyActivationRecoveryOperation;
  if (
    context.catalogOperationId !== operation.catalogOperationId ||
    context.actionIntentId !== operation.actionIntentId ||
    context.resourceId !== input.occurrenceId ||
    context.expectedRevision !== input.expectedRevision ||
    !context.authorization.checkerPrincipalId ||
    context.authorization.checkerPrincipalId === context.authorization.principalId
  )
    throw new ContractError(policyErrors.unavailableAuthority);
  const scope: ActivationScope = {
    ...context.authorization,
    operationId,
    actionIntentId: context.actionIntentId,
    actionIntentDigest: context.actionIntentDigest,
    idempotencyKey: context.idempotencyKey,
  };
  const current = await readActivationRecoverySource(client, scope, context.resourceId, {
    envelopeId: context.authorization.authorityEnvelopeId,
    trustKeyFile: trustKey('CONTROL_API_INITIAL_PLATFORM_TRUST_KEY_FILE'),
  });
  // Parse the closed source separately from the full reviewed intent, without
  // stripping unknown request fields at the transport boundary.
  const {
    actionIntentId: _action,
    actionIntentDigest: _digest,
    reason: _reason,
    ...source
  } = input;
  if (canonicalJson(activationRecoverySourceSchema.parse(source)) !== canonicalJson(current))
    throw new ContractError(policyErrors.invalidSemantics);
  // Publication is historical provenance. The shared mutation owner has already
  // checked the NEW recovery approval against current Foundation and authority.
  await releaseCandidate(
    client,
    scope,
    current.releaseBundleId,
    Buffer.from(current.policyGenerationDigest.slice(7), 'hex'),
  );
  for (const target of current.targets) {
    const changed = await client.query(
      `update control.configuration_work set state='PENDING',attempt_count=0,
        result_receipt=null,result_receipt_digest=null,result_event_id=null,
        last_error_code=null,completed_at=null,updated_at=clock_timestamp()
       where participant_id=$1 and privacy_domain_id=$2 and configuration_work_id=$3
         and state='FAILED' and execution_started_at is null and execution_attempt_id is null
         and lease_owner is null and lease_until is null and result_event_id=$4`,
      [scope.participantId, scope.privacyDomainId, target.workId, target.failureEventId],
    );
    if (changed.rowCount !== 1) throw new ContractError(policyErrors.invalidSemantics);
    const generation = await client.query(
      `update control.runtime_configuration_generation set state='ACTIVATING',revision=revision+1
       where participant_id=$1 and privacy_domain_id=$2 and runtime_configuration_generation_id=$3 and state='FAILED'`,
      [scope.participantId, scope.privacyDomainId, target.generationId],
    );
    const runtimeTarget = await client.query(
      `update control.runtime_target set state='STAGING',revision=revision+1,updated_at=clock_timestamp()
       where participant_id=$1 and privacy_domain_id=$2 and runtime_target_id=$3 and state='FAILED'`,
      [scope.participantId, scope.privacyDomainId, target.targetId],
    );
    const cohort = await client.query(
      `update control.policy_activation_occurrence_target set state='STAGING',command_operation_id=$4,
        updated_at=clock_timestamp() where participant_id=$1 and privacy_domain_id=$2
        and configuration_work_id=$3 and phase='FORWARD' and state='FAILED'`,
      [scope.participantId, scope.privacyDomainId, target.workId, operationId],
    );
    if (generation.rowCount !== 1 || runtimeTarget.rowCount !== 1 || cohort.rowCount !== 1)
      throw new ContractError(policyErrors.invalidSemantics);
  }
  const changed = await client.query<{ revision: string }>(
    `update control.policy_activation_occurrence set state='STAGING',revision=revision+1,updated_at=clock_timestamp()
     where participant_id=$1 and privacy_domain_id=$2 and activation_occurrence_id=$3
       and state='FAILED' and revision=$4 returning revision::text`,
    [scope.participantId, scope.privacyDomainId, context.resourceId, input.expectedRevision],
  );
  if (changed.rowCount !== 1 || !changed.rows[0])
    throw new ContractError(policyErrors.invalidSemantics);
  return {
    activationOccurrenceId: context.resourceId,
    state: 'STAGING' as const,
    revision: changed.rows[0].revision,
  };
}

export class PolicyActivationRecoveryRepository {
  private readonly mutations: AtomicConfigurationMutation;
  constructor(
    pool: Pool,
    verifier?: IdentityRuntimeVerifier,
    evidence?: ConfigurationBusinessEvidence,
  ) {
    this.mutations = new AtomicConfigurationMutation(pool, verifier, evidence);
  }
  async recover(context: MutationContext, input: RecoverPolicyActivation) {
    try {
      return await this.mutations.execute(context, async (client, _id, operationId) => {
        const result = await recoverPolicyActivationInTransaction(
          client,
          context,
          operationId,
          input,
        );
        return {
          result,
          revision: result.revision,
          // This request completes at the atomic requeue commit. The original
          // activation/work owners report the later native effect separately.
          // Replays retain their stored operation payload, including historical
          // ACCEPTED records; no old operation is rewritten here.
          outboxEventType: 'openpc.policy.activation-occurrence.recovery-requested.v1',
          asynchronous: false,
        };
      });
    } catch (error) {
      const code =
        typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
      process.stderr.write(
        JSON.stringify({
          event: 'policy_activation_recovery_rejected',
          stage: 'current_approval_and_exact_no_effect_source',
          occurrenceId: context.resourceId,
          code: typeof code === 'string' && /^[A-Z0-9-]+$/u.test(code) ? code : undefined,
          disposition: 'RECONCILE_OR_DIAGNOSE_ORIGINAL_OPERATION',
        }) + '\n',
      );
      if (error instanceof ConfigurationRepositoryError) throw error;
      if (error instanceof ContractError)
        throw new ConfigurationRepositoryError(
          error.code === policyErrors.unavailableAuthority
            ? configurationErrorCodes.invalidContext
            : configurationErrorCodes.conflict,
        );
      // Never forward driver details, request values or credentials to transport.
      throw new ConfigurationRepositoryError(configurationErrorCodes.unavailableService);
    }
  }
}
