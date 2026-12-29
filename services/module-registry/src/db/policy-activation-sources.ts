import type { PoolClient } from 'pg';
import { ContractError } from '../domain/errors.js';
import type { ActivationScope, TargetCandidate } from './public-activation-store.js';

export interface ReviewedActivationTarget {
  readonly targetId: string;
  readonly revision: string;
  readonly activeGenerationDigest: string | null;
}

function trace(
  scope: ActivationScope,
  stage: string,
  status: string,
  details: Record<string, unknown> = {},
) {
  process.stderr.write(
    JSON.stringify({
      boundary: 'policy_activation_sources',
      operationId: scope.operationId,
      actionIntentId: scope.actionIntentId,
      stage,
      status,
      ...details,
    }) + '\n',
  );
}

/** Acquire reference fences before business rows. Never wait in reverse order. */
export async function fencePolicyActivationSources(client: PoolClient, scope: ActivationScope) {
  const started = Date.now();
  trace(scope, 'reference_fences', 'START');
  const result = await client.query<{ module: boolean; grants: boolean; policy: boolean }>(
    `select pg_try_advisory_xact_lock_shared(hashtextextended('module-admission:'||$1::text||':'||$2::text,0)) as module,
      pg_try_advisory_xact_lock(hashtextextended('openpc:cigl-grants:'||$1::text||':'||$2::text,0)) as grants,
      pg_try_advisory_xact_lock(hashtextextended('openpc-policy-generations:'||$1::text||':'||$2::text,0)) as policy`,
    [scope.participantId, scope.privacyDomainId],
  );
  const fences = result.rows[0];
  if (!fences?.module || !fences.grants || !fences.policy) {
    trace(scope, 'reference_fences', 'BUSY', {
      ...fences,
      elapsedMs: Date.now() - started,
      disposition: 'RETRY_AFTER_CONFIRMED_ROLLBACK',
    });
    throw Object.assign(new Error('Policy activation source contention'), { code: '40001' });
  }
  trace(scope, 'reference_fences', 'COMPLETE', { elapsedMs: Date.now() - started });
}

/** Preserve reviewed pins. Return only current, caller-locked dispatch rows. */
export async function resolvePolicyActivationTargets(
  client: PoolClient,
  scope: ActivationScope,
  reviewed: readonly ReviewedActivationTarget[],
  current: readonly TargetCandidate[],
  installedConfigurationDigest?: string,
): Promise<readonly TargetCandidate[]> {
  const rejected = (reason: string, targetId?: string): never => {
    trace(scope, 'reviewed_targets', 'REJECTED', {
      reason,
      targetId,
      reviewedCount: reviewed.length,
      actualCount: current.length,
    });
    throw new ContractError('PC-POLICY-2003');
  };
  if (reviewed.length !== current.length || reviewed.length === 0) rejected('TARGET_COUNT');
  for (const [index, before] of reviewed.entries()) {
    const now = current[index];
    if (!now || before.targetId !== now.targetId)
      return rejected('TARGET_MEMBERSHIP', before.targetId);
    if (
      before.activeGenerationDigest === now.activeGenerationDigest &&
      before.revision === now.revision
    ) {
      trace(scope, 'predecessor', 'EXACT', {
        targetId: now.targetId,
        targetRevision: now.revision,
      });
      continue;
    }
    if (
      now.state !== 'ACTIVE_MATCHED' ||
      now.desiredGenerationDigest !== now.activeGenerationDigest ||
      before.activeGenerationDigest === null ||
      now.activeGenerationDigest === null ||
      before.activeGenerationDigest === now.activeGenerationDigest ||
      BigInt(before.revision) >= BigInt(now.revision)
    )
      rejected('NON_DATA_TRANSITION', now.targetId);
    const started = Date.now();
    trace(scope, 'historical_source', 'START', { targetId: now.targetId });
    const result = await client.query<{
      compatible: boolean;
      reviewedKnown: boolean;
      actualKnown: boolean;
      sameSource: boolean;
    }>(
      `with reviewed as materialized(select * from openpc.runtime_capsule_activation_source($1::uuid,$2)),
       actual as materialized(select * from openpc.runtime_capsule_activation_source($1::uuid,$3))
       select exists(select 1 from reviewed) as "reviewedKnown",exists(select 1 from actual) as "actualKnown",
       exists(select 1 from reviewed join actual using(original_work_id,base_capsule_digest)) as "sameSource",
       exists(select 1 from reviewed join actual using(original_work_id,base_capsule_digest)
       join control.configuration_work work on work.configuration_work_id=actual.original_work_id
       join control.runtime_configuration_generation generation
        on generation.runtime_configuration_generation_id=work.runtime_configuration_generation_id
         and generation.participant_id=work.participant_id and generation.privacy_domain_id=work.privacy_domain_id
       where work.participant_id=$4 and work.privacy_domain_id=$5 and work.runtime_target_id=$1
        and work.configuration_digest=$6 and work.policy_generation_digest=$7
        and ($10::boolean or generation.provider_profile_id=$8)
        and generation.projection_plan_id is not distinct from $9::uuid) as compatible`,
      [
        now.targetId,
        before.activeGenerationDigest,
        now.activeGenerationDigest,
        scope.participantId,
        scope.privacyDomainId,
        installedConfigurationDigest ?? `sha256:${now.configurationDigest.toString('hex')}`,
        now.policyGenerationDigest,
        now.providerProfileId,
        now.projectionPlanId,
        installedConfigurationDigest !== undefined,
      ],
    );
    process.stderr.write(
      JSON.stringify({
        boundary: 'policy_activation_continuity',
        operationId: scope.operationId,
        elapsedMs: Date.now() - started,
        reviewedKnown: result.rows[0]?.reviewedKnown,
        actualKnown: result.rows[0]?.actualKnown,
        sameSource: result.rows[0]?.sameSource,
        targetId: now.targetId,
        reviewedPredecessor: before.activeGenerationDigest,
        actualPredecessor: now.activeGenerationDigest,
        compatible: result.rows[0]?.compatible === true,
      }) + '\n',
    );
    if (result.rows[0]?.compatible !== true)
      rejected('SOURCE_OR_CONFIGURATION_MISMATCH', now.targetId);
  }
  return current;
}
