import { insertModuleLifecycleEvaluation } from './module-lifecycle-writes.js';
import { ParticipantModuleState } from '../domain/module-lifecycle.js';
import { moduleEvaluationProjection } from '../domain/module-evaluation-projection.js';
import { controlMutationForAction } from '@openpc/security-kernel';
import {
  moduleDisableReplacementDigest,
  moduleLifecycleInputDigest,
} from '../module-command-contract.js';
import { acquireModuleDisableFence, type ModuleDisableFence } from './module-disable-fence.js';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import type { Pool, PoolClient } from 'pg';
import { AtomicConfigurationMutation } from '../../../control-api/src/configuration/persistence/atomic-mutation.js';
import { lockEvidenceLifecycle } from '../../../control-api/src/evidence/lifecycle-fence.js';
import type { ConfigurationBusinessEvidence } from '../../../control-api/src/configuration/persistence/business-receipt-writer.js';
import {
  ConfigurationRepositoryError,
  type MutationContext,
} from '../../../control-api/src/configuration/persistence/types.js';
import { sha256 } from '../../../control-api/src/configuration/digest.js';
import type { IdentityRuntimeVerifier } from '../../../identity-service/src/domain/identity-runtime-crypto.js';
import { ContractError } from '../domain/errors.js';
import { readModuleAdmissionState } from './module-admission-state.js';
import { bindModuleLifecycleTransition } from './module-lifecycle-state.js';
import {
  dependencyClosure,
  releaseKey,
  type RetainedModuleReleaseVerifier,
} from './module-release-store.js';

const hex = (value: Buffer) => `sha256:${value.toString('hex')}`;
export { readVerifiedModuleLifecycleSnapshot } from './module-lifecycle-snapshot.js';
import { readVerifiedModuleLifecycleSnapshot } from './module-lifecycle-snapshot.js';

/** Hold the lifecycle fence while a Participant feature reads or commits. */
export async function requireParticipantModule(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  moduleId: string,
  verify: RetainedModuleReleaseVerifier | undefined,
  lockRows = false,
): Promise<void> {
  await readRequiredParticipantModuleClosure(
    client,
    participantId,
    privacyDomainId,
    moduleId,
    verify,
    lockRows,
  );
}

export async function lockParticipantModuleRead(
  client: Pick<PoolClient, 'query'>,
  participantId: string,
  privacyDomainId: string,
): Promise<void> {
  await client.query('select pg_advisory_xact_lock_shared(hashtextextended($1,0))', [
    `module-admission:${participantId}:${privacyDomainId}`,
  ]);
}

type VerifiedModuleInstallation = Awaited<
  ReturnType<typeof readVerifiedModuleLifecycleSnapshot>
>[number];

function requireEnabledModule(snapshot: readonly VerifiedModuleInstallation[], moduleId: string) {
  const rows = snapshot.filter((row) => row.release.manifest.metadata.id === moduleId);
  const row = rows[0];
  if (
    rows.length !== 1 ||
    !row ||
    row.stored.state !== ParticipantModuleState.Enabled ||
    !row.configuration.active ||
    !row.configuration.activeManifest?.equals(row.release.manifestDigest) ||
    !row.configuration.operationId ||
    !row.configuration.evaluationDigest
  )
    throw new ContractError('PC-MODULE-7003');
  return row;
}

/** Return only the verified current root and its enabled dependencies. */
export async function readRequiredParticipantModuleClosure(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  moduleId: string,
  verify: RetainedModuleReleaseVerifier | undefined,
  lockRows = false,
  scopeToRequiredModules = false,
) {
  if (!verify) throw new ConfigurationRepositoryError('PC-AUTH-0005');
  await lockParticipantModuleRead(client, participantId, privacyDomainId);
  try {
    let snapshot = await readVerifiedModuleLifecycleSnapshot(
      client,
      participantId,
      privacyDomainId,
      verify,
      lockRows,
      scopeToRequiredModules ? moduleId : undefined,
    );
    const matches = snapshot.filter((row) => row.release.manifest.metadata.id === moduleId);
    if (matches.length !== 1) throw new ContractError('PC-MODULE-7003');
    const root = matches[0]!;
    const closure = await dependencyClosure(
      client,
      { participantId, privacyDomainId },
      root.release,
      verify,
      Date.now(),
      new Map(
        snapshot.map(({ release }) => [
          releaseKey(
            release.manifest.metadata.id,
            release.manifest.metadata.version,
            hex(release.manifestDigest),
          ),
          release,
        ]),
      ),
    );
    if (root.stored.admissionDependencyDigest?.toString('hex') !== closure.closureDigest)
      throw new ContractError('PC-MODULE-7003');
    if (scopeToRequiredModules) {
      snapshot = await readVerifiedModuleLifecycleSnapshot(
        client,
        participantId,
        privacyDomainId,
        verify,
        lockRows,
        closure.order,
      );
    }
    const required = closure.order.map((dependencyId) =>
      requireEnabledModule(snapshot, dependencyId),
    );
    if (scopeToRequiredModules) {
      const current = new Map(
        required.map((item) => [item.release.manifest.metadata.id, item.release]),
      );
      for (const node of current.values()) {
        for (const dependency of node.manifest.dependencies) {
          const provider = current.get(dependency.providerModuleId);
          if (
            !provider ||
            provider.manifest.metadata.version !== dependency.version ||
            hex(provider.manifestDigest) !== dependency.manifestDigest
          ) {
            throw new ContractError('PC-MODULE-7003');
          }
        }
      }
    }
    return required;
  } catch (error) {
    if (error instanceof ContractError) throw new ConfigurationRepositoryError('PC-AUTH-0005');
    throw error;
  }
}

export { moduleLifecycleInputDigest } from '../module-command-contract.js';

/** Verify current release trust as well as the database's exact enabled closure. */
export async function requireDeploymentModules(
  client: PoolClient,
  participant: string,
  privacy: string,
  verify: RetainedModuleReleaseVerifier | undefined,
) {
  if (!verify) throw new ConfigurationRepositoryError('PC-AUTH-0005');
  await client.query('select pg_advisory_xact_lock_shared(hashtextextended($1,0))', [
    `module-admission:${participant}:${privacy}`,
  ]);
  try {
    await readVerifiedModuleLifecycleSnapshot(client, participant, privacy, verify);
  } catch (error) {
    if (error instanceof ContractError) throw new ConfigurationRepositoryError('PC-AUTH-0005');
    throw error;
  }
  const selected = await client.query<{ digest: Buffer | null }>(
    'select openpc.deployment_module_generation($1,$2) digest',
    [participant, privacy],
  );
  const digest = selected.rows[0]?.digest;
  if (!Buffer.isBuffer(digest) || digest.length !== 32)
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  return digest;
}

export async function mutateModuleLifecycle(
  pool: Pool,
  context: MutationContext,
  input: { inputDigest: string; targetRef: string } | { replacementDigest: string },
  verify: RetainedModuleReleaseVerifier,
  identity: IdentityRuntimeVerifier | undefined,
  evidence: ConfigurationBusinessEvidence | undefined,
) {
  if (
    !identity ||
    !evidence ||
    !['MOD-OP-INSTALL', 'MOD-OP-ENABLE', 'MOD-OP-DISABLE'].includes(context.catalogOperationId)
  )
    throw new ContractError('PC-MODULE-7008');
  const disable = context.catalogOperationId === 'MOD-OP-DISABLE';
  if (disable) {
    const operation = controlMutationForAction('ACT-MODULES_UPDATE_RESOURCE-V1', 'MOD-OP-DISABLE');
    if (
      !operation ||
      operation.catalogOperationId !== context.catalogOperationId ||
      operation.resourceType !== 'modules' ||
      operation.operationClass !== 'UPDATE' ||
      !operation.makerCheckerRequired ||
      !operation.stepUpRequired ||
      operation.aggregateType !== context.aggregateType ||
      context.resourceType !== operation.resourceType ||
      context.actionIntentId !== operation.actionIntentId ||
      context.operationClass !== operation.operationClass ||
      !('replacementDigest' in input)
    )
      throw new ContractError('PC-MODULE-7008');
  } else if (!('inputDigest' in input)) throw new ContractError('PC-MODULE-7000');
  let disableFence: ModuleDisableFence | undefined;
  return new AtomicConfigurationMutation(pool, identity, evidence, async (client) => {
    // Runtime source producers and disposition take this before module fences.
    // Acquire it before authority/reference rows, rather than making the SQL
    // write guard discover reverse-order contention after evaluation.
    await lockEvidenceLifecycle(
      client,
      context.authorization.participantId,
      context.authorization.privacyDomainId,
    );
  }).execute(
    context,
    async (client, id, operationId) => {
      const { participantId, privacyDomainId } = context.authorization;
      if (!disable)
        await client.query('select pg_advisory_xact_lock(hashtextextended($1,0))', [
          `module-admission:${participantId}:${privacyDomainId}`,
        ]);
      const before = await readModuleAdmissionState(client, context);
      if (
        !before ||
        before.revision !== context.expectedRevision ||
        (disable
          ? !disableFence ||
            !('replacementDigest' in input) ||
            input.replacementDigest !==
              moduleDisableReplacementDigest({
                operation: 'MOD-OP-DISABLE',
                targetRef: `urn:openpc:resource:${id}`,
                expectedRevision: before.revision,
                manifestDigest: hex(before.manifestDigest),
              })
          : !('inputDigest' in input) ||
            input.targetRef !== `urn:openpc:resource:${id}` ||
            input.inputDigest !==
              moduleLifecycleInputDigest(
                input.targetRef,
                before.revision,
                hex(before.manifestDigest),
              ))
      )
        throw new ContractError('PC-MODULE-7009');
      const rows = await readVerifiedModuleLifecycleSnapshot(
        client,
        participantId,
        privacyDomainId,
        verify,
        true,
      );
      const root = rows.find((row) => row.stored.moduleInstallationId === id);
      if (!root) throw new ContractError('PC-MODULE-7003');
      const closure = await dependencyClosure(
        client,
        { participantId, privacyDomainId },
        root.release,
        verify,
        Date.now(),
      );
      if (closure.closureDigest !== before.dependencyDigest.toString('hex'))
        throw new ContractError('PC-MODULE-7003');
      // Enumerate relevant current serving references, without embedding policy or credential payloads.
      const references = disable
        ? undefined
        : await client.query(
            `select
      (select coalesce(jsonb_agg(jsonb_build_array(policy_generation_id,state,active) order by policy_generation_id),'[]'::jsonb)
       from control.policy_generation where participant_id=$1 and privacy_domain_id=$2) policies,
      (select coalesce(jsonb_agg(jsonb_build_array(runtime_target_id,revision,state,active_generation_digest) order by runtime_target_id),'[]'::jsonb)
       from control.runtime_target where participant_id=$1 and privacy_domain_id=$2) targets`,
            [participantId, privacyDomainId],
          );
      const document = {
        operation: context.catalogOperationId,
        moduleId: before.moduleId,
        revision: before.revision,
        participantId,
        privacyDomainId,
        authorityDigest: hex(context.authorization.evidenceDigest),
        dependencyDigest: hex(before.dependencyDigest),
        referenceDigest: disableFence?.observation.observationDigest ?? sha256(references?.rows[0]),
        ...(disableFence ? { disableObservation: disableFence.observation } : {}),
        modules: moduleEvaluationProjection(rows),
      };
      const executable =
        process.env.OPENPC_POLICY_CORE_BIN ??
        fileURLToPath(new URL('../../../../target/debug/openpc-policy-evaluator', import.meta.url));
      const evaluated = JSON.parse(
        execFileSync(executable, [], {
          encoding: 'utf8',
          input: JSON.stringify({ command: 'MODULE_LIFECYCLE_SIMULATION', value: document }),
          timeout: 10000,
          maxBuffer: 1024 * 1024,
        }),
      );
      const enable = context.catalogOperationId === 'MOD-OP-ENABLE';
      if (
        evaluated.result?.identity !== 'PC-MODULE-LIFECYCLE-1/PC-CBOR-1' ||
        evaluated.result.authority !== 'SIMULATION_ONLY' ||
        !/^[0-9a-f]{64}$/u.test(evaluated.result.inputDigest) ||
        evaluated.result.runtimePermission !== 'NONE' ||
        evaluated.result.moduleId !== before.moduleId ||
        evaluated.result.manifestDigest !== hex(before.manifestDigest) ||
        evaluated.result.configurationDigest !== hex(before.configurationDigest) ||
        evaluated.result.dependencyDigest !== hex(before.dependencyDigest) ||
        evaluated.result.generation !== 1 ||
        evaluated.result.state !== (enable ? 'ENABLED' : 'INSTALLED_DISABLED') ||
        !/^[0-9a-f]{64}$/u.test(evaluated.resultDigest) ||
        !/^(?:[0-9a-f]{2})+$/u.test(evaluated.inputBytes) ||
        !/^(?:[0-9a-f]{2})+$/u.test(evaluated.resultBytes)
      )
        throw new ContractError('PC-MODULE-7003');
      const resultDigest = Buffer.from(evaluated.resultDigest, 'hex');
      const resultCbor = Buffer.from(evaluated.resultBytes, 'hex');
      if (
        !createHash('sha256').update(resultCbor).digest().equals(resultDigest) ||
        createHash('sha256').update(Buffer.from(evaluated.inputBytes, 'hex')).digest('hex') !==
          evaluated.result.inputDigest
      )
        throw new ContractError('PC-MODULE-7003');
      const revision = (BigInt(before.revision) + 1n).toString();
      await insertModuleLifecycleEvaluation(client, {
        operationId,
        participantId,
        privacyDomainId,
        moduleInstallationId: id,
        revision,
        inputCbor: Buffer.from(evaluated.inputBytes, 'hex'),
        resultCbor,
        resultDigest,
      });
      await client.query(
        `update control.module_installation set state=$4,aggregate_version=$5,
      active_manifest_digest=$6,lifecycle_evaluation_digest=$7,lifecycle_operation_id=$8,
      authority_epoch=$9,delegation_epoch=$10,updated_at=clock_timestamp()
      where participant_id=$1 and privacy_domain_id=$2 and module_installation_id=$3`,
        [
          participantId,
          privacyDomainId,
          id,
          enable ? 'ENABLED' : 'INSTALLED_DISABLED',
          revision,
          enable ? before.manifestDigest : null,
          resultDigest,
          operationId,
          context.authorization.authorityEpoch,
          context.authorization.delegationEpoch,
        ],
      );
      if (enable || disable) {
        const changed = await client.query(
          `update control.module_configuration_generation set active=$4
      where participant_id=$1 and privacy_domain_id=$2 and module_installation_id=$3 and generation=1 and active=$5`,
          [participantId, privacyDomainId, id, enable, disable],
        );
        if (changed.rowCount !== 1) throw new ContractError('PC-MODULE-7009');
      }
      const after = await readModuleAdmissionState(client, context);
      if (!after) throw new ContractError('PC-MODULE-7003');
      return {
        businessState: bindModuleLifecycleTransition(context, before, after),
        result: undefined,
        revision,
        outboxEventType: 'io.openpc.control.command.committed.v1',
      };
    },
    undefined,
    disable
      ? async (client) => {
          if (!('replacementDigest' in input)) throw new ContractError('PC-MODULE-7000');
          disableFence = await acquireModuleDisableFence(
            pool,
            client,
            context,
            input.replacementDigest,
            verify,
          );
          return disableFence;
        }
      : undefined,
  );
}
