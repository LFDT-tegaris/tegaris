import type { PoolClient } from 'pg';
import { authorizeRuntimeArtifactRead } from '../../../../module-registry/src/db/runtime-artifact-materialization.js';
import type { ReadContext } from '../persistence/scoped-read.js';
import { ConfigurationRepositoryError } from '../persistence/types.js';
import { configurationCoreCommand } from '../core-command.js';
import {
  deploymentContextResponseSchema,
  installedDeploymentContextSchema,
} from './context-contract.js';

/** Current, fenced configuration facts only. Health and credential transport
 * remain unobserved rather than becoming readiness from a database flag. */
export async function readDeploymentContext(client: PoolClient, context: ReadContext) {
  const target = await client.query<{
    revision: string;
    state: string;
    desired: string | null;
    active: string | null;
    policy: string | null;
  }>(
    'select revision::text,state,desired_generation_digest desired,active_generation_digest active,policy_generation_digest policy from control.runtime_target where runtime_target_id=$1 for share',
    [context.resourceId],
  );
  if (target.rowCount !== 1) throw new ConfigurationRepositoryError('PC-FACT-4001');
  const row = target.rows[0]!;
  const source = await client.query<{ inputId: string; digest: Buffer }>(
    `select metadata.runtime_configuration_input_id as "inputId",metadata.configuration_digest digest
 from control.runtime_target target
 join control.runtime_activation_observation observed on observed.runtime_target_id=target.runtime_target_id and observed.capsule_digest=target.active_generation_digest
 join control.runtime_configuration_generation generation on generation.runtime_configuration_generation_id=observed.runtime_configuration_generation_id and generation.generation_digest=observed.generation_digest
 join control.configuration_work work on work.configuration_work_id=observed.configuration_work_id and work.state='COMPLETED' and work.runtime_target_id=target.runtime_target_id
 join control.runtime_configuration_input_current_metadata metadata on 'sha256:'||encode(metadata.configuration_digest,'hex')=work.configuration_digest and metadata.active
 join control.module_installation installation on installation.module_installation_id=metadata.module_installation_id and installation.participant_id=target.participant_id and installation.privacy_domain_id=target.privacy_domain_id and installation.state='ENABLED'
 join control.module_version version on version.module_version_id=installation.module_version_id and version.module_id='pc.config.assets'
 where target.runtime_target_id=$1 and target.state='ACTIVE_MATCHED' and target.desired_generation_digest=target.active_generation_digest
 for share of generation,installation`,
    [context.resourceId],
  );
  if ((source.rowCount ?? 0) > 1) throw new ConfigurationRepositoryError('PC-DATA-6007');
  const selected = source.rows[0];
  let installed = null;
  if (selected) {
    await authorizeRuntimeArtifactRead(client, selected.inputId);
    const payload = await client.query<{ payload: Buffer }>(
      'select openpc.runtime_artifact_input_payload($1::uuid) payload',
      [selected.inputId],
    );
    if (!Buffer.isBuffer(payload.rows[0]?.payload))
      throw new ConfigurationRepositoryError('PC-FACT-4001');
    installed = installedDeploymentContextSchema.parse(
      configurationCoreCommand('READ_DEPLOYMENT_CONTEXT', {
        bytes: `0x${payload.rows[0]!.payload.toString('hex')}`,
        digest: selected.digest.toString('hex'),
        participantId: context.authorization.participantId,
        privacyDomainId: context.authorization.privacyDomainId,
      }),
    );
  }
  return deploymentContextResponseSchema.parse({
    authority: 'NONE',
    targetRef: `urn:openpc:resource:${context.resourceId}`,
    revision: row.revision,
    nativeState: row.state,
    desiredCapsuleDigest: row.desired,
    activeCapsuleDigest: row.active,
    policyGenerationDigest: row.policy,
    configurationDigest: selected ? `sha256:${selected.digest.toString('hex')}` : null,
    custodyMatched: Boolean(selected),
    rpcHealth: 'NOT_OBSERVED',
    credentialQualification: 'NOT_OBSERVED',
    installed,
  });
}
