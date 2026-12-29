import type { PoolClient } from 'pg';
import { ContractError, moduleErrors } from '../domain/errors.js';

interface Scope {
  readonly participantId: string;
  readonly privacyDomainId: string;
}

/** The caller owns the common admission/authority fence and atomic transaction. */
export async function deactivatePredecessorConfiguration(
  client: PoolClient,
  scope: Scope,
  input: {
    readonly moduleInstallationId: string;
    readonly configurationId: string;
    readonly generation: string;
  },
) {
  const result = await client.query(
    `update control.module_configuration_generation set active=false
     where participant_id=$1 and privacy_domain_id=$2 and module_installation_id=$3
       and generation_id=$4 and generation=$5 and active=true`,
    [
      scope.participantId,
      scope.privacyDomainId,
      input.moduleInstallationId,
      input.configurationId,
      input.generation,
    ],
  );
  if (result.rowCount !== 1) throw new ContractError(moduleErrors.staleState);
}

export async function insertSuccessorConfiguration(
  client: PoolClient,
  scope: Scope,
  input: {
    readonly moduleInstallationId: string;
    readonly generation: string;
    readonly configurationCbor: Buffer;
    readonly configurationDigest: Buffer;
  },
): Promise<string> {
  const result = await client.query<{ configurationId: string }>(
    `insert into control.module_configuration_generation
      (participant_id,privacy_domain_id,module_installation_id,generation,configuration_cbor,configuration_digest,active)
     values($1,$2,$3,$4,$5,$6,true) returning generation_id::text as "configurationId"`,
    [
      scope.participantId,
      scope.privacyDomainId,
      input.moduleInstallationId,
      input.generation,
      input.configurationCbor,
      input.configurationDigest,
    ],
  );
  if (result.rowCount !== 1 || !result.rows[0]) throw new ContractError(moduleErrors.staleState);
  return result.rows[0].configurationId;
}

export async function replaceModuleInstallation(
  client: PoolClient,
  scope: Scope,
  input: {
    readonly moduleInstallationId: string;
    readonly oldVersionId: string;
    readonly newVersionId: string;
    readonly expectedRevision: string;
    readonly oldManifestDigest: Buffer;
    readonly newManifestDigest: Buffer;
    readonly dependencyDigest: Buffer;
    readonly evaluationDigest: Buffer;
    readonly operationId: string;
    readonly authorityEpoch: string;
    readonly delegationEpoch: string;
  },
) {
  const result = await client.query(
    `update control.module_installation set module_version_id=$5,desired_manifest_digest=$6,
       admission_dependency_digest=$7,active_manifest_digest=$6,lifecycle_evaluation_digest=$8,
       lifecycle_operation_id=$9,authority_epoch=$10,delegation_epoch=$11,
       aggregate_version=aggregate_version+1,updated_at=clock_timestamp()
     where participant_id=$1 and privacy_domain_id=$2 and module_installation_id=$3
       and module_version_id=$4 and aggregate_version=$12 and state='ENABLED'
       and desired_manifest_digest=$13 and active_manifest_digest=$13`,
    [
      scope.participantId,
      scope.privacyDomainId,
      input.moduleInstallationId,
      input.oldVersionId,
      input.newVersionId,
      input.newManifestDigest,
      input.dependencyDigest,
      input.evaluationDigest,
      input.operationId,
      input.authorityEpoch,
      input.delegationEpoch,
      input.expectedRevision,
      input.oldManifestDigest,
    ],
  );
  if (result.rowCount !== 1) throw new ContractError(moduleErrors.staleState);
}

export function insertModuleSuccessorTransition(
  client: PoolClient,
  scope: Scope,
  input: {
    readonly operationId: string;
    readonly sourceDigest: Buffer;
    readonly successorDigest: Buffer;
    readonly membersCbor: Buffer;
    readonly membersDigest: Buffer;
    readonly preservationEvidence: Buffer;
    readonly preservationDigest: Buffer;
    readonly comparisonEvidence: Buffer;
    readonly comparisonDigest: Buffer;
  },
) {
  return client.query(
    `insert into control.module_successor_transition
      (operation_id,participant_id,privacy_domain_id,source_digest,successor_digest,members_cbor,
       members_digest,preservation_evidence,preservation_digest,comparison_evidence,comparison_digest)
     values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
    [
      input.operationId,
      scope.participantId,
      scope.privacyDomainId,
      input.sourceDigest,
      input.successorDigest,
      input.membersCbor,
      input.membersDigest,
      input.preservationEvidence,
      input.preservationDigest,
      input.comparisonEvidence,
      input.comparisonDigest,
    ],
  );
}
