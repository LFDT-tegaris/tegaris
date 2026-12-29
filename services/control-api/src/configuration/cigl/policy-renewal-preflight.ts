import { fencePolicyActivationSources } from '../../../../module-registry/src/db/policy-activation-sources.js';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import {
  releaseCandidate,
  occurrenceRow,
  exactTargets,
  resolveOccurrenceActivationTargets,
  type ActivationScope,
} from '../../../../module-registry/src/db/public-activation-store.js';
import { loadPolicyContractInputs } from '../../../../module-registry/src/db/policy-inputs.js';
import { validatePolicySemantics } from '../../../../module-registry/src/domain/policy-semantics.js';
import { authorizeRuntimeArtifactRead } from '../../../../module-registry/src/db/runtime-artifact-materialization.js';
import { configurationCoreCommand } from '../core-command.js';
import { ConfigurationRepositoryError } from '../persistence/types.js';
import type { ActivateCiglProfiles } from './activation-contract.js';
import { readCiglProfile } from './profile-readback.js';
import { ciglPublicationTargetPredicate } from './publication-target-predicate.js';

const comparison = z.strictObject({
  identity: z.literal('PC-CIGL-POLICY-RENEWAL-1'),
  authority: z.literal('NONE'),
  compatible: z.boolean(),
  incompatibleMethods: z.array(z.uuidv7()).max(2048),
});

/** An authenticated owner's prospective source check, never an activation or
 * approval. The existing native composition and current-serving fences remain
 * mandatory even after this check passes. No signed source is rewritten. */
export async function preflightCiglPolicyRenewal(
  client: PoolClient,
  scope: ActivationScope & { readonly targetId: string },
  input: ActivateCiglProfiles,
): Promise<void> {
  if (input.policyRenewal === undefined) return;
  if (
    scope.actionIntentId !== 'ACT-CIGL_PROFILES_ACTIVATE_RESOURCE-V1' ||
    input.targetRef !== `urn:openpc:resource:${scope.targetId}`
  )
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const renewal = input.policyRenewal;
  let stage = 'PROFILE_SOURCES';
  try {
    await fencePolicyActivationSources(client, scope);
    await client.query('select openpc.lock_cigl_grant_sources()');
    const selectedMethods = new Set<string>();
    const roots = new Set<string>();
    for (const selection of input.profiles) {
      const rows = await client.query<{ analysis_id: string; root_id: string }>(
        `select version.analysis_id::text,profile.root_contract_method_policy_id::text root_id
       from control.cigl_profile_version version join control.cigl_method_profile profile
        on profile.profile_id=version.profile_id and profile.participant_id=version.participant_id
        and profile.privacy_domain_id=version.privacy_domain_id
       where version.profile_id=$1 and version.revision=$2 and version.participant_id=$3
        and version.privacy_domain_id=$4 and version.state='COMPILED'`,
        [
          selection.profileId.slice(-36),
          selection.profileRevision,
          scope.participantId,
          scope.privacyDomainId,
        ],
      );
      if (rows.rowCount !== 1 || roots.has(rows.rows[0]!.root_id))
        throw new ConfigurationRepositoryError('PC-DATA-6007');
      roots.add(rows.rows[0]!.root_id);
      const profile = await readCiglProfile(
        client,
        rows.rows[0]!.analysis_id,
        scope.participantId,
        scope.privacyDomainId,
        true,
      );
      if (
        profile?.profileId !== selection.profileId ||
        profile.revision !== selection.profileRevision ||
        profile.result?.profileDigest !== selection.profileDigest ||
        profile.result.artifactDigest !== selection.compilationArtifactDigest ||
        profile.currentSources?.targetRuntimeId !== input.targetRef ||
        profile.currentSources.participantEpoch !== input.participantEpoch ||
        profile.currentSources.grantSourcesDigest !== selection.grantSourcesDigest
      )
        throw new ConfigurationRepositoryError('PC-DATA-6007');
      const methods = await client.query<{ method_id: string }>(
        `select contract_method_policy_id::text method_id from control.cigl_profile_method_source
       where profile_id=$1 and profile_revision=$2 and participant_id=$3 and privacy_domain_id=$4
       order by contract_method_policy_id limit 2049`,
        [
          selection.profileId.slice(-36),
          selection.profileRevision,
          scope.participantId,
          scope.privacyDomainId,
        ],
      );
      if (methods.rows.length === 0 || methods.rows.length > 2048)
        throw new ConfigurationRepositoryError('PC-DATA-6004');
      for (const method of methods.rows) selectedMethods.add(method.method_id);
    }
    if (selectedMethods.size === 0 || selectedMethods.size > 2048)
      throw new ConfigurationRepositoryError('PC-DATA-6004');
    stage = 'CURRENT_AND_PROSPECTIVE_POLICY';
    const sources = await client.query<{
      release_id: string;
      input_id: string;
      configuration_digest: Buffer;
      previous_cbor: Buffer;
      previous_digest: Buffer;
      installed_profiles: ActivateCiglProfiles['profiles'];
    }>(
      `select occurrence.release_bundle_id::text release_id,metadata.runtime_configuration_input_id::text input_id,
      metadata.configuration_digest,artifact.semantic_cbor previous_cbor,artifact.semantic_digest previous_digest,
      generation.cigl_profile_selection->'profiles' installed_profiles
     from control.runtime_target target
     join control.runtime_activation_observation observed
      on observed.runtime_target_id=target.runtime_target_id and observed.participant_id=target.participant_id
      and observed.privacy_domain_id=target.privacy_domain_id and observed.capsule_digest=(select base_capsule_digest from openpc.runtime_capsule_activation_source(target.runtime_target_id,target.active_generation_digest))
     join control.runtime_configuration_generation generation
      on generation.runtime_configuration_generation_id=observed.runtime_configuration_generation_id
      and generation.participant_id=target.participant_id and generation.privacy_domain_id=target.privacy_domain_id
      and generation.generation_digest=observed.generation_digest and generation.state='ACTIVE'
     join control.configuration_work work
      on work.configuration_work_id=observed.configuration_work_id and work.operation_id=observed.operation_id
      and work.execution_attempt_id=observed.execution_attempt_id and work.state='COMPLETED'
      and work.participant_id=target.participant_id and work.privacy_domain_id=target.privacy_domain_id
      and work.runtime_target_id=target.runtime_target_id and work.generation_digest=generation.generation_digest
      and work.result_receipt_digest=observed.activation_receipt_digest
     join control.runtime_configuration_input metadata
      on metadata.runtime_configuration_input_id=work.runtime_configuration_input_id
      and metadata.participant_id=target.participant_id and metadata.privacy_domain_id=target.privacy_domain_id
      and 'sha256:'||encode(metadata.configuration_digest,'hex')=work.configuration_digest
      and ($9::text=work.configuration_digest or exists(
        select 1 from control.runtime_configuration_input_current_metadata current_input
         where current_input.runtime_configuration_input_id=metadata.runtime_configuration_input_id))
     join control.policy_artifact artifact
      on 'sha256:'||encode(artifact.semantic_digest,'hex')=generation.policy_generation_digest
      and artifact.participant_id=target.participant_id and artifact.privacy_domain_id=target.privacy_domain_id
     join control.policy_activation_occurrence occurrence
      on occurrence.activation_occurrence_id=$4 and occurrence.participant_id=target.participant_id
      and occurrence.privacy_domain_id=target.privacy_domain_id and occurrence.state='REQUESTED'
      and occurrence.revision=$5 and 'sha256:'||encode(occurrence.target_generation_digest,'hex')=$6
     join control.policy_activation_occurrence_target cohort
      on cohort.activation_occurrence_id=occurrence.activation_occurrence_id
      and cohort.participant_id=target.participant_id and cohort.privacy_domain_id=target.privacy_domain_id
      and cohort.runtime_target_id=target.runtime_target_id and cohort.phase='FORWARD' and cohort.state='REQUESTED'
      and cohort.configuration_work_id is null
     where target.runtime_target_id=$1 and target.participant_id=$2 and target.privacy_domain_id=$3
      and openpc.cigl_activation_revision_matches(
        target.runtime_target_id,$8,$7::bigint,target.active_generation_digest,target.revision)
      and ${ciglPublicationTargetPredicate('target')}
     for share of target,generation,occurrence,cohort`,
      [
        scope.targetId,
        scope.participantId,
        scope.privacyDomainId,
        renewal.activationOccurrenceRef.slice(-36),
        renewal.expectedRevision,
        renewal.policyGenerationDigest,
        input.expectedRevision,
        input.expectedGenerationDigest,
        input.configurationTransition?.expectedConfigurationDigest ?? null,
      ],
    );
    const source = sources.rows[0];
    if (sources.rowCount !== 1 || !source) throw new ConfigurationRepositoryError('PC-DATA-6007');
    await resolveOccurrenceActivationTargets(
      client,
      scope,
      await occurrenceRow(client, scope, renewal.activationOccurrenceRef.slice(-36), true),
      await exactTargets(client, scope),
      input.configurationTransition?.expectedConfigurationDigest,
    );
    stage = 'RELEASE_PROVENANCE';
    const release = await releaseCandidate(
      client,
      scope,
      source.release_id,
      Buffer.from(renewal.policyGenerationDigest.slice(7), 'hex'),
    );
    stage = 'SUCCESSOR_SEMANTICS';
    const successor = await client.query<{ semantic_cbor: Buffer; semantic_digest: Buffer }>(
      `select artifact.semantic_cbor,artifact.semantic_digest from control.policy_version version
     join control.policy_artifact artifact on artifact.policy_id=version.policy_id
      and artifact.participant_id=version.participant_id and artifact.privacy_domain_id=version.privacy_domain_id
      and artifact.semantic_digest=version.semantic_digest and artifact.dependency_closure_digest=$4
     where version.policy_version_id=$1 and version.participant_id=$2 and version.privacy_domain_id=$3
     `,
      [
        release.policyVersionId,
        scope.participantId,
        scope.privacyDomainId,
        release.dependencyClosureDigest,
      ],
    );
    const next = successor.rows[0];
    if (
      successor.rowCount !== 1 ||
      !next ||
      !next.semantic_digest.equals(Buffer.from(renewal.policyGenerationDigest.slice(7), 'hex'))
    )
      throw new ConfigurationRepositoryError('PC-DATA-6007');
    stage = 'CONFIGURATION_SOURCE';
    await authorizeRuntimeArtifactRead(client, source.input_id);
    const payload = await client.query<{ configuration: Buffer }>(
      'select openpc.runtime_artifact_input_payload($1::uuid) configuration',
      [source.input_id],
    );
    if (payload.rowCount !== 1 || !Buffer.isBuffer(payload.rows[0]?.configuration))
      throw new ConfigurationRepositoryError('PC-FACT-4001');
    stage = 'SEMANTIC_IDENTITIES';
    const previous = validatePolicySemantics([...source.previous_cbor], 'DECODE_SEMANTICS');
    const document = validatePolicySemantics([...next.semantic_cbor], 'DECODE_SEMANTICS');
    if (
      !previous.digest.equals(source.previous_digest) ||
      !document.digest.equals(next.semantic_digest)
    )
      throw new ConfigurationRepositoryError('PC-FACT-4001');
    stage = 'METHOD_SOURCES';
    const before = await loadPolicyContractInputs(client, previous.document);
    const after = await loadPolicyContractInputs(client, document.document);
    stage = 'INSTALLED_PROFILES';
    const installed = source.installed_profiles;
    if (
      !Array.isArray(installed) ||
      input.profiles.some(
        (selection) =>
          !installed.some(
            (profile) =>
              profile.profileId === selection.profileId &&
              profile.profileRevision === selection.profileRevision &&
              profile.profileDigest === selection.profileDigest &&
              profile.compilationArtifactDigest === selection.compilationArtifactDigest,
          ),
      )
    )
      throw new ConfigurationRepositoryError('PC-DATA-6007');
    const omitted = installed.filter(
      (profile) => !input.profiles.some((selection) => selection.profileId === profile.profileId),
    );
    if (input.configurationTransition !== undefined) {
      if (omitted.length > 0) throw new ConfigurationRepositoryError('PC-DATA-6007');
      // Only executable methods own CIGL identity. A visibility source is metadata.
      for (const method of previous.document.contractPolicies)
        selectedMethods.add(method.contractMethodPolicyId);
    }
    if (omitted.length > 0) {
      const root = await client.query<{ root_id: string }>(
        `select root_contract_method_policy_id::text root_id from control.cigl_method_profile
         where profile_id=$1 and participant_id=$2 and privacy_domain_id=$3`,
        [omitted[0]!.profileId.slice(-36), scope.participantId, scope.privacyDomainId],
      );
      const rootId = root.rows[0]?.root_id;
      if (
        omitted.length !== 1 ||
        root.rowCount !== 1 ||
        !rootId ||
        selectedMethods.has(rootId) ||
        before.find((method) => method.assetId === rootId)?.effect !== 'READ' ||
        !validatePolicySemantics({
          ...previous.document,
          contractPolicies: previous.document.contractPolicies.filter(
            (method) => method.contractMethodPolicyId !== rootId,
          ),
        }).digest.equals(document.digest)
      )
        throw new ConfigurationRepositoryError('PC-DATA-6007');
    }
    stage = 'CANONICAL_COMPARISON';
    const result = comparison.parse(
      configurationCoreCommand('VALIDATE_CIGL_POLICY_RENEWAL', {
        configurationCbor: [...payload.rows[0]!.configuration],
        configurationDigest: source.configuration_digest.toString('hex'),
        participantId: scope.participantId,
        privacyDomainId: scope.privacyDomainId,
        previousSemanticCbor: [...source.previous_cbor],
        previousSemanticDigest: source.previous_digest.toString('hex'),
        semanticCbor: [...next.semantic_cbor],
        semanticDigest: next.semantic_digest.toString('hex'),
        previousContracts: before,
        contracts: after,
        selectedMethodIds: [...selectedMethods].sort(),
      }),
    );
    if (result.compatible !== (result.incompatibleMethods.length === 0))
      throw new ConfigurationRepositoryError('PC-FACT-4001');
    if (!result.compatible)
      throw new ConfigurationRepositoryError(
        'PC-DATA-6001',
        undefined,
        'CIGL_POLICY_RENEWAL_INCOMPATIBLE',
      );
  } catch (error) {
    const raw =
      typeof error === 'object' && error !== null && 'code' in error ? error.code : undefined;
    const code =
      typeof raw === 'string' && /^(?:[A-Z0-9]{5}|PC-[A-Z]+-[0-9]{4})$/u.test(raw)
        ? raw
        : 'UNAVAILABLE';
    process.stderr.write(
      JSON.stringify({
        event: 'cigl_policy_renewal_preflight_rejected',
        targetId: scope.targetId,
        stage,
        code,
        newServingAuthority: false,
        candidateWritesPerformed: 0,
      }) + '\n',
    );
    throw error;
  }
}
