import { renderPolicyActivationContinuityMigration } from './cigl/successor-function-migration.mjs';
import { discoveryCredentialTransitionSql } from './discovery-guards.mjs';
import {
  credentialWithdrawalSql,
  credentialCurrentProofSql,
  credentialHeadSql,
  credentialRestoreSql,
  credentialRecoverySql,
} from './target-disposition/credential-guards.mjs';
import { providerBindingRenewalMigration } from './ptv/binding-renewal-migration.mjs';
import { runtimeWorkInputGuardsSql } from './runtime-work-input-guards.mjs';
import { ptvFactProfileGuardsSql } from './ptv/fact-profile-guards.mjs';
import { runtimeCeilingGuardsSql } from '../../../identity-service/src/db/runtime-ceiling-guards.mjs';
import { ptvRecipientPolicyValidationSql } from './ptv/recipient-guards.mjs';
import { ptvReceiverGuardsSql } from './ptv/receiver-guards.mjs';
import { ptvSourceReadGuardsSql } from './ptv/source-read-guards.mjs';
import { ptvFactDeliveryMigration } from './ptv/fact-delivery-migration.mjs';
import {
  extractFunctions,
  renderCiglSuccessorFunctions,
  renderCiglConfigurationTransitionFunctions,
  publishNewCiglFunctionMigration,
  renderRuntimeRetryRefreshMigration,
  renderRuntimeRestoredRetryMigration,
} from './cigl/successor-function-migration.mjs';
import { runtimeArtifactRetirementAdmissionSql } from '../evidence/runtime-artifact-retirement-admission.mjs';
import { runtimeArtifactDispositionGuardsSql } from '../evidence/runtime-artifact-disposition-guards.mjs';
import { notificationCompletionWorkerRegistrationSql } from '../notifications/completion-worker-registration.mjs';
import { notificationAsyncWorkerGuardsSql } from '../notifications/async-worker-guards.mjs';
import { notificationCompletionDispositionRegistrationSql } from '../notifications/completion-disposition-registration.mjs';
import { workItemLifecycleGuardsSql } from '../../../identity-service/src/db/work-item-receipt-guards.mjs';
import {
  targetDispositionRegistrationSql,
  targetDispositionOwnerAssertionSql,
} from './target-disposition/registration.mjs';
import { targetDispositionReceiptSql } from './target-disposition/receipt-guards.mjs';
import { runtimeArtifactRetirementGuardsSql } from '../evidence/runtime-artifact-retirement-guards.mjs';
import { runtimeArtifactUseGuardsSql } from '../evidence/runtime-artifact-use-guards.mjs';
import { runtimeArtifactSourceGuardsSql } from '../evidence/runtime-artifact-source-guards.mjs';
import {
  runtimeArtifactMaterializationGuardsSql,
  runtimeArtifactPayloadGrantsSql,
} from '../evidence/runtime-artifact-materialization-guards.mjs';
import { runtimeGenerationRetryGuardsSql } from './runtime-generation-retry-guards.mjs';
import { runtimeArtifactArchiveGuardsSql } from '../evidence/runtime-artifact-archive-guards.mjs';
import { notificationOutcomePublicationGuardsSql } from '../notifications/delivery-outcome-publication-guards.mjs';
import { notificationOutcomePublicationSharedSql } from '../notifications/delivery-outcome-publication-shared.mjs';
import { providerRetryQualificationGuardsSql } from './operations/provider-retry-qualification-guards.mjs';
import { providerRetryQualificationRolesSql } from './operations/provider-retry-registration.mjs';
import { providerRetryProbeSourceSql } from './operations/provider-retry-probe-source.mjs';
import {
  qualificationKeyCustodyGuardsSql,
  qualificationKeyPeerGrantsSql,
} from './operations/qualification-key-custody-guards.mjs';
import { qualificationDeploymentObservationGuardsSql } from './operations/qualification-deployment-observation-guards.mjs';
import { notificationDeliveryDispatchGuardsSql } from '../notifications/delivery-dispatch-guards.mjs';
import { notificationDeliveryCancellationGuardsSql } from '../notifications/delivery-cancellation-guards.mjs';
import {
  notificationDeliveryOutcomeObservationGuardsSql,
  notificationDeliveryOutcomeImmutabilityGuardsSql,
  notificationDeliveryOutcomeSigningGuardsSql,
} from '../notifications/delivery-outcome-guards.mjs';
import { notificationDeliverySigningGuardsSql } from '../notifications/delivery-signing-guards.mjs';
import { notificationDeliveryStartAtomicGuardsSql } from '../notifications/delivery-start-atomic-guards.mjs';
import { operationsSourceAuthenticationGuardsSql } from './operations/source-authentication-guards.mjs';
import { notificationReceiptSignerGuardsSql } from '../notifications/receipt-signer-guards.mjs';
import { buildOperationsSecretResolutionGuardsSql } from './operations/secret-resolution-guards.mjs';
import { notificationDeliveryPreparationGuardsSql } from '../notifications/delivery-start-preparation-guards.mjs';
import { evidenceExportPublicationGuardsSql } from '../evidence/export-completion-publication-guards.mjs';
import { operationsGenerationGuardsSql } from './operations/guards.mjs';
import { notificationDeliveryBudgetGuardsSql } from '../notifications/delivery-start-guards.mjs';
import {
  notificationOccurrenceGuardsSql,
  notificationOccurrencePublicationGuardsSql,
} from '../notifications/occurrence-guards.mjs';
import { notificationKeyCustodyGuardsSql } from '../evidence/notification-key-guards.mjs';
import { notificationWorkerInstallationGuardsSql } from '../notifications/worker-installation-guards.mjs';
import {
  evidenceKmsInstallationGuardsSql,
  evidenceKmsReceiptGuardsSql,
  evidenceKmsPreparationGuardsSql,
} from '../evidence/kms-guards.mjs';
import { notificationRoutingInstallationGuardsSql } from '../notifications/routing-installation-guards.mjs';
import { evidenceExportCompletionGuardsSql } from '../evidence/export-completion-guards.mjs';
import { evidenceExportProducerGuardsSql } from '../evidence/export-producer-guards.mjs';
import { moduleControlReferenceWriteFenceSql } from '../../../module-registry/src/db/module-lifecycle-guards.mjs';
import { factConsumerFailureGuardsSql } from '../fact-consumers/failure-guards.mjs';
import { notificationReceiptGuardsSql } from '../notifications/receipt-guards.mjs';
import {
  notificationEndpointAdmissionGuardsSql,
  notificationEndpointAdmissionGrantsSql,
  notificationEndpointPersistenceAdmissionSql,
} from '../notifications/endpoint-admission-guards.mjs';
import { factConsumerProfileGuardsSql } from '../fact-consumers/profile-guards.mjs';
import { fleetDeliveryGuardsSql } from '../fact-consumers/fleet-delivery-guards.mjs';
import { factDeliveryGuardsSql } from '../evidence/fact-delivery-guards.mjs';
import { candidateArchiveGuardsSql } from '../evidence/candidate-archive/guards.mjs';
import {
  projectionDeletionGuardsSql,
  projectionRetirementCoreSql,
} from '../evidence/projection-deletion-guards.mjs';
import { rawProofDeletionGuardsSql } from '../evidence/raw-deletion-guards.mjs';
import { deploymentLineageGuardsSql } from '../evidence/deployment-lineage-guards.mjs';
import { deploymentProjectionGuardsSql } from '../evidence/deployment-projection-guards.mjs';
import { remoteArchiveGuardsSql } from '../evidence/remote-archive-guards.mjs';
import { remoteArchiveCustodyGuardsSql } from '../evidence/remote-archive-custody-guards.mjs';
import { factProvenanceGuardsSql } from '../evidence/fact-provenance-guards.mjs';
import { rpcProvenanceGuardsSql } from '../evidence/rpc-provenance-guards.mjs';
import { protectedProofGuardsSql } from '../evidence/protected-guards.mjs';
import { protectedProofCustodyGuardsSql } from '../evidence/protected-custody-guards.mjs';
import { protectedRemoteCustodyGuardsSql } from '../evidence/protected-remote-custody-guards.mjs';
import { protectedRemoteArchiveSourceSql } from '../evidence/protected-remote-archive-guards.mjs';
import { evidenceDeletionGuardsSql } from '../evidence/deletion-guards.mjs';
import { runtimeInputGuardsSql } from './runtime-input-guards.mjs';
import { runtimeProjectionGuardsSql } from './runtime-activation/projection-guards.mjs';
import { runtimeArtifactFenceSql } from '../evidence/runtime-artifact-fence.mjs';
import { runtimeArtifactReferenceGuardsSql } from '../evidence/runtime-artifact-reference-guards.mjs';
import { preparationGuardsSql, contractRegistrationGuardsSql } from './preparation-guards.mjs';
import { discoveryGuardsSql } from './discovery-guards.mjs';
import { explorerProfileGuardsSql } from './privacy-explorer/profile-guards.mjs';
import { explorerCustodyGuardsSql } from '../privacy-explorer/custody-guards.mjs';
import { evidenceCustodyGuardsSql } from '../evidence/guards.mjs';
import { evidencePayloadGuardsSql } from '../evidence/payload-guards.mjs';
import { evidenceHoldGuardsSql } from '../evidence/hold-guards.mjs';
import { retentionPolicyGuardsSql } from '../evidence/retention-guards.mjs';
import { storeRetirementGuardsSql } from '../evidence/store-retirement-guards.mjs';
import { storeRetirementSourceGuardsSql } from '../evidence/store-retirement-source-guards.mjs';
import { storeRetirementAdmissionGuardsSql } from '../evidence/store-retirement-admission-guards.mjs';
import { storeRetirementAuthorityGuardsSql } from '../evidence/store-retirement-authority-guards.mjs';
import { storeRetirementDeliveryGuardsSql } from '../evidence/store-retirement-delivery-guards.mjs';
import { sourceDispatchGuardsSql } from './source-dispatch-guards.mjs';
import { contractAdministrationGuardsSql } from './contract-administration-guards.mjs';
import { deploymentReservationGuardsSql } from './deployment/reservation-guards.mjs';
import { deploymentHandoffGuardsSql } from './deployment/handoff-guards.mjs';
import { deploymentRejectionGuardsSql } from './deployment/rejection-guards.mjs';
import { deploymentPolicyGuardsSql } from './deployment/policy-guards.mjs';
import { deploymentIntentGuardsSql } from './deployment/intent-guards.mjs';
import { nativeValueGuardsSql } from './native-value/guards.mjs';
import { ciglSettingsGuardsSql } from './cigl/settings-guards.mjs';
import { ciglGrantGuardsSql } from './cigl/grant-guards.mjs';
import { ciglAnalysisGuardsSql } from './cigl/analysis-guards.mjs';
import { ciglProfileGuardsSql } from './cigl/profile-guards.mjs';
import { ciglDependencyGuardsSql } from './cigl/dependency-guards.mjs';
import { activationIdentitySql, activationWithdrawalSql, ciglActivationGuardsSql } from './cigl/activation-guards.mjs';
import { undeliveredConfirmationRecoverySql } from './target-disposition/undelivered-confirmation-guards.mjs';
import { targetDispositionAdmissionSql } from './target-disposition/admission-guards.mjs';
import { targetDispositionIssuanceSql } from './target-disposition/issuance-guards.mjs';
import { deploymentAssociationGuardsSql } from '../../../participant-service/src/domain/deployment-association-guards.mjs';
import { readFile, readdir, writeFile } from 'node:fs/promises';
import { verifyConditionCases } from '../../../identity-service/src/db/function-grants.ts';
import { ptvDataRefreshGuardsSql } from './ptv/data-refresh-guards.mjs';
import { targetDispositionCurrentSourcesSql } from './target-disposition/restore-source-guards.mjs';

import { targetDispositionRestoreSql } from './target-disposition/restore-guards.mjs';
const arguments_ = process.argv.slice(2);
const undeliveredArgument = arguments_[0]?.match(
  /^--undelivered-activation-only=([0-9]{4}_undelivered_activation(?:_chain|_retry)?\.sql)$/u,
);
const activationIdentityArgument = arguments_[0]?.match(
  /^--activation-identity-only=([0-9]{4}_activation_identity\.sql)$/u,
);
const featureArgument = arguments_[0]?.match(/^--independent-features=([0-9]{4}_independent_runtime_features\.sql)$/u);
const activationContinuityArgument = arguments_[0]?.match(
  /^--policy-activation-continuity-only=([0-9]{4}_policy_activation_continuity\.sql)$/u,
);
const runtimeDataRestorationArgument = arguments_[0]?.match(
  /^--runtime-data-restoration-only=([0-9]{4}_runtime_data_restoration\.sql)$/u,
);
const credentialRecoveryArgument = arguments_[0]?.match(
  /^--credential-recovery-functions-only=([0-9]{4}_[a-z0-9_]+\.sql)$/u,
);
const credentialRenewalArgument = arguments_[0]?.match(
  /^--credential-renewal-only=([0-9]{4}_runtime_credential_renewal\.sql)$/u,
);
const rpcProvenanceArgument = arguments_[0]?.match(
  /^--rpc-provenance-only=([0-9]{4}_rpc_archive_refresh_custody\.sql)$/u,
);
const retryRefreshArgument = arguments_[0]?.match(
  /^--runtime-retry-refresh-only=([0-9]{4}_runtime_retry_refresh_source\.sql)$/u,
);
const retryHistoryArgument = arguments_[0]?.match(
  /^--runtime-retry-history-only=([0-9]{4}_runtime_retry_acknowledged_history\.sql)$/u,
);
const providerBindingArgument = arguments_[0]?.match(
  /^--provider-binding-renewal-only=([0-9]{4}_provider_binding_renewal\.sql)$/u,
);
const acknowledgementReplayArgument = arguments_[0]?.match(
  /^--target-disposition-ack-replay-only=([0-9]{4}_target_disposition_ack_replay\.sql)$/u,
);
const ptvAudienceArgument = arguments_[0]?.match(
  /^--ptv-audience-only=([0-9]{4}_ptv_explicit_audience\.sql)$/u,
);
const ptvFactsArgument = arguments_[0]?.match(
  /^--ptv-facts-only=([0-9]{4}_ptv_fact_delivery\.sql)$/u,
);
const ptvReceiverArgument = arguments_[0]?.match(
  /^--ptv-receiver-only=([0-9]{4}_ptv_receiver_rule\.sql)$/u,
);
const ptvProfileArgument = arguments_[0]?.match(
  /^--ptv-profile-only=([0-9]{4}_ptv_source_profile\.sql)$/u,
);
const ptvActivationArgument = arguments_[0]?.match(
  /^--ptv-activation-only=([0-9]{4}_ptv_activation_inputs\.sql)$/u,
);
const ptvProviderFenceArgument = arguments_[0]?.match(
  /^--ptv-provider-fence-only=([0-9]{4}_ptv_provider_fence\.sql)$/u,
);
const ptvRefreshArgument = arguments_[0]?.match(
  /^--ptv-refresh-only=([0-9]{4}_ptv_data_refresh\.sql)$/u,
);
const scopedArgument = arguments_[0]?.match(
  /^--cigl-successor-functions-only=([0-9]{4}_[a-z0-9_]+\.sql)$/u,
);
const transitionArgument = arguments_[0]?.match(
  /^--cigl-configuration-transition-functions-only=([0-9]{4}_[a-z0-9_]+\.sql)$/u,
);
if (
  arguments_.length &&
  (arguments_.length !== 1 ||
    (!featureArgument && !activationIdentityArgument && !undeliveredArgument &&
      !activationContinuityArgument &&
      !runtimeDataRestorationArgument &&
      !credentialRecoveryArgument &&
      !credentialRenewalArgument &&
      !rpcProvenanceArgument &&
      !retryHistoryArgument &&
      !retryRefreshArgument &&
      !providerBindingArgument &&
      !acknowledgementReplayArgument &&
      !scopedArgument &&
      !transitionArgument &&
      !ptvReceiverArgument &&
      !ptvAudienceArgument &&
      !ptvFactsArgument &&
      !ptvActivationArgument &&
      !ptvRefreshArgument &&
      !ptvProviderFenceArgument &&
      !ptvProfileArgument))
)
  throw new Error('Unsupported control migration generation arguments');
const marker = '-- OPENPC CONTROL-API SECURITY TAIL';
const preludeBegin = '-- OPENPC CONTROL-API REFERENCE PRELUDE';
const preludeEnd = '-- END OPENPC CONTROL-API REFERENCE PRELUDE';
const directory = new URL('../../../../migrations/postgres/control-api/', import.meta.url);
const migrations = (await readdir(directory))
  .filter((name) => /^[0-9]{4}_.*\.sql$/u.test(name))
  .sort();
const latest = migrations.at(-1);
if (latest === undefined) throw new Error('control-api migration missing');
const path = new URL(latest, directory);
const source = await readFile(path, 'utf8');
const withoutPrelude = source.startsWith(preludeBegin)
  ? source.slice(source.indexOf(preludeEnd) + preludeEnd.length).trimStart()
  : source;
const base = withoutPrelude.includes(marker)
  ? withoutPrelude.slice(0, withoutPrelude.indexOf(marker)).trimEnd()
  : withoutPrelude.trimEnd();
if (credentialRecoveryArgument) {
  if (
    latest !== credentialRecoveryArgument[1] ||
    source.includes(marker) ||
    base.trim() !== '-- Runtime credential delivery recovery.'
  )
    throw new Error('Credential recovery requires the exact new function-only migration');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${discoveryCredentialTransitionSql}\n${credentialRecoverySql}\n${credentialHeadSql}\n${targetDispositionOwnerAssertionSql}\n`,
  );
  process.exit(0);
}
if (credentialRenewalArgument) {
  if (
    latest !== credentialRenewalArgument[1] ||
    source.includes(marker) ||
    base.trim() !== '-- Runtime credential serving handover.'
  )
    throw new Error('Credential renewal requires the exact new function-only migration');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${discoveryCredentialTransitionSql}\n${credentialWithdrawalSql}\n${credentialCurrentProofSql}\n${credentialHeadSql}\n${credentialRestoreSql}\n${targetDispositionOwnerAssertionSql}\n`,
  );
  process.exit(0);
}
if (rpcProvenanceArgument) {
  if (
    latest !== rpcProvenanceArgument[1] ||
    source.includes(marker) ||
    base.trim() !== '-- RPC archive refresh custody guard.'
  )
    throw new Error('RPC provenance requires the exact new function-only migration');
  await writeFile(path, `${marker}\nSET ROLE openpc_control_owner;\n${rpcProvenanceGuardsSql}\n`);
  process.exit(0);
}
if (featureArgument) {
  const migrationSql = [
    marker, 'SET ROLE openpc_control_owner;', ptvRecipientPolicyValidationSql.trim(),
    ...extractFunctions([runtimeCeilingGuardsSql, ptvDataRefreshGuardsSql],
      ['check_runtime_ceiling_receipt', 'guard_runtime_data_refresh_observation']),
    renderCiglConfigurationTransitionFunctions(ciglActivationGuardsSql).trim(),
  ].join('\n\n') + '\n';
  verifyConditionCases(migrationSql);
  await publishNewCiglFunctionMigration(directory, latest, source, featureArgument[1], migrationSql,
    { allowRetainedUnjournaled: true });
  process.exit(0);
}
if (activationIdentityArgument) {
  const migrationSql = `${marker}\nSET ROLE openpc_control_owner;\n${activationIdentitySql}\n${renderCiglConfigurationTransitionFunctions(ciglActivationGuardsSql)}`;
  verifyConditionCases(migrationSql);
  await publishNewCiglFunctionMigration(directory, latest, source, activationIdentityArgument[1], migrationSql,
    { allowRetainedUnjournaled: true });
  process.exit(0);
}
if (activationContinuityArgument) {
  if (
    latest !== activationContinuityArgument[1] ||
    source.includes(marker) ||
    base.replace(/--[^\n]*/gu, '').trim()
  )
    throw Error('Policy activation continuity requires the exact new empty custom migration');
  const migrationSql = `${marker}\n${renderPolicyActivationContinuityMigration(ciglActivationGuardsSql, runtimeGenerationRetryGuardsSql)}`;
  verifyConditionCases(migrationSql);
  await publishNewCiglFunctionMigration(
    directory,
    latest,
    source,
    activationContinuityArgument[1],
    migrationSql,
    { allowRetainedUnjournaled: true },
  );
  process.exit(0);
}
if (retryRefreshArgument) {
  if (latest !== retryRefreshArgument[1] || source.includes(marker))
    throw new Error('Runtime retry refresh requires the exact new custom migration');
  const migrationSql = `${marker}\n${renderRuntimeRetryRefreshMigration(base, runtimeGenerationRetryGuardsSql)}`;
  verifyConditionCases(migrationSql);
  await publishNewCiglFunctionMigration(
    directory,
    latest,
    source,
    retryRefreshArgument[1],
    migrationSql,
    { allowRetainedUnjournaled: '0199_cigl_no_effect_successor_retry.sql' },
  );
  process.exit(0);
}
if (retryHistoryArgument) {
  if (latest !== retryHistoryArgument[1] || source.includes(marker))
    throw new Error('Runtime retry history requires the exact new custom migration');
  const migrationSql = `${marker}\nSET ROLE openpc_control_owner;\n${renderRuntimeRestoredRetryMigration(base, runtimeGenerationRetryGuardsSql)}`;
  verifyConditionCases(migrationSql);
  await publishNewCiglFunctionMigration(
    directory,
    latest,
    source,
    retryHistoryArgument[1],
    migrationSql,
  );
  process.exit(0);
}
if (undeliveredArgument) {
  if (latest !== undeliveredArgument[1] || !base.includes('Custom SQL migration') ||
    source.includes(marker) || base.replace(/--[^\n]*/gu, '').trim())
    throw new Error('Undelivered activation requires the exact empty custom migration');
  const retry = renderRuntimeRestoredRetryMigration(base, runtimeGenerationRetryGuardsSql);
  const migration = `${marker}\nSET ROLE openpc_control_owner;\n${activationWithdrawalSql}\n${undeliveredConfirmationRecoverySql}\n${targetDispositionAdmissionSql}\n${targetDispositionIssuanceSql}\n${retry}\n${targetDispositionOwnerAssertionSql}\n`;
  verifyConditionCases(migration);
  await writeFile(path, migration);
  process.exit(0);
}
if (runtimeDataRestorationArgument) {
  if (
    latest !== runtimeDataRestorationArgument[1] ||
    source.includes(marker) ||
    !base.includes('Custom SQL migration') ||
    base.replace(/--[^\n]*/gu, '').trim()
  )
    throw new Error('Runtime data restoration requires the exact empty custom migration');
  const migration = `${marker}\nSET ROLE openpc_control_owner;\n${targetDispositionRestoreSql}\n${targetDispositionCurrentSourcesSql}\n${targetDispositionReceiptSql}\n${targetDispositionOwnerAssertionSql}\nSELECT openpc.assert_runtime_target_disposition_owner();\n`;
  verifyConditionCases(migration);
  await writeFile(path, migration);
  process.exit(0);
}
if (providerBindingArgument) {
  if (latest !== providerBindingArgument[1] || source.includes(marker))
    throw new Error('Provider binding renewal requires the exact new custom migration');
  await writeFile(path, providerBindingRenewalMigration(base, marker));
  process.exit(0);
}
if (acknowledgementReplayArgument) {
  if (
    latest !== acknowledgementReplayArgument[1] ||
    source.includes(marker) ||
    !base.includes('Custom SQL migration') ||
    base.replace(/--[^\n]*/gu, '').trim()
  )
    throw new Error(
      'Acknowledgement replay projection requires the exact new empty custom migration',
    );
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${targetDispositionReceiptSql}\n${targetDispositionOwnerAssertionSql}\n`,
  );
  process.exit(0);
}
if (ptvAudienceArgument) {
  if (
    latest !== ptvAudienceArgument[1] ||
    source.includes(marker) ||
    !base.includes('Custom SQL migration') ||
    base.replace(/--[^\n]*/gu, '').trim()
  )
    throw new Error('PTV audience projection requires the exact new empty custom migration');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${ptvReceiverGuardsSql}\n${ptvFactProfileGuardsSql}\n${ptvSourceReadGuardsSql}\n${targetDispositionRegistrationSql}\n`,
  );
  process.exit(0);
}
if (ptvFactsArgument) {
  if (latest !== ptvFactsArgument[1] || source.includes(marker))
    throw new Error('PTV delivery projection requires the exact new migration');
  await writeFile(path, ptvFactDeliveryMigration(base, marker));
  process.exit(0);
}
if (ptvProfileArgument) {
  if (latest !== ptvProfileArgument[1] || source.includes(marker))
    throw new Error('PTV profile projection requires the exact new migration');
  if (
    base.trim() !==
    'ALTER TABLE "control"."contract_method_policy" ADD COLUMN "ptv_fact_admission_profile" jsonb;'
  )
    throw new Error('Unexpected PTV profile migration schema');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${base}\n${ptvFactProfileGuardsSql}\n${runtimeInputGuardsSql}\n`,
  );
  process.exit(0);
}
if (ptvActivationArgument) {
  if (latest !== ptvActivationArgument[1] || source.includes(marker))
    throw new Error('PTV activation projection requires the exact new migration');
  if (
    base.trim() !==
    'ALTER TABLE "control"."runtime_configuration_generation" ALTER COLUMN "projection_plan_id" DROP NOT NULL;'
  )
    throw new Error('Unexpected PTV activation migration schema');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${base}\n${runtimeProjectionGuardsSql}\n${ciglActivationGuardsSql}\n${targetDispositionRegistrationSql}\n`,
  );
  process.exit(0);
}
if (ptvProviderFenceArgument) {
  if (
    latest !== ptvProviderFenceArgument[1] ||
    source.includes(marker) ||
    base.trim() !== '-- PTV current provider digest representation correction.'
  )
    throw new Error('PTV provider fence requires the exact new function-only migration');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${targetDispositionRegistrationSql}\n`,
  );
  process.exit(0);
}
if (ptvRefreshArgument) {
  if (latest !== ptvRefreshArgument[1] || source.includes(marker))
    throw new Error('PTV refresh projection requires the exact new migration');
  const statements = base
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    statements.length !== 6 ||
    statements.some(
      (value) =>
        !value.includes('"control"."runtime_data_refresh_observation"') ||
        !/^(CREATE TABLE|ALTER TABLE|CREATE POLICY) /u.test(value),
    )
  )
    throw new Error('Unexpected PTV refresh migration schema');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${base}\n${ptvDataRefreshGuardsSql}\n`,
  );
  process.exit(0);
}
if (ptvReceiverArgument) {
  if (latest !== ptvReceiverArgument[1] || source.includes(marker))
    throw new Error('Receiver projection requires the exact new migration');
  const statements = base
    .split('--> statement-breakpoint')
    .map((value) => value.trim())
    .filter(Boolean);
  if (
    statements.length !== 2 ||
    statements.some(
      (value) =>
        !/^ALTER TABLE "control"\."contract_method_policy" ADD COLUMN "ptv_(?:receiver_rule|recipient_policy)" jsonb;$/u.test(
          value,
        ),
    ) ||
    !base.includes('"ptv_receiver_rule"') ||
    !base.includes('"ptv_recipient_policy"')
  )
    throw new Error('Unexpected receiver migration schema');
  await writeFile(
    path,
    `${marker}\nSET ROLE openpc_control_owner;\n${base}\n${ptvReceiverGuardsSql}`,
  );
  process.exit(0);
}
// Drizzle's new FKs run before the security tail. Restore only the referenced
// columns for DDL; each owning tail revokes the temporary privilege again.
const referenceGrants = [
  /REFERENCES "control"\."operations_installation"\(/u.test(base)
    ? 'GRANT REFERENCES(participant_id,privacy_domain_id,environment_id) ON control.operations_installation TO openpc_control_owner;'
    : '',
  /REFERENCES "control"\."evidence_wrapped_key"\(/u.test(base)
    ? 'GRANT REFERENCES(participant_id,privacy_domain_id,key_id) ON control.evidence_wrapped_key TO openpc_control_owner;'
    : '',
  /REFERENCES "control"\."operations_generation"\(/u.test(base)
    ? 'GRANT REFERENCES(participant_id,privacy_domain_id,environment_id,generation_id) ON control.operations_generation TO openpc_control_owner;'
    : '',
].filter(Boolean);
const referencePrelude = referenceGrants.length
  ? `${preludeBegin}\n${referenceGrants.join('\n')}\n${preludeEnd}\n`
  : '';
const tables = [
  'privacy_explorer_profile',
  'privacy_explorer_execution',
  'privacy_explorer_continuation',
  'privacy_explorer_route_audit',
  'abi_artifact',
  'logical_contract_asset',
  'contract_administration_transfer',
  'contract_runtime_binding',
  'typed_argument_rule_version',
  'argument_rule_named_set_binding',
  'typed_argument_rule',
  'contract_method_policy',
  'provider_profile',
  'provider_probe_observation',
  'indexer_profile',
  'runtime_target',
  'runtime_target_connection',
  'projection_plan',
  'runtime_configuration_generation',
  'configuration_work',
  'runtime_configuration_input',
  'runtime_activation_observation',
  'runtime_route_publication',
  'deployment_address_reservation',
  'deployment_address_claim',
  'deployment_handoff_envelope',
  'deployment_policy',
  'deployment_intent',
  'native_value_authorization',
  'cigl_settings',
  'cigl_method_access_grants',
  'cigl_grant_history',
  'cigl_analysis',
  'cigl_method_profile',
  'cigl_profile_version',
  'cigl_profile_grant_source',
  'cigl_profile_method_source',
  'cigl_profile_dependency_path',
  'cigl_method_grant_dependency_claims',
  'deployment_result',
  'contract_governance_association',
];
const qualified = tables.map((table) => `"control"."${table}"`).join(', ');
const mutable = tables
  .filter(
    (table) =>
      ![
        'runtime_activation_observation',
        'runtime_target_connection',
        'runtime_configuration_input',
        'provider_probe_observation',
        'runtime_route_publication',
        'deployment_address_reservation',
        'deployment_address_claim',
        'deployment_handoff_envelope',
        'deployment_result',
        'native_value_authorization',
        'cigl_settings',
        'cigl_method_access_grants',
        'cigl_grant_history',
        'cigl_analysis',
        'cigl_method_profile',
        'cigl_profile_version',
        'cigl_profile_grant_source',
        'cigl_profile_method_source',
        'cigl_profile_dependency_path',
        'cigl_method_grant_dependency_claims',
        'contract_governance_association',
      ].includes(table),
  )
  .map((table) => `"control"."${table}"`)
  .join(', ');
const readinessSql = await readFile(new URL('./operations/readiness.sql', import.meta.url), 'utf8');
const retryCurrentSql = await readFile(new URL('./operations/provider-retry-current.sql', import.meta.url), 'utf8');
const tail = `${marker}
${preparationGuardsSql}
${contractRegistrationGuardsSql}
${discoveryGuardsSql}
${explorerProfileGuardsSql}
${await readFile(new URL('./privacy-explorer/reader-approval.sql', import.meta.url), 'utf8')}
${explorerCustodyGuardsSql}
${contractAdministrationGuardsSql}
${deploymentRejectionGuardsSql}
${deploymentReservationGuardsSql}
${deploymentHandoffGuardsSql}
${deploymentPolicyGuardsSql}
${deploymentIntentGuardsSql}
${nativeValueGuardsSql}
${ciglSettingsGuardsSql}
${ciglGrantGuardsSql}
${ciglAnalysisGuardsSql}
${ciglProfileGuardsSql}
${ciglDependencyGuardsSql}
${ciglActivationGuardsSql}
${deploymentAssociationGuardsSql}
${runtimeArtifactRetirementGuardsSql}
-- Native callers may observe denial and verify historical source proof only.
-- Physical capture/grants are installed below after the current source,
-- eligibility and signed effect owners have been defined.
GRANT SELECT ON control.runtime_artifact_retirement TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;
GRANT EXECUTE ON FUNCTION openpc.assert_runtime_artifact_retirement_context(),
 openpc.runtime_artifact_digest_retired(text) TO openpc_control_runtime,openpc_control_worker,openpc_control_reader;
GRANT EXECUTE ON FUNCTION openpc.runtime_artifact_retirement_digest(control.runtime_artifact_retirement),
 openpc.runtime_artifact_retirement_after_digest(control.runtime_artifact_retirement),
 openpc.assert_runtime_artifact_retirement_owner(text),
 openpc.assert_runtime_artifact_retirement_committed(control.runtime_artifact_retirement) TO openpc_control_runtime;
${runtimeArtifactUseGuardsSql}
${runtimeArtifactSourceGuardsSql}
${runtimeArtifactMaterializationGuardsSql}
${ptvFactProfileGuardsSql}
${runtimeInputGuardsSql}
${runtimeWorkInputGuardsSql}
${runtimeProjectionGuardsSql}
${runtimeArtifactFenceSql}
${runtimeGenerationRetryGuardsSql}
${runtimeArtifactReferenceGuardsSql}
GRANT EXECUTE ON FUNCTION openpc.observe_runtime_artifact_references(uuid,text) TO openpc_control_runtime;
${moduleControlReferenceWriteFenceSql}
${sourceDispatchGuardsSql}
REVOKE ALL ON ${qualified} FROM PUBLIC;
REVOKE ALL ON ${qualified} FROM "openpc_control_runtime", "openpc_control_worker", "openpc_control_reader";
GRANT SELECT, INSERT, UPDATE ON ${mutable} TO "openpc_control_runtime";
GRANT SELECT ON "control"."runtime_activation_observation" TO "openpc_control_runtime";
GRANT SELECT ON "control"."runtime_target_connection" TO "openpc_control_runtime";
GRANT SELECT ON "control"."provider_probe_observation" TO "openpc_control_runtime";
GRANT SELECT ON "control"."runtime_route_publication" TO "openpc_control_runtime";
GRANT SELECT ON "control"."deployment_address_reservation" TO "openpc_control_runtime";
GRANT SELECT, INSERT ON "control"."native_value_authorization" TO "openpc_control_runtime";
GRANT SELECT, INSERT ON "control"."cigl_settings" TO "openpc_control_runtime";
GRANT SELECT, INSERT, UPDATE ON "control"."cigl_method_access_grants" TO "openpc_control_runtime";
GRANT SELECT, INSERT ON "control"."cigl_grant_history" TO "openpc_control_runtime";
GRANT SELECT, INSERT, UPDATE ON "control"."cigl_analysis" TO "openpc_control_runtime";
GRANT SELECT, INSERT, UPDATE ON "control"."cigl_method_profile" TO "openpc_control_runtime";
GRANT SELECT, INSERT ON "control"."cigl_profile_version" TO "openpc_control_runtime";
GRANT SELECT ON "control"."cigl_profile_grant_source", "control"."cigl_profile_method_source" TO "openpc_control_runtime";
GRANT UPDATE ON "control"."cigl_profile_version" TO "openpc_control_worker";
GRANT INSERT ON "control"."cigl_profile_grant_source", "control"."cigl_profile_method_source" TO "openpc_control_worker";
GRANT SELECT ON "control"."cigl_profile_dependency_path" TO "openpc_control_runtime";
GRANT INSERT ON "control"."cigl_profile_dependency_path" TO "openpc_control_worker";
GRANT SELECT, INSERT, UPDATE ON "control"."cigl_method_grant_dependency_claims" TO "openpc_control_runtime";
GRANT SELECT ON "control"."deployment_result", "control"."contract_governance_association" TO "openpc_control_runtime";
GRANT SELECT ON "control"."runtime_configuration_input" TO "openpc_control_runtime";
GRANT INSERT ON "control"."runtime_configuration_input" TO "openpc_control_worker";
GRANT UPDATE (selected) ON "control"."runtime_configuration_input" TO "openpc_control_worker";
GRANT SELECT ON ${qualified} TO "openpc_control_worker";
GRANT UPDATE ON ${mutable} TO "openpc_control_worker";
GRANT INSERT ON "control"."runtime_activation_observation" TO "openpc_control_worker";
GRANT INSERT, UPDATE ON "control"."runtime_target_connection" TO "openpc_control_worker";
GRANT INSERT ON "control"."runtime_route_publication" TO "openpc_control_worker";
GRANT INSERT, UPDATE ON "control"."provider_probe_observation" TO "openpc_control_worker";
GRANT INSERT, UPDATE ON "control"."deployment_address_reservation" TO "openpc_control_worker";
GRANT INSERT ON "control"."deployment_result" TO "openpc_control_worker";
GRANT SELECT ON ${tables
  .filter((table) => table !== 'deployment_handoff_envelope')
  .map((table) => `"control"."${table}"`)
  .join(', ')} TO "openpc_control_reader";
${runtimeArtifactPayloadGrantsSql}
CREATE OR REPLACE FUNCTION openpc.reject_runtime_activation_observation_mutation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION USING ERRCODE = 'P0001', MESSAGE = 'DATA-6020-IMMUTABLE-ROW', DETAIL = TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME;
END $$;
DROP TRIGGER IF EXISTS runtime_activation_observation_immutable ON "control"."runtime_activation_observation";
CREATE TRIGGER runtime_activation_observation_immutable BEFORE UPDATE OR DELETE ON "control"."runtime_activation_observation"
FOR EACH ROW EXECUTE FUNCTION openpc.reject_runtime_activation_observation_mutation();
DROP TRIGGER IF EXISTS runtime_route_publication_immutable ON "control"."runtime_route_publication";
CREATE TRIGGER runtime_route_publication_immutable BEFORE UPDATE OR DELETE ON "control"."runtime_route_publication"
FOR EACH ROW EXECUTE FUNCTION openpc.reject_runtime_activation_observation_mutation();
CREATE OR REPLACE FUNCTION openpc.guard_provider_probe_observation()
RETURNS trigger LANGUAGE plpgsql VOLATILE SECURITY INVOKER SET search_path = pg_catalog AS $$
BEGIN
  IF TG_OP='DELETE' OR OLD.state<>'RUNNING' OR
    ROW(NEW.observation_id,NEW.participant_id,NEW.privacy_domain_id,NEW.provider_profile_id,
        NEW.source_revision,NEW.input_digest,NEW.configuration_digest,NEW.created_at,
        NEW.renewal_operation_id,NEW.predecessor_observation_id)
    IS DISTINCT FROM
    ROW(OLD.observation_id,OLD.participant_id,OLD.privacy_domain_id,OLD.provider_profile_id,
        OLD.source_revision,OLD.input_digest,OLD.configuration_digest,OLD.created_at,
        OLD.renewal_operation_id,OLD.predecessor_observation_id) THEN
    RAISE EXCEPTION USING ERRCODE='P0001', MESSAGE='DATA-6020-IMMUTABLE-ROW';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS provider_probe_observation_guard ON "control"."provider_probe_observation";
CREATE TRIGGER provider_probe_observation_guard BEFORE UPDATE OR DELETE ON "control"."provider_probe_observation"
FOR EACH ROW EXECUTE FUNCTION openpc.guard_provider_probe_observation();
${projectionRetirementCoreSql}
${evidenceCustodyGuardsSql}
${evidenceExportProducerGuardsSql}
${evidenceExportCompletionGuardsSql}
${evidenceExportPublicationGuardsSql}
${evidenceKmsInstallationGuardsSql}
${evidenceKmsPreparationGuardsSql}
${evidenceKmsReceiptGuardsSql}
${evidencePayloadGuardsSql}
${deploymentLineageGuardsSql}
${deploymentProjectionGuardsSql}
${remoteArchiveGuardsSql}
${evidenceHoldGuardsSql}
${remoteArchiveCustodyGuardsSql}
${factProvenanceGuardsSql}
${factDeliveryGuardsSql}
${candidateArchiveGuardsSql}
${runtimeArtifactArchiveGuardsSql}
${fleetFactGuardsSql}
${factConsumerProfileGuardsSql}
${fleetDeliveryGuardsSql}
${factConsumerFailureGuardsSql}
${notificationReceiptGuardsSql}
${notificationEndpointAdmissionGuardsSql}
${notificationEndpointAdmissionGrantsSql}
${notificationEndpointPersistenceAdmissionSql}
${notificationRoutingInstallationGuardsSql}
${notificationKeyCustodyGuardsSql}
${notificationWorkerInstallationGuardsSql}
${notificationCompletionWorkerRegistrationSql}
${targetDispositionRegistrationSql}
${notificationReceiptSignerGuardsSql}
${notificationOccurrenceGuardsSql}
${notificationOccurrencePublicationGuardsSql}
${retentionPolicyGuardsSql}
${evidenceDeletionGuardsSql}
${protectedProofGuardsSql}
${protectedProofCustodyGuardsSql}
${protectedRemoteArchiveSourceSql}
${protectedRemoteCustodyGuardsSql}
${rawProofDeletionGuardsSql}
${rpcProvenanceGuardsSql}
${projectionDeletionGuardsSql}
${storeRetirementGuardsSql}
${storeRetirementSourceGuardsSql}
${runtimeArtifactDispositionGuardsSql}
${runtimeArtifactRetirementAdmissionSql}
${storeRetirementAdmissionGuardsSql}
${storeRetirementAuthorityGuardsSql}
${storeRetirementDeliveryGuardsSql}
${operationsSourceAuthenticationGuardsSql}
${providerRetryQualificationRolesSql}
${providerRetryQualificationGuardsSql}
${providerRetryProbeSourceSql.trim()}
${qualificationKeyCustodyGuardsSql.trim()}
${qualificationKeyPeerGrantsSql.trim()}
${qualificationDeploymentObservationGuardsSql.trim()}
${readinessSql}
${retryCurrentSql}
${operationsGenerationGuardsSql}
${buildOperationsSecretResolutionGuardsSql()}
ALTER TABLE control.notification_delivery ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.notification_delivery FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.notification_delivery FROM PUBLIC,openpc_control_runtime,openpc_control_worker;
GRANT SELECT,INSERT,UPDATE ON control.notification_delivery TO openpc_control_runtime;
${notificationDeliveryBudgetGuardsSql}
GRANT EXECUTE ON FUNCTION openpc.assert_notification_delivery_budget_owner() TO openpc_control_runtime;
ALTER TABLE control.notification_delivery_preparation ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.notification_delivery_preparation FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.notification_delivery_preparation FROM PUBLIC,openpc_control_runtime,openpc_control_worker;
GRANT SELECT,INSERT ON control.notification_delivery_preparation TO openpc_control_runtime;
${notificationDeliveryPreparationGuardsSql}
GRANT EXECUTE ON FUNCTION openpc.assert_notification_delivery_preparation_owner() TO openpc_control_runtime;
GRANT EXECUTE ON FUNCTION openpc.read_notification_delivery_payload_size(uuid,text) TO openpc_control_runtime;
-- Native admission and protected publication are not installed yet. Register
-- the durable shape and denial guards without granting scheduling DML or
-- activating the prepared outbox family. Every future grant needs its real owner.
${notificationAsyncWorkerGuardsSql}
${['notification_async_work', 'notification_async_work_transition']
  .map(
    (name) => `
ALTER TABLE control.${name} FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.${name} FROM PUBLIC,openpc_control_runtime,openpc_control_worker,openpc_control_reader;`,
  )
  .join('\n')}
GRANT EXECUTE ON FUNCTION openpc.assert_notification_async_worker_owner(),openpc.notification_async_pre_effect_phase(uuid),openpc.notification_async_initial_disposition(uuid,text,numeric) TO openpc_control_runtime;
${[
  'notification_delivery_signing',
  'notification_delivery_start',
  'notification_delivery_attempt',
  'notification_delivery_dispatch_intent',
]
  .map(
    (name) => `
ALTER TABLE control.${name} ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.${name} FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.${name} FROM PUBLIC,openpc_control_runtime,openpc_control_worker;
GRANT SELECT,INSERT ON control.${name} TO openpc_control_runtime;`,
  )
  .join('\n')}
GRANT UPDATE ON control.notification_delivery_signing TO openpc_control_runtime;
${notificationDeliverySigningGuardsSql}
${notificationDeliveryStartAtomicGuardsSql}
${notificationDeliveryDispatchGuardsSql}
GRANT UPDATE ON control.notification_delivery_dispatch_intent TO openpc_control_runtime;
GRANT EXECUTE ON FUNCTION openpc.assert_notification_delivery_dispatch_owner(),openpc.check_notification_delivery_dispatch_current(uuid),openpc.check_notification_delivery_dispatch_intent_original(control.notification_delivery_dispatch_intent) TO openpc_control_runtime;
GRANT EXECUTE ON FUNCTION openpc.assert_notification_delivery_signing_owner(),openpc.check_notification_delivery_signing_original(control.notification_delivery_signing),openpc.check_notification_delivery_signing_current(control.notification_delivery_signing),openpc.assert_notification_delivery_start_atomic_guards(),openpc.assert_notification_delivery_start_atomic_owner(),openpc.check_notification_delivery_start_original(control.notification_delivery_start),openpc.check_notification_delivery_start_projection(control.notification_delivery,control.notification_delivery),openpc.check_notification_delivery_start_complete(uuid) TO openpc_control_runtime;
-- Replace the closed attempt barrier only after every coherent atomic guard is installed.
SELECT openpc.assert_notification_delivery_start_atomic_guards();
DROP TRIGGER IF EXISTS notification_delivery_attempt_closed ON control.notification_delivery_attempt;

${['notification_cancellation_signing', 'notification_delivery_cancellation']
  .map(
    (name) => `
ALTER TABLE control.${name} ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.${name} FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.${name} FROM PUBLIC,openpc_control_runtime,openpc_control_worker,openpc_control_reader;
GRANT SELECT,INSERT ON control.${name} TO openpc_control_runtime;`,
  )
  .join('\n')}
GRANT UPDATE ON control.notification_cancellation_signing TO openpc_control_runtime;
-- The cause's source outbox is historical proof. Final cancellation still needs
-- its own atomic native publication/custody record before this write is released.
REVOKE INSERT ON control.notification_delivery_cancellation FROM openpc_control_runtime;
${notificationDeliveryCancellationGuardsSql}
GRANT EXECUTE ON FUNCTION openpc.assert_notification_delivery_cancellation_owner(),
 openpc.check_notification_delivery_cancellation_original(control.notification_delivery_cancellation),
 openpc.check_notification_delivery_cancellation_projection(control.notification_delivery,control.notification_delivery),
 openpc.check_notification_delivery_cancellation_complete(uuid),
 openpc.check_notification_cancellation_signing_original(control.notification_cancellation_signing),
 openpc.check_notification_cancellation_signing_current(control.notification_cancellation_signing),
 openpc.check_notification_delivery_cancellation_signer(uuid,text) TO openpc_control_runtime;

-- Start closed; only install the final grants after all shared/native guards below.
${[
  'notification_delivery_outcome_signing',
  'notification_delivery_outcome',
  'notification_delivery_observation',
]
  .map(
    (name) => `
ALTER TABLE control.${name} ENABLE ROW LEVEL SECURITY;
ALTER TABLE control.${name} FORCE ROW LEVEL SECURITY;
REVOKE ALL ON control.${name} FROM PUBLIC,openpc_control_runtime,openpc_control_worker,openpc_control_reader;
GRANT SELECT ON control.${name} TO openpc_control_runtime;
DROP TRIGGER IF EXISTS notification_outcome_closed ON control.${name};
CREATE TRIGGER notification_outcome_closed BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON control.${name}
 FOR EACH STATEMENT EXECUTE FUNCTION openpc.deny_notification_delivery_effect();`,
  )
  .join('\n')}
${notificationDeliveryOutcomeObservationGuardsSql}
${notificationDeliveryOutcomeImmutabilityGuardsSql}
${notificationDeliveryOutcomeSigningGuardsSql}
GRANT EXECUTE ON FUNCTION openpc.check_notification_delivery_observation_original(control.notification_delivery_observation),
 openpc.assert_notification_outcome_signing_owner(),
 openpc.check_notification_outcome_signing_original(control.notification_delivery_outcome_signing),
 openpc.check_notification_outcome_signing_current(control.notification_delivery_outcome_signing) TO openpc_control_runtime;
-- Durable signing and final publication have distinct checked owners.
GRANT INSERT,UPDATE ON control.notification_delivery_outcome_signing TO openpc_control_runtime;
DROP TRIGGER IF EXISTS notification_outcome_closed ON control.notification_delivery_outcome_signing;
${workItemLifecycleGuardsSql}
${notificationOutcomePublicationGuardsSql}
${notificationOutcomePublicationSharedSql}
GRANT EXECUTE ON FUNCTION openpc.assert_notification_outcome_publication_owner(),
 openpc.check_notification_outcome_publication_receipt(control.notification_delivery_outcome),
 openpc.check_notification_delivery_completed_event(control.outbox_event),
 openpc.notification_failure_initial_projection(control.notification_delivery_outcome),
 openpc.check_notification_delivery_failure_work(control.work_item),
 openpc.check_notification_outcome_publication_original(uuid),
 openpc.check_notification_delivery_outcome_projection(control.notification_delivery,control.notification_delivery),
 openpc.check_notification_outcome_publication_complete(uuid) TO openpc_control_runtime;
-- Only immutable historical dependencies are readable by the existing custody
-- worker. No current signing, publication, claim or result write grant escapes.
GRANT SELECT ON control.notification_delivery_signing,control.notification_delivery_start,
 control.notification_delivery_attempt,control.notification_delivery_dispatch_intent,
 control.notification_delivery_outcome_signing,control.notification_delivery_outcome,
 control.notification_delivery_observation,control.notification_receipt_signer_installation,
 control.installed_notification_worker TO openpc_control_worker;
GRANT EXECUTE ON FUNCTION openpc.check_notification_outcome_publication_original(uuid),
 openpc.check_notification_outcome_publication_receipt(control.notification_delivery_outcome),
 openpc.check_notification_delivery_completed_event(control.outbox_event),
 openpc.notification_failure_initial_projection(control.notification_delivery_outcome),
 openpc.check_notification_outcome_signing_original(control.notification_delivery_outcome_signing),
 openpc.check_notification_delivery_observation_original(control.notification_delivery_observation),
 openpc.check_notification_delivery_start_original(control.notification_delivery_start),
 openpc.check_notification_delivery_dispatch_intent_original(control.notification_delivery_dispatch_intent),
 openpc.work_item_business_projection(control.work_item) TO openpc_control_worker;
SELECT openpc.assert_notification_outcome_publication_shared_owners();
GRANT INSERT ON control.notification_delivery_outcome,control.notification_delivery_observation TO openpc_control_runtime;
DROP TRIGGER IF EXISTS notification_outcome_closed ON control.notification_delivery_outcome;
DROP TRIGGER IF EXISTS notification_outcome_closed ON control.notification_delivery_observation;
${notificationCompletionDispositionRegistrationSql}

`;
let migrationSql;
if (scopedArgument) {
  migrationSql = `${marker}\n${renderCiglSuccessorFunctions(ciglActivationGuardsSql, runtimeGenerationRetryGuardsSql)}`;
} else
  migrationSql = `${referencePrelude}${base}\n${tail.trimEnd()}\n${ptvReceiverGuardsSql}\n${ptvSourceReadGuardsSql}\n`;
if (transitionArgument)
  migrationSql = `${marker}\n${renderCiglConfigurationTransitionFunctions(ciglActivationGuardsSql)}`;
verifyConditionCases(migrationSql);
if (scopedArgument || transitionArgument)
  await publishNewCiglFunctionMigration(
    directory,
    latest,
    source,
    (scopedArgument ?? transitionArgument)[1],
    migrationSql,
  );
else await writeFile(path, migrationSql, 'utf8');
import { fleetFactGuardsSql } from './fleet-fact-guards.mjs';
