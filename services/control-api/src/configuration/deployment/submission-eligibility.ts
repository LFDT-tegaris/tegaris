import type { PoolClient } from 'pg';
import { z } from 'zod';
import { readWorkloadPolicyPrediction } from '../../../../identity-service/src/domain/workload-policy-prediction.js';
import { readDeploymentSimulationContext } from '../../../../module-registry/src/db/deployment-simulation-context.js';
import { loadPolicyDeploymentInputs } from '../../../../module-registry/src/db/deployment-policy-inputs.js';
import { loadPolicyIndexerInputs } from '../../../../module-registry/src/db/indexer-policy-inputs.js';
import {
  assertPolicyModuleBindings,
  loadPolicyContractInputs,
} from '../../../../module-registry/src/db/policy-inputs.js';
import { validatePolicySemantics } from '../../../../module-registry/src/domain/policy-semantics.js';
import { configurationCoreCommand } from '../core-command.js';
import { canonicalJson, sha256 } from '../digest.js';
import { ConfigurationRepositoryError, type MutationContext } from '../persistence/types.js';

const predictionResult = z.strictObject({
  identity: z.literal('PC-DEPLOYMENT-ELIGIBILITY-1'),
  authority: z.literal('NONE'),
  outcome: z.enum(['ELIGIBLE', 'EXPLICIT_RPC_DENY', 'INELIGIBLE']),
});

/** Deny-only preparation gate, after management authorization and before new
 * submission custody/consumption. The Participant UPDATE fence is declared by
 * the caller before child locks and remains held through commit. Native mTLS,
 * Identity, facts, CIGL and dispatch enforcement remain independently required.
 */
export async function assertCurrentDeploymentEligibility(
  client: PoolClient,
  context: MutationContext,
  input: {
    readonly intentId: string;
    readonly signedTransaction: string;
    readonly publicationBytes: Buffer;
  },
): Promise<void> {
  const authority = context.authorization;
  const selected = await client.query<{
    workloadId: string;
    principalId: string;
    targetId: string;
    policyId: string;
    semanticCbor: Buffer;
    semanticDigest: Buffer;
    dependencyClosureDigest: Buffer;
    nowMs: string;
  }>(
    `select intent.execution_workload_id as "workloadId",intent.execution_principal_id::text as "principalId",
       intent.runtime_target_id::text as "targetId",intent.deployment_policy_id::text as "policyId",
       version.semantic_cbor as "semanticCbor",version.semantic_digest as "semanticDigest",
       generation.dependency_closure_digest as "dependencyClosureDigest",
       floor(extract(epoch from clock_timestamp())*1000)::text as "nowMs"
     from control.deployment_intent intent
     join control.runtime_target target on target.runtime_target_id=intent.runtime_target_id
       and target.participant_id=intent.participant_id and target.privacy_domain_id=intent.privacy_domain_id
       and target.state='ACTIVE_MATCHED' and target.desired_generation_digest=target.active_generation_digest
     join control.policy_generation generation on generation.participant_id=target.participant_id
       and generation.privacy_domain_id=target.privacy_domain_id and generation.active
       and 'sha256:'||encode(generation.generation_digest,'hex')=target.policy_generation_digest
     join control.policy_version version on version.policy_version_id=generation.policy_version_id
       and version.participant_id=target.participant_id and version.privacy_domain_id=target.privacy_domain_id
     where intent.deployment_intent_id=$3 and intent.participant_id=$1 and intent.privacy_domain_id=$2
       and intent.actor_principal_id=$4 and intent.execution_workload_id is not null
       and intent.expires_at>clock_timestamp()
     for share of intent,target,generation`,
    [authority.participantId, authority.privacyDomainId, input.intentId, authority.principalId],
  );
  const row = selected.rows[0];
  if (selected.rowCount !== 1 || !row) throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const decoded = validatePolicySemantics(Array.from(row.semanticCbor), 'DECODE_SEMANTICS');
  if (
    !decoded.digest.equals(row.semanticDigest) ||
    decoded.document.participantId !== authority.participantId ||
    decoded.document.privacyDomainId !== authority.privacyDomainId
  )
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const document = decoded.document;
  await assertPolicyModuleBindings(client, document, row.dependencyClosureDigest, true);
  const deployments = await loadPolicyDeploymentInputs(client, document);
  const publication = deployments.find((value) => value.deploymentPolicyId === row.policyId);
  if (
    !publication ||
    canonicalJson(publication) !==
      canonicalJson(JSON.parse(input.publicationBytes.toString('utf8')))
  )
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const nowMs = Number(row.nowMs);
  const prediction = await readWorkloadPolicyPrediction(
    client,
    authority.participantId,
    authority.privacyDomainId,
    row.workloadId,
    nowMs,
  );
  if (prediction.principalId !== row.principalId)
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const deploymentContext = await readDeploymentSimulationContext(
    client,
    authority.participantId,
    authority.privacyDomainId,
    `urn:openpc:resource:${row.targetId}`,
  );
  const result = predictionResult.parse(
    configurationCoreCommand('PREDICT_DEPLOYMENT_ELIGIBILITY', {
      document,
      deployments,
      admitted: await loadPolicyContractInputs(client, document),
      indexerInputs: await loadPolicyIndexerInputs(client, document),
      actor: {
        participantId: authority.participantId,
        privacyDomainId: authority.privacyDomainId,
        principalId: authority.principalId,
        workloadId: row.workloadId,
        assignmentId: authority.assignmentId,
        roles: [],
        authorityDigest: sha256({
          assignment: authority.assignmentId,
          epoch: authority.assignmentEpoch,
        }).slice('sha256:'.length),
      },
      request: {
        deploymentPolicyId: row.policyId,
        workloadId: row.workloadId,
        runtimeTargetId: `urn:openpc:resource:${row.targetId}`,
        method: 'eth_sendRawTransaction',
        signedTransaction: input.signedTransaction,
      },
      facts: [],
      evaluatedAtMs: nowMs,
      workloadPrediction: prediction.input,
      deploymentContext,
    }),
  );
  if (result.outcome !== 'ELIGIBLE') {
    process.stderr.write(
      JSON.stringify({
        event: 'deployment_submission_preflight_denied',
        stage: 'CONTROL_BEFORE_CUSTODY',
        intentId: input.intentId,
        reason: result.outcome,
      }) + '\n',
    );
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  }
  const currentMs = (
    await client.query<{ nowMs: string }>(
      `select floor(extract(epoch from clock_timestamp())*1000)::text as "nowMs"`,
    )
  ).rows[0]?.nowMs;
  if (
    currentMs === undefined ||
    BigInt(currentMs) < BigInt(row.nowMs) ||
    BigInt(currentMs) * 1_000_000n >= BigInt(prediction.input.credentialValidUntilNs) ||
    (prediction.nextTransitionNs !== undefined &&
      BigInt(currentMs) * 1_000_000n >= prediction.nextTransitionNs)
  )
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
  const currentContext = await readDeploymentSimulationContext(
    client,
    authority.participantId,
    authority.privacyDomainId,
    `urn:openpc:resource:${row.targetId}`,
  );
  if (currentContext.sourceDigest !== deploymentContext.sourceDigest)
    throw new ConfigurationRepositoryError('PC-AUTH-0005');
}
