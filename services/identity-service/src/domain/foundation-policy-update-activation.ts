import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { Pool } from 'pg';
import { z } from 'zod';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { verifyFoundationPolicyApproval } from './foundation-policy-approval-verification.js';
import { assertFoundationCeremonyActor } from './foundation-policy-actor.js';
import { lockFoundationPolicyContext } from './foundation-policy-lock.js';
import { createFoundationPolicySignerClient } from './foundation-policy-signer-client.js';
import {
  foundationPolicySigningLifetimeMs,
  signFoundationPolicySigningAuthorization,
} from './foundation-policy-signing-authorization.js';
import { lockFoundationPolicy } from './foundation-policy-store.js';
import { commitFoundationPolicySuccessor } from './foundation-policy-transition.js';
import { verifyFoundationPolicy } from './foundation-policy.js';
import { IdentityKernel, IdentityKernelError } from './identity-kernel.js';
import type { IdentityRuntimeCryptoAdapter } from './identity-runtime-crypto.js';
import { authorizeLocalConfigurationMutation } from './local-configuration-authorization.js';
import { localOperationId } from './local-operation-id.js';
import type { InitialPlatformConfig } from './platform-initial-store.js';

export const foundationPolicyActivationSchema = z.strictObject({
  policyId: z.uuidv7(),
  candidateDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  expectedRevision: z.string().regex(/^[1-9][0-9]*$/u),
  approvalRequestId: z.uuidv7(),
  idempotencyKey: z.string().min(1).max(128),
});

export async function activateFoundationPolicy(
  pool: Pool,
  kernel: IdentityKernel,
  verifier: IdentityRuntimeCryptoAdapter,
  config: InitialPlatformConfig,
  signer: {
    readonly origin: string;
    readonly signingLifetime?: string;
    readonly idempotencyLifetimeMs: number;
  },
  sessionToken: string,
  input: z.infer<typeof foundationPolicyActivationSchema>,
) {
  const denied = () => new IdentityKernelError('PC-AUTH-0002');
  if (!Number.isSafeInteger(signer.idempotencyLifetimeMs) || signer.idempotencyLifetimeMs <= 0)
    throw denied();
  const session = await kernel.sessionSnapshot(sessionToken);
  const scope = {
    participantId: config.participantId,
    privacyDomainId: config.privacyDomainId,
    actionIntentId: foundationPolicyAdministration.updateAction,
  };
  const initial = await runScopedTransaction(pool, scope, localOperationId, async (client) => {
    await assertFoundationCeremonyActor(client, config, session);
    const replay = await client.query<{ result_payload: unknown }>(
      `select receipt.result_payload from control.idempotency_record receipt
       join control.mutation_candidate candidate on candidate.participant_id=receipt.participant_id
        and candidate.privacy_domain_id=receipt.privacy_domain_id and candidate.consumed_operation_id=receipt.operation_id
        and candidate.state='CONSUMED' and candidate.resource_id=$7 and candidate.candidate_digest=$8
       join control.approval_request approval on approval.participant_id=candidate.participant_id
        and approval.privacy_domain_id=candidate.privacy_domain_id and approval.subject_id=candidate.mutation_candidate_id
        and approval.approval_request_id=$9
       where receipt.participant_id=$1 and receipt.privacy_domain_id=$2 and receipt.principal_id=$3
        and receipt.action_intent_id=$4 and receipt.catalog_operation_id=$5 and receipt.idempotency_key=$6
        and receipt.input_digest=$8 and receipt.expected_aggregate_version=$10 and receipt.terminal_state='COMMITTED'
        and receipt.expires_at>clock_timestamp()`,
      [
        config.participantId,
        config.privacyDomainId,
        session.principalId,
        foundationPolicyAdministration.updateAction,
        foundationPolicyAdministration.updateOperation,
        input.idempotencyKey,
        input.policyId,
        Buffer.from(input.candidateDigest.slice(7), 'hex'),
        input.approvalRequestId,
        input.expectedRevision,
      ],
    );
    if (replay.rowCount === 1) {
      const result = z
        .strictObject({
          policyId: z.uuidv7(),
          revision: z.number().int().positive(),
          digest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
        })
        .safeParse(replay.rows[0]!.result_payload);
      if (!result.success) throw denied();
      return { replay: result.data } as const;
    }
    if (replay.rowCount !== 0) throw denied();
    return { current: await lockFoundationPolicy(client, config, false) } as const;
  });
  if ('replay' in initial) return initial.replay;
  if (
    initial.current.state !== 'ACTIVE' ||
    initial.current.policyId !== input.policyId ||
    String(initial.current.policy.revision) !== input.expectedRevision
  )
    throw denied();
  const proof = await authorizeLocalConfigurationMutation(
    pool,
    kernel,
    {
      sessionToken,
      privacyDomainId: config.privacyDomainId,
      actionIntentId: foundationPolicyAdministration.updateAction,
      catalogOperationId: foundationPolicyAdministration.updateOperation,
      resourceId: input.policyId,
      candidateDigest: input.candidateDigest,
      expectedRevision: input.expectedRevision,
      idempotencyKey: input.idempotencyKey,
    },
    verifier,
  );
  if (proof.evidenceKind !== 'USER_WEBAUTHN' || proof.principalId !== session.principalId)
    throw denied();
  return runScopedTransaction(pool, scope, localOperationId, async (client, operationId) => {
    await lockFoundationPolicyContext(
      client,
      initial.current.policy.platformContextId,
      'EXCLUSIVE',
    );
    const current = await lockFoundationPolicy(client, config, false);
    if (
      current.state !== 'ACTIVE' ||
      current.policyId !== input.policyId ||
      !current.digest.equals(initial.current.digest)
    )
      throw denied();
    const verifyInput = {
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      operationId,
      sessionId: session.sessionId,
      approvalRequestId: input.approvalRequestId,
      candidateDigest: input.candidateDigest,
      idempotencyKey: input.idempotencyKey,
      current,
      proof,
    };
    const approval = await verifyFoundationPolicyApproval(client, verifier, verifyInput);
    const secrets = '/run/secrets';
    const [
      authorizationPrivate,
      authorizationPublic,
      certificate,
      clientPrivate,
      trustCa,
      policyPublic,
    ] = await Promise.all([
      readFile(join(secrets, 'foundation_policy_authorization_private_key')),
      readFile(join(secrets, 'foundation_policy_authorization_public_key')),
      readFile(join(secrets, 'foundation_policy_client_cert')),
      readFile(join(secrets, 'foundation_policy_client_key')),
      readFile(join(secrets, 'business_provider_ca')),
      readFile(join(dirname(config.trustKeyFile), 'platform_control_policy_public_key')),
    ]);
    const authorization = {
      installationId: approval.candidate.installationId,
      policyId: current.policyId,
      predecessorDigest: `sha256:${current.digest.toString('hex')}`,
      candidateDigest: input.candidateDigest,
      approvalRequestId: input.approvalRequestId,
      makerPrincipalId: approval.maker.principalId,
      checkerPrincipalId: approval.checker.principalId,
      expiresAtMs: Date.now() + foundationPolicySigningLifetimeMs(signer.signingLifetime),
    };
    const signingClient = createFoundationPolicySignerClient({
      origin: signer.origin,
      certificate,
      privateKey: clientPrivate,
      trustCa,
    });
    let signature: Buffer;
    try {
      const ticket = signFoundationPolicySigningAuthorization(
        authorization,
        authorizationPrivate,
        authorizationPublic,
      );
      signature = await signingClient.sign(approval.candidate, authorization, ticket);
    } finally {
      signingClient.close();
      authorizationPrivate.fill(0);
      clientPrivate.fill(0);
    }
    if (!verifyFoundationPolicy(approval.candidate, policyPublic, signature)) throw denied();
    const finalApproval = await verifyFoundationPolicyApproval(client, verifier, verifyInput);
    return commitFoundationPolicySuccessor(client, {
      operationId,
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      approvalRequestId: input.approvalRequestId,
      candidateDigest: input.candidateDigest,
      current,
      candidate: finalApproval.candidate,
      signature,
      approval: finalApproval,
      proof,
      idempotencyExpiresAt: new Date(Date.now() + signer.idempotencyLifetimeMs),
    });
  });
}
