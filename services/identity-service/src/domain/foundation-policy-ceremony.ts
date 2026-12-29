import { createHash, randomBytes } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import { z } from 'zod';
import {
  foundationConfirmationAction,
  foundationConfirmationLifetimeMs,
  foundationOperatorCount,
  foundationPolicyAdministration,
} from '../../../../packages/security-kernel/src/foundation-policy-contract.js';

import { runScopedTransaction } from '../db/scoped-transaction.js';
import { assertFoundationCeremonyActor } from './foundation-policy-actor.js';
import { activateConfirmedFoundationPolicy } from './foundation-policy-activation.js';
import { lockFoundationPolicy } from './foundation-policy-store.js';
import { IdentityKernel, IdentityKernelError, type SessionSnapshot } from './identity-kernel.js';
import { localOperationId } from './local-operation-id.js';
import { verifyLocalWebAuthnAssertion } from './local-webauthn-trust-adapter.js';
import type { InitialPlatformConfig } from './platform-initial-store.js';

export const foundationPolicyCommand = z.discriminatedUnion('command', [
  z.strictObject({ command: z.literal('READ') }),
  z.strictObject({ command: z.literal('CONFIRM_OPTIONS') }),
  z.strictObject({
    command: z.literal('CONFIRM'),
    intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    challenge: z.string().min(32).max(256),
    assertion: z.string().min(1).max(32768),
  }),
]);
type Command = z.infer<typeof foundationPolicyCommand>;
const denied = () => new IdentityKernelError('PC-AUTH-0002');
const hash = (value: string) => createHash('sha256').update(value).digest();

interface CeremonyCredential {
  readonly credential_id: string;
  readonly credential_epoch: string;
  readonly subject: string;
  readonly public_key_digest: Buffer;
  readonly public_key_spki_der: Buffer;
  readonly authenticator_sign_count: string;
}

async function currentCredential(
  client: PoolClient,
  session: SessionSnapshot,
): Promise<CeremonyCredential> {
  const rows = await client.query<CeremonyCredential>(
    `select credential.credential_id,credential.credential_epoch::text,credential.subject,
     credential.public_key_digest,credential.public_key_spki_der,credential.authenticator_sign_count::text
     from control.platform_initial_operator operator join control.credential credential
      on credential.participant_id=operator.participant_id and credential.principal_id=operator.principal_id
      and credential.credential_id=operator.credential_id
     where operator.participant_id=$1 and operator.principal_id=$2 and operator.state='ENROLLED'
      and credential.kind='WEBAUTHN' and credential.state='ACTIVE' and credential.valid_from<=clock_timestamp()
      and (credential.valid_until is null or credential.valid_until>clock_timestamp()) for update of credential`,
    [session.participantId, session.principalId],
  );
  if (rows.rowCount !== 1) throw denied();
  return rows.rows[0]!;
}

/** Only the signed initial operators can confirm the exact pending foundation policy. */
export async function runFoundationPolicyCeremony(
  pool: Pool,
  kernel: IdentityKernel,
  config: InitialPlatformConfig,
  sessionToken: string,
  command: Command,
) {
  const session = await kernel.sessionSnapshot(sessionToken);
  if (session.contextMode !== 'PLATFORM' || session.participantId !== config.participantId)
    throw denied();
  return runScopedTransaction(
    pool,
    {
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      actionIntentId: foundationConfirmationAction,
    },
    localOperationId,
    async (client) => {
      await assertFoundationCeremonyActor(client, config, session);
      const policy = await lockFoundationPolicy(client, config);
      const updateAction = await client.query<{ semantic_digest: Buffer }>(
        'select semantic_digest from control.action_intent where action_intent_id=$1',
        [foundationPolicyAdministration.updateAction],
      );
      if (updateAction.rowCount !== 1) throw denied();
      const intentDigest = `sha256:${policy.digest.toString('hex')}`;
      await client.query('set local role openpc_platform_initial_runtime');
      let progress;
      try {
        progress = await client.query<{ principal_id: string }>(
          `select distinct principal_id from control.foundation_policy_confirmation
           where policy_id=$1 and intent_digest=$2 and created_at>clock_timestamp()-make_interval(secs=>$3::double precision)`,
          [policy.policyId, policy.digest, foundationConfirmationLifetimeMs / 1000],
        );
      } finally {
        await client.query('reset role');
      }
      const state = {
        state: policy.state,
        policyId: policy.policyId,
        revision: policy.policy.revision,
        updateActionDigest: `sha256:${updateAction.rows[0]!.semantic_digest.toString('hex')}`,
        intentDigest,
        factRequirement: policy.policy.factRequirement,
        installationId: policy.policy.installationId,
        installationDigest: policy.policy.installationDigest,
        platformContextId: policy.policy.platformContextId,
        signerKeyId: policy.policy.signerKeyId,
        validFrom: new Date(policy.policy.validFromMs).toISOString(),
        validUntil: new Date(policy.policy.validUntilMs).toISOString(),
        readActions: policy.policy.readActions,
        approvalActions: policy.policy.approvalActions,
        mutations: policy.policy.mutations.map(([operation, action]) => ({ operation, action })),
        confirmations: progress.rows.length,
        confirmed: progress.rows.some((row) => row.principal_id === session.principalId),
      };
      if (command.command === 'READ') return state;
      if (policy.state !== 'PENDING') throw denied();
      const credential = await currentCredential(client, session);
      const rpId = new URL(config.origin).hostname;
      if (command.command === 'CONFIRM_OPTIONS') {
        const challenge = randomBytes(32).toString('base64url');
        await client.query(
          `update control.mfa_challenge set expires_at=clock_timestamp(),row_version=row_version+1
         where participant_id=$1 and principal_id=$2 and session_id=$3 and action_intent_id=$4
          and resource_digest=$5 and consumed_at is null and used_at is null and expires_at>clock_timestamp()`,
          [
            session.participantId,
            session.principalId,
            session.sessionId,
            foundationConfirmationAction,
            policy.digest,
          ],
        );
        await client.query(
          `insert into control.mfa_challenge(participant_id,session_id,principal_id,action_intent_id,resource_digest,challenge_digest,rp_id_hash,expires_at)
         values($1,$2,$3,$4,$5,$6,$7,$8)`,
          [
            session.participantId,
            session.sessionId,
            session.principalId,
            foundationConfirmationAction,
            policy.digest,
            hash(challenge),
            hash(rpId),
            new Date(
              Math.min(policy.policy.validUntilMs, Date.now() + foundationConfirmationLifetimeMs),
            ),
          ],
        );
        return {
          challenge,
          intentDigest,
          rpId,
          credentialIds: [credential.subject],
          userVerification: 'required' as const,
        };
      }
      if (command.intentDigest !== intentDigest) throw denied();
      const challenges = await client.query<{ mfa_challenge_id: string }>(
        `select mfa_challenge_id from control.mfa_challenge where participant_id=$1 and principal_id=$2 and session_id=$3
       and action_intent_id=$4 and resource_digest=$5 and challenge_digest=$6 and rp_id_hash=$7
       and consumed_at is null and used_at is null and expires_at>clock_timestamp() for update`,
        [
          session.participantId,
          session.principalId,
          session.sessionId,
          foundationConfirmationAction,
          policy.digest,
          hash(command.challenge),
          hash(rpId),
        ],
      );
      if (challenges.rowCount !== 1) throw denied();
      const proof = verifyLocalWebAuthnAssertion(
        {
          credentialId: credential.credential_id,
          externalCredentialId: credential.subject,
          publicKeyDigest: credential.public_key_digest,
          publicKeySpkiDer: credential.public_key_spki_der,
        },
        {
          principalId: session.principalId,
          sessionId: session.sessionId,
          actionIntentId: foundationConfirmationAction,
          resourceDigest: intentDigest,
          challenge: command.challenge,
          rpIdHash: `sha256:${hash(rpId).toString('hex')}`,
          allowedOrigin: config.origin,
          assertion: command.assertion,
        },
      );
      if (
        !proof ||
        (BigInt(credential.authenticator_sign_count) > 0n &&
          BigInt(proof.signCount) <= BigInt(credential.authenticator_sign_count))
      )
        throw denied();
      await client.query(
        `update control.credential set authenticator_sign_count=$4,last_used_at=clock_timestamp(),row_version=row_version+1,updated_at=clock_timestamp()
       where participant_id=$1 and principal_id=$2 and credential_id=$3`,
        [session.participantId, session.principalId, credential.credential_id, proof.signCount],
      );
      const challengeId = challenges.rows[0]!.mfa_challenge_id;
      const consumed = await client.query(
        `update control.mfa_challenge set consumed_at=clock_timestamp(),signer_credential_id=$3,signer_credential_epoch=$4,row_version=row_version+1
       where participant_id=$1 and mfa_challenge_id=$2 and consumed_at is null`,
        [session.participantId, challengeId, credential.credential_id, credential.credential_epoch],
      );
      if (consumed.rowCount !== 1) throw denied();
      await client.query('set local role openpc_platform_initial_runtime');
      try {
        await client.query(
          `insert into control.foundation_policy_confirmation(policy_id,installation_id,participant_id,principal_id,credential_id,challenge_id,intent_digest,challenge,assertion)
         values($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
          [
            policy.policyId,
            policy.policy.installationId,
            session.participantId,
            session.principalId,
            credential.credential_id,
            challengeId,
            policy.digest,
            command.challenge,
            command.assertion,
          ],
        );
      } finally {
        await client.query('reset role');
      }
      const active = await activateConfirmedFoundationPolicy(client, config, policy);
      return {
        ...state,
        state: active ? ('ACTIVE' as const) : ('PENDING' as const),
        confirmations: active
          ? foundationOperatorCount
          : Math.min(foundationOperatorCount, state.confirmations + (state.confirmed ? 0 : 1)),
        confirmed: true,
      };
    },
  );
}
