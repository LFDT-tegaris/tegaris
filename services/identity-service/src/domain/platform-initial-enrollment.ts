import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type { Pool } from 'pg';
import { z } from 'zod';

import { runScopedTransaction } from '../db/scoped-transaction.js';
import { IdentityKernelError } from './identity-errors.js';
import { localOperationId } from './local-operation-id.js';
import {
  completeInitialConfirmation,
  initialConfirmationOptions,
  readInitialConfirmation,
} from './platform-initial-confirmation.js';
import {
  lockInitialPlatformOperator,
  readInitialPlatformKey,
  type InitialPlatformConfig,
} from './platform-initial-store.js';
import type { WebAuthnRegistrationAdapter } from './webauthn-registration.js';

export const initialPlatformCommand = z.discriminatedUnion('command', [
  z.strictObject({ command: z.literal('READ') }),
  z.strictObject({ command: z.literal('ENROLL_OPTIONS') }),
  z.strictObject({
    command: z.literal('ENROLL_COMPLETE'),
    enrollmentId: z.uuidv7(),
    response: z.unknown(),
  }),
  z.strictObject({ command: z.literal('CONFIRM_OPTIONS') }),
  z.strictObject({
    command: z.literal('CONFIRM'),
    intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
    challenge: z.string().min(32).max(256),
    assertion: z.string().min(1).max(32768),
  }),
]);
export type InitialPlatformCommand = z.infer<typeof initialPlatformCommand>;

const hash = (value: string | Buffer) => createHash('sha256').update(value).digest();
const denied = () => new IdentityKernelError('PC-AUTH-0002');

/** The ceremony token never authorizes an ordinary Tegaris session or mutation. */
export async function runInitialPlatformEnrollment(
  pool: Pool,
  config: InitialPlatformConfig,
  token: string,
  command: InitialPlatformCommand,
  registration: WebAuthnRegistrationAdapter,
) {
  const parts = token.split('.');
  if (
    parts.length !== 3 ||
    parts[0] !== config.participantId ||
    !z.uuidv7().safeParse(parts[1]).success ||
    !/^[A-Za-z0-9_-]{43}$/u.test(parts[2]!)
  )
    throw denied();
  const sessionId = parts[1]!;
  const trustKey = await readInitialPlatformKey(config.trustKeyFile);
  if (!trustKey) throw denied();
  return runScopedTransaction(
    pool,
    {
      participantId: config.participantId,
      privacyDomainId: config.privacyDomainId,
      actionIntentId: 'ACT-IDENTITY_UPDATE_STEP_UP-V1',
    },
    localOperationId,
    async (client) => {
      const sessions = await client.query<{ principal_id: string; opaque_token_digest: Buffer }>(
        `select session.principal_id,session.opaque_token_digest from control.session session
         join control.principal principal on principal.participant_id=session.participant_id and principal.principal_id=session.principal_id
         where session.participant_id=$1 and session.session_id=$2 and session.context_mode='PLATFORM' and session.state='ACTIVE'
           and session.idle_expires_at>clock_timestamp() and session.absolute_expires_at>clock_timestamp()
           and principal.state='PROVISIONED' and principal.kind='PLATFORM_OPERATOR'`,
        [config.participantId, sessionId],
      );
      const session = sessions.rows[0];
      if (
        !session ||
        !session.opaque_token_digest.equals(hash(`${config.participantId}.${sessionId}`))
      )
        throw denied();
      const selected = await lockInitialPlatformOperator(client, config, trustKey, {
        principalId: session.principal_id,
      });
      const actor = selected?.operator;
      const custodyDigest = hash(parts[2]!);
      if (
        !selected ||
        !actor ||
        actor.session_id !== sessionId ||
        !actor.session_custody_digest ||
        actor.session_custody_digest.length !== custodyDigest.length ||
        !timingSafeEqual(actor.session_custody_digest, custodyDigest) ||
        !['PROVED', 'ENROLLED'].includes(actor.state)
      )
        throw denied();
      const name = selected.trust.operators.find(
        (value) => value.principalId === actor.principal_id,
      )!.displayName;
      const confirmation = { config, trust: selected.trust, operator: actor, sessionId };
      if (command.command === 'READ')
        return actor.state === 'ENROLLED'
          ? {
              state: actor.state,
              displayName: name,
              ...(await readInitialConfirmation(client, confirmation)),
            }
          : { state: actor.state, displayName: name };
      if (command.command === 'CONFIRM_OPTIONS')
        return initialConfirmationOptions(client, confirmation);
      if (command.command === 'CONFIRM')
        return {
          state: actor.state,
          displayName: name,
          ...(await completeInitialConfirmation(client, confirmation, command)),
        };
      const existing = await client.query<{ credential_id: string }>(
        `select credential_id from control.credential where participant_id=$1 and principal_id=$2 and kind='WEBAUTHN' and state='ACTIVE' for update`,
        [config.participantId, actor.principal_id],
      );
      if (
        actor.state === 'PROVED'
          ? existing.rowCount !== 0
          : existing.rowCount !== 1 || existing.rows[0]?.credential_id !== actor.credential_id
      )
        throw denied();
      const rpId = new URL(config.origin).hostname;
      if (command.command === 'ENROLL_OPTIONS') {
        const enrollmentId = localOperationId();
        const challenge = randomBytes(32).toString('base64url');
        await client.query(
          `update control.webauthn_enrollment set expires_at=clock_timestamp(),row_version=row_version+1
           where participant_id=$1 and principal_id=$2 and session_id=$3 and consumed_at is null and expires_at>clock_timestamp()`,
          [config.participantId, actor.principal_id, sessionId],
        );
        await client.query(
          `insert into control.webauthn_enrollment(enrollment_id,participant_id,principal_id,session_id,challenge_digest,rp_id,origin,expires_at,replaced_credential_id)
           values($1,$2,$3,$4,$5,$6,$7,least($8,clock_timestamp()+interval '5 minutes'),$9)`,
          [
            enrollmentId,
            config.participantId,
            actor.principal_id,
            sessionId,
            hash(challenge),
            rpId,
            config.origin,
            new Date(selected.trust.expiresAtMs),
            actor.credential_id,
          ],
        );
        return {
          enrollmentId,
          publicKey: await registration.options({
            challenge,
            rpId,
            principalId: actor.principal_id,
            displayLabel: name,
            excludedCredentialIds: [],
          }),
        };
      }
      const rows = await client.query<{
        challenge_digest: Buffer;
        origin: string;
        rp_id: string;
        replaced_credential_id: string | null;
      }>(
        `select challenge_digest,origin,rp_id,replaced_credential_id from control.webauthn_enrollment
         where participant_id=$1 and principal_id=$2 and session_id=$3 and enrollment_id=$4
           and consumed_at is null and expires_at>clock_timestamp() for update`,
        [config.participantId, actor.principal_id, sessionId, command.enrollmentId],
      );
      const enrollment = rows.rows[0];
      if (
        !enrollment ||
        enrollment.origin !== config.origin ||
        enrollment.rp_id !== rpId ||
        enrollment.replaced_credential_id !== actor.credential_id
      )
        throw denied();
      const verified = await registration.verify({
        response: command.response,
        expectedChallengeDigest: enrollment.challenge_digest,
        expectedOrigin: config.origin,
        expectedRpId: rpId,
      });
      if (!verified || !hash(verified.publicKeySpkiDer).equals(verified.publicKeyDigest))
        throw denied();
      const duplicate = await client.query(
        `select 1 from control.credential where participant_id=$1 and kind='WEBAUTHN'
         and (subject=$2 or public_key_digest=$3) limit 1`,
        [config.participantId, verified.externalCredentialId, verified.publicKeyDigest],
      );
      if (duplicate.rowCount !== 0) throw denied();
      if (actor.credential_id) {
        const revoked = await client.query(
          `update control.credential set state='REVOKED',credential_epoch=credential_epoch+1,row_version=row_version+1,updated_at=clock_timestamp()
           where participant_id=$1 and principal_id=$2 and credential_id=$3 and kind='WEBAUTHN' and state='ACTIVE'`,
          [config.participantId, actor.principal_id, actor.credential_id],
        );
        if (revoked.rowCount !== 1) throw denied();
      }
      const credentialId = localOperationId();
      await client.query(
        `insert into control.credential(credential_id,participant_id,principal_id,kind,issuer,subject,audience,public_key_digest,public_key_spki_der,authenticator_sign_count,state,credential_epoch,valid_from)
         values($1,$2,$3,'WEBAUTHN',$4,$5,$6,$7,$8,$9,'ACTIVE',1,clock_timestamp())`,
        [
          credentialId,
          config.participantId,
          actor.principal_id,
          `webauthn://${rpId}`,
          verified.externalCredentialId,
          config.origin,
          verified.publicKeyDigest,
          verified.publicKeySpkiDer,
          verified.signCount,
        ],
      );
      const consumed = await client.query(
        `update control.webauthn_enrollment set consumed_at=clock_timestamp(),credential_id=$3,attestation_digest=$4,row_version=row_version+1
         where participant_id=$1 and enrollment_id=$2 and consumed_at is null`,
        [config.participantId, command.enrollmentId, credentialId, verified.attestationDigest],
      );
      if (consumed.rowCount !== 1) throw denied();
      await client.query('set local role openpc_platform_initial_runtime');
      const updated = await client.query(
        `update control.platform_initial_operator set state='ENROLLED',credential_id=$3,enrolled_at=clock_timestamp()
         where installation_id=$1 and principal_id=$2 and state in ('PROVED','ENROLLED')`,
        [selected.trust.installationId, actor.principal_id, credentialId],
      );
      await client.query('reset role');
      if (updated.rowCount !== 1) throw denied();
      return { state: 'ENROLLED' as const, displayName: name };
    },
  );
}
