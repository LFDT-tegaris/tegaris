import { createHash, randomBytes } from 'node:crypto';
import type { PoolClient } from 'pg';

import { IdentityKernelError } from './identity-errors.js';
import { verifyLocalWebAuthnAssertion } from './local-webauthn-trust-adapter.js';
import { readInitialProvisioningPolicy } from './platform-provisioning-policy.js';
import { type InitialPlatformTrust } from './platform-initial-trust.js';
import { lockFoundationPolicy } from './foundation-policy-store.js';
import type {
  InitialPlatformConfig,
  InitialPlatformOperatorRow,
} from './platform-initial-store.js';

const action = 'ACT-IDENTITY_UPDATE_STEP_UP-V1';
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest();
const denied = () => new IdentityKernelError('PC-AUTH-0002');
const bytes = (value: string) => Buffer.from(value.slice(7), 'hex');

interface ConfirmationContext {
  readonly config: InitialPlatformConfig;
  readonly trust: InitialPlatformTrust;
  readonly operator: InitialPlatformOperatorRow;
  readonly sessionId: string;
}

export async function initialConfirmationIntent(
  client: PoolClient,
  value: Pick<ConfirmationContext, 'config' | 'trust'>,
) {
  const provisioning = await readInitialProvisioningPolicy(value.config.trustKeyFile, value.trust);
  if (!provisioning) throw denied();
  const policy = await lockFoundationPolicy(client, value.config, false);
  if (
    policy.policy.installationId !== value.trust.installationId ||
    policy.policy.provisioningPolicyDigest !== provisioning.digest
  )
    throw denied();
  const digest = `sha256:${policy.digest.toString('hex')}`;
  return { digest, provisioning, foundationPolicy: policy.policy };
}

/** Reverify the stored assertions before installation can grant either operator access. */
export async function verifyInitialConfirmations(
  client: PoolClient,
  config: InitialPlatformConfig,
  trust: InitialPlatformTrust,
) {
  const current = await initialConfirmationIntent(client, { config, trust });
  await client.query('set local role openpc_platform_initial_runtime');
  const confirmations = await client.query<{
    principal_id: string;
    credential_id: string;
    challenge_id: string;
    session_id: string;
    credential_epoch: string;
    challenge: string;
    assertion: string;
  }>(
    `select distinct on (o.principal_id) o.principal_id,o.credential_id,c.challenge_id,
      m.session_id,m.signer_credential_epoch::text credential_epoch,c.challenge,c.assertion
     from control.platform_initial_operator o
     join control.platform_initial_confirmation c on c.installation_id=o.installation_id
       and c.participant_id=o.participant_id and c.principal_id=o.principal_id and c.credential_id=o.credential_id
     join control.mfa_challenge m on m.mfa_challenge_id=c.challenge_id and m.participant_id=o.participant_id
       and m.principal_id=o.principal_id and m.signer_credential_id=o.credential_id
       and m.resource_digest=c.intent_digest and m.challenge_digest=sha256(convert_to(c.challenge,'UTF8'))
       and m.action_intent_id=$4 and m.rp_id_hash=$5 and m.consumed_at is not null and m.consumed_at<=m.expires_at
     where o.installation_id=$1 and o.participant_id=$2 and o.state='ENROLLED' and c.intent_digest=$3
     order by o.principal_id,c.created_at desc,c.confirmation_id desc`,
    [
      trust.installationId,
      config.participantId,
      bytes(current.digest),
      action,
      hash(new URL(config.origin).hostname),
    ],
  );
  await client.query('reset role');
  if (
    confirmations.rowCount !== 2 ||
    trust.operators.some(
      (operator) => !confirmations.rows.some((row) => row.principal_id === operator.principalId),
    ) ||
    new Set(confirmations.rows.map((row) => row.credential_id)).size !== 2
  )
    throw denied();
  const publicKeyDigests = new Set<string>();
  for (const row of confirmations.rows) {
    const credentials = await client.query<{
      subject: string;
      public_key_digest: Buffer;
      public_key_spki_der: Buffer;
      authenticator_sign_count: string;
    }>(
      `select subject,public_key_digest,public_key_spki_der,authenticator_sign_count::text
       from control.credential where participant_id=$1 and principal_id=$2 and credential_id=$3
        and credential_epoch=$4 and kind='WEBAUTHN' and state='ACTIVE' and valid_from<=clock_timestamp()
        and (valid_until is null or valid_until>clock_timestamp()) for share`,
      [config.participantId, row.principal_id, row.credential_id, row.credential_epoch],
    );
    if (credentials.rowCount !== 1) throw denied();
    const signer = credentials.rows[0]!;
    const rpIdHash = `sha256:${hash(new URL(config.origin).hostname).toString('hex')}`;
    const proof = verifyLocalWebAuthnAssertion(
      {
        credentialId: row.credential_id,
        externalCredentialId: signer.subject,
        publicKeyDigest: signer.public_key_digest,
        publicKeySpkiDer: signer.public_key_spki_der,
      },
      {
        principalId: row.principal_id,
        sessionId: row.session_id,
        actionIntentId: action,
        resourceDigest: current.digest,
        challenge: row.challenge,
        rpIdHash,
        allowedOrigin: config.origin,
        assertion: row.assertion,
      },
    );
    if (!proof || BigInt(proof.signCount) > BigInt(signer.authenticator_sign_count)) throw denied();
    publicKeyDigests.add(signer.public_key_digest.toString('hex'));
  }
  if (publicKeyDigests.size !== 2) throw denied();
  return {
    intentDigest: current.digest,
    provisioning: current.provisioning,
    confirmations: confirmations.rows,
  };
}

async function credential(client: PoolClient, value: ConfirmationContext) {
  const result = await client.query<{
    credential_id: string;
    credential_epoch: string;
    subject: string;
    public_key_digest: Buffer;
    public_key_spki_der: Buffer;
    authenticator_sign_count: string;
  }>(
    `select credential_id,credential_epoch::text,subject,public_key_digest,public_key_spki_der,authenticator_sign_count::text
     from control.credential where participant_id=$1 and principal_id=$2 and credential_id=$3
       and kind='WEBAUTHN' and state='ACTIVE' and valid_from<=clock_timestamp()
       and (valid_until is null or valid_until>clock_timestamp()) for update`,
    [value.config.participantId, value.operator.principal_id, value.operator.credential_id],
  );
  if (result.rowCount !== 1) throw denied();
  return result.rows[0]!;
}

export async function readInitialConfirmation(client: PoolClient, value: ConfirmationContext) {
  const current = await initialConfirmationIntent(client, value);
  await client.query('set local role openpc_platform_initial_runtime');
  const result = await client.query(
    `select 1 from control.platform_initial_confirmation
     where installation_id=$1 and participant_id=$2 and principal_id=$3 and credential_id=$4 and intent_digest=$5 limit 1`,
    [
      value.trust.installationId,
      value.config.participantId,
      value.operator.principal_id,
      value.operator.credential_id,
      bytes(current.digest),
    ],
  );
  await client.query('reset role');
  return {
    confirmed: result.rowCount !== 0,
    intentDigest: current.digest,
    operators: value.trust.operators.map((actor) => actor.displayName),
    platformAuthorityModel: value.trust.platformAuthorityModel,
    participantAdministrationModel: current.provisioning.policy.administrationModel,
    platformActionIntentIds: value.trust.actionIntentIds,
    actionIntentIds: current.provisioning.policy.actionIntentIds,
    foundationMutations: current.foundationPolicy.mutations.map(([operation, action]) => ({
      operation,
      action,
    })),
    foundationReadActions: current.foundationPolicy.readActions,
    foundationApprovalActions: current.foundationPolicy.approvalActions,
    foundationSignerKeyId: current.foundationPolicy.signerKeyId,
    foundationValidFrom: new Date(current.foundationPolicy.validFromMs).toISOString(),
    foundationValidUntil: new Date(current.foundationPolicy.validUntilMs).toISOString(),
    authorityValidUntil: new Date(current.provisioning.policy.authorityValidUntilMs).toISOString(),
  };
}

export async function initialConfirmationOptions(client: PoolClient, value: ConfirmationContext) {
  if (value.operator.state !== 'ENROLLED') throw denied();
  const current = await initialConfirmationIntent(client, value);
  const signer = await credential(client, value);
  const rpId = new URL(value.config.origin).hostname;
  const challenge = randomBytes(32).toString('base64url');
  await client.query(
    `update control.mfa_challenge set expires_at=clock_timestamp(),row_version=row_version+1
     where participant_id=$1 and principal_id=$2 and session_id=$3 and action_intent_id=$4
       and resource_digest=$5 and consumed_at is null and used_at is null and expires_at>clock_timestamp()`,
    [
      value.config.participantId,
      value.operator.principal_id,
      value.sessionId,
      action,
      bytes(current.digest),
    ],
  );
  await client.query(
    `insert into control.mfa_challenge(participant_id,session_id,principal_id,action_intent_id,resource_digest,challenge_digest,rp_id_hash,expires_at)
     values($1,$2,$3,$4,$5,$6,$7,least($8,clock_timestamp()+interval '5 minutes'))`,
    [
      value.config.participantId,
      value.sessionId,
      value.operator.principal_id,
      action,
      bytes(current.digest),
      hash(challenge),
      hash(rpId),
      new Date(value.trust.expiresAtMs),
    ],
  );
  return {
    challenge,
    intentDigest: current.digest,
    rpId,
    credentialIds: [signer.subject],
    userVerification: 'required' as const,
  };
}

export async function completeInitialConfirmation(
  client: PoolClient,
  value: ConfirmationContext,
  input: { readonly intentDigest: string; readonly challenge: string; readonly assertion: string },
) {
  if (value.operator.state !== 'ENROLLED') throw denied();
  const current = await initialConfirmationIntent(client, value);
  if (current.digest !== input.intentDigest) throw denied();
  const signer = await credential(client, value);
  const rpIdHash = `sha256:${hash(new URL(value.config.origin).hostname).toString('hex')}`;
  const challenges = await client.query<{ mfa_challenge_id: string }>(
    `select mfa_challenge_id from control.mfa_challenge where participant_id=$1 and principal_id=$2 and session_id=$3
     and action_intent_id=$4 and resource_digest=$5 and challenge_digest=$6 and rp_id_hash=$7
     and consumed_at is null and used_at is null and expires_at>clock_timestamp() for update`,
    [
      value.config.participantId,
      value.operator.principal_id,
      value.sessionId,
      action,
      bytes(current.digest),
      hash(input.challenge),
      bytes(rpIdHash),
    ],
  );
  if (challenges.rowCount !== 1) throw denied();
  const proof = verifyLocalWebAuthnAssertion(
    {
      credentialId: signer.credential_id,
      externalCredentialId: signer.subject,
      publicKeyDigest: signer.public_key_digest,
      publicKeySpkiDer: signer.public_key_spki_der,
    },
    {
      principalId: value.operator.principal_id,
      sessionId: value.sessionId,
      actionIntentId: action,
      resourceDigest: current.digest,
      challenge: input.challenge,
      rpIdHash,
      allowedOrigin: value.config.origin,
      assertion: input.assertion,
    },
  );
  if (
    !proof ||
    (BigInt(signer.authenticator_sign_count) > 0n &&
      BigInt(proof.signCount) <= BigInt(signer.authenticator_sign_count))
  )
    throw denied();
  await client.query(
    `update control.credential set authenticator_sign_count=$4,last_used_at=clock_timestamp(),row_version=row_version+1,updated_at=clock_timestamp()
     where participant_id=$1 and principal_id=$2 and credential_id=$3`,
    [
      value.config.participantId,
      value.operator.principal_id,
      signer.credential_id,
      proof.signCount,
    ],
  );
  const challengeId = challenges.rows[0]!.mfa_challenge_id;
  const consumed = await client.query(
    `update control.mfa_challenge set consumed_at=clock_timestamp(),signer_credential_id=$3,signer_credential_epoch=$4,row_version=row_version+1
     where participant_id=$1 and mfa_challenge_id=$2 and consumed_at is null`,
    [value.config.participantId, challengeId, signer.credential_id, signer.credential_epoch],
  );
  if (consumed.rowCount !== 1) throw denied();
  await client.query('set local role openpc_platform_initial_runtime');
  await client.query(
    `insert into control.platform_initial_confirmation(installation_id,participant_id,principal_id,credential_id,challenge_id,intent_digest,challenge,assertion)
     values($1,$2,$3,$4,$5,$6,$7,$8)`,
    [
      value.trust.installationId,
      value.config.participantId,
      value.operator.principal_id,
      signer.credential_id,
      challengeId,
      bytes(current.digest),
      input.challenge,
      input.assertion,
    ],
  );
  await client.query('reset role');
  return readInitialConfirmation(client, value);
}
