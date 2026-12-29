import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { decodeIdentityAuthContextAssertionPayload } from '@openpc/security-kernel';
import {
  canonicalAuthorizationDigest,
  canonicalAuthorizationDigestBytes,
} from '../contracts/authorization.js';
import { IdentityKernelError } from './identity-errors.js';
import { identityActorKeyDigest } from './identity-runtime-authorization.js';
import { verifyLocalWebAuthnAssertion } from './local-webauthn-trust-adapter.js';
import { initialAdministratorConfirmationDigest } from './initial-participant-authority.js';
import { initialAdministratorPairIntent } from './bootstrap-pair-intent.js';
import type { BootstrapCustodyRow } from './bootstrap-invitation.js';
import type { IdentityRuntimeEvidenceSigner } from './identity-kernel.js';

const denied = () => new IdentityKernelError('PC-AUTH-0002');
const hash = (value: string | Buffer) => createHash('sha256').update(value).digest();
const digestText = (value: Buffer) => `sha256:${value.toString('hex')}`;

export interface ConfirmedAdministrator {
  invitationId: string;
  membershipId: string;
  credentialId: string;
  challengeId: string;
  intentDigest: string;
  confirmationDigest: string;
  principalEpoch: string;
}

/** Authenticate both original identity receipts and both independent WebAuthn confirmations. */
export async function readConfirmedAdministrators(
  client: PoolClient,
  custody: BootstrapCustodyRow,
  origin: string,
  signer: IdentityRuntimeEvidenceSigner,
): Promise<readonly [ConfirmedAdministrator, ConfirmedAdministrator]> {
  const selected = await client.query<{
    position: number;
    invitation_id: string;
    membership_id: string;
    session_id: string;
    credential_id: string;
    challenge_id: string;
    intent_digest: Buffer;
    challenge: string;
    assertion: string;
    identity_subject_id: string;
    authority_epoch: string;
    public_key_digest: Buffer;
    public_key_spki_der: Buffer;
    external_credential_id: string;
    sign_count: string;
    recipient_email: string;
    issuer: string;
    subject: string;
    audience: string;
    token_version: string;
    token_digest: Buffer;
    acceptance_operation_id: string;
    acceptance_result: unknown;
    accepted_at: Date;
    evidence_cbor: Buffer;
    evidence_digest: Buffer;
    cose_sign1: Buffer;
    challenge_digest: Buffer;
    challenge_resource_digest: Buffer;
    challenge_rp_id_hash: Buffer;
    signer_credential_id: string;
    used_at: Date | null;
  }>(
    `select invitee.position,invitee.invitation_id,invitee.membership_id,invitee.session_id,invitee.credential_id,invitee.challenge_id,
      invitee.intent_digest,invitee.challenge,invitee.assertion,m.identity_subject_id,p.authority_epoch::text,
      credential.public_key_digest,credential.public_key_spki_der,credential.subject external_credential_id,credential.authenticator_sign_count::text sign_count,
      invitation.recipient_email,oidc.issuer,oidc.subject,oidc.audience,acceptance.token_version::text,token.token_digest,
      acceptance.operation_id acceptance_operation_id,acceptance.result acceptance_result,acceptance.accepted_at,
      acceptance.evidence_cbor,acceptance.evidence_digest,acceptance.cose_sign1,
      challenge.challenge_digest,challenge.resource_digest challenge_resource_digest,challenge.rp_id_hash challenge_rp_id_hash,
      challenge.signer_credential_id,challenge.used_at
     from control.participant_bootstrap_invitee invitee
     join control.principal p on p.participant_id=invitee.participant_id and p.principal_id=invitee.membership_id and p.state='PROVISIONED'
     join control.participant_membership m on m.participant_id=p.participant_id and m.membership_id=p.principal_id
     join control.credential credential on credential.participant_id=p.participant_id and credential.principal_id=p.principal_id
       and credential.credential_id=invitee.credential_id and credential.kind='WEBAUTHN' and credential.state='ACTIVE'
       and credential.valid_from<=clock_timestamp() and (credential.valid_until is null or credential.valid_until>clock_timestamp())
     join control.participant_invitation invitation on invitation.participant_id=invitee.participant_id and invitation.invitation_id=invitee.invitation_id
       and invitation.privacy_domain_id=invitee.privacy_domain_id and invitation.state='PENDING'
     join control.participant_invitation_acceptance acceptance on acceptance.participant_id=invitee.participant_id
       and acceptance.invitation_id=invitee.invitation_id and acceptance.membership_id=invitee.membership_id and acceptance.identity_subject_id=m.identity_subject_id
     join control.participant_invitation_token token on token.participant_id=acceptance.participant_id and token.invitation_id=acceptance.invitation_id and token.token_version=acceptance.token_version
     join control.credential oidc on oidc.participant_id=p.participant_id and oidc.principal_id=p.principal_id
       and oidc.kind='OIDC_SUBJECT' and oidc.state='ACTIVE' and oidc.issuer=invitation.recipient_issuer and oidc.audience=invitation.recipient_audience
     join control.mfa_challenge challenge on challenge.participant_id=invitee.participant_id and challenge.mfa_challenge_id=invitee.challenge_id
       and challenge.session_id=invitee.session_id and challenge.principal_id=invitee.membership_id
       and challenge.action_intent_id='ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1'
     where invitee.participant_id=$1 and invitee.mandate_id=$2 and invitee.state='READY' order by invitee.position for update of invitee,p,credential`,
    [custody.participant_id, custody.mandate_id],
  );
  if (
    selected.rowCount !== 2 ||
    selected.rows[0]!.position !== 1 ||
    selected.rows[1]!.position !== 2 ||
    selected.rows[0]!.identity_subject_id === selected.rows[1]!.identity_subject_id ||
    selected.rows[0]!.public_key_digest.equals(selected.rows[1]!.public_key_digest)
  )
    throw denied();
  const rpIdHash = digestText(hash(new URL(origin).hostname));
  const result: ConfirmedAdministrator[] = [];
  for (const row of selected.rows) {
    const intent = initialAdministratorPairIntent(custody, row.invitation_id, row.membership_id);
    const verified = verifyLocalWebAuthnAssertion(
      {
        credentialId: row.credential_id,
        externalCredentialId: row.external_credential_id,
        publicKeyDigest: row.public_key_digest,
        publicKeySpkiDer: row.public_key_spki_der,
      },
      {
        principalId: row.membership_id,
        sessionId: row.session_id,
        actionIntentId: 'ACT-PARTICIPANT_ACTIVATE_CONTEXT-V1',
        resourceDigest: intent,
        challenge: row.challenge,
        rpIdHash,
        allowedOrigin: origin,
        assertion: row.assertion,
      },
    );
    const receipt = decodeIdentityAuthContextAssertionPayload(row.evidence_cbor);
    const receiptDigest = canonicalAuthorizationDigestBytes({
      purpose: 'pc.identity.invitation-proof.redemption.v1',
      value: [
        row.acceptance_operation_id,
        row.invitation_id,
        row.token_version,
        digestText(row.token_digest),
        custody.participant_id,
        custody.candidate.privacyDomainId,
        canonicalAuthorizationDigest([row.issuer, row.subject, row.audience, row.recipient_email]),
        canonicalAuthorizationDigest(custody.issuance_authority),
        canonicalAuthorizationDigest(row.acceptance_result),
      ],
    });
    if (
      !verified ||
      BigInt(verified.signCount) > BigInt(row.sign_count) ||
      !row.intent_digest.equals(Buffer.from(intent.slice(7), 'hex')) ||
      !row.challenge_digest.equals(hash(row.challenge)) ||
      !row.challenge_resource_digest.equals(row.intent_digest) ||
      !row.challenge_rp_id_hash.equals(Buffer.from(rpIdHash.slice(7), 'hex')) ||
      row.signer_credential_id !== row.credential_id ||
      !row.used_at ||
      !hash(row.evidence_cbor).equals(row.evidence_digest) ||
      !(await signer.verifyCanonicalAssertion(row.evidence_cbor, row.cose_sign1)) ||
      receipt.assertionId !== row.acceptance_operation_id ||
      !receipt.actorKeyDigest.equals(
        identityActorKeyDigest(custody.participant_id, row.membership_id),
      ) ||
      !receipt.participantContextDigest.equals(
        canonicalAuthorizationDigestBytes({
          purpose: 'pc.identity.invitation-proof.context.v1',
          value: [custody.participant_id, custody.participant_epoch],
        }),
      ) ||
      (row.acceptance_result as { bootstrap?: { sessionToken?: string } }).bootstrap
        ?.sessionToken !== `${custody.participant_id}.${row.session_id}` ||
      !receipt.audienceDigest.equals(receiptDigest) ||
      receipt.actorKind !== 0 ||
      receipt.senderBindingKind !== 1 ||
      receipt.issuedAtNs > BigInt(row.accepted_at.getTime()) * 1_000_000n ||
      receipt.expiresAtNs <= BigInt(row.accepted_at.getTime()) * 1_000_000n
    )
      throw denied();
    result.push({
      invitationId: row.invitation_id,
      membershipId: row.membership_id,
      credentialId: row.credential_id,
      challengeId: row.challenge_id,
      intentDigest: intent,
      principalEpoch: String(BigInt(row.authority_epoch) + 1n),
      confirmationDigest: initialAdministratorConfirmationDigest({
        invitationId: row.invitation_id,
        membershipId: row.membership_id,
        credentialId: row.credential_id,
        challengeId: row.challenge_id,
        intentDigest: intent,
        challenge: row.challenge,
        assertion: row.assertion,
      }),
    });
  }
  return [result[0]!, result[1]!];
}
