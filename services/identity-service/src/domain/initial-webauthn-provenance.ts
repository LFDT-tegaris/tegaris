import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import {
  decodeIdentityAuthContextAssertionPayload,
  encodeIdentityAuthContextAssertionPayload,
} from '@openpc/security-kernel';
import {
  canonicalAuthorizationDigest,
  canonicalAuthorizationDigestBytes,
} from '../contracts/authorization.js';
import { IdentityKernelError } from './identity-errors.js';
import { identityActorKeyDigest } from './identity-runtime-authorization.js';
import type { IdentityRuntimeVerifier } from './identity-runtime-crypto.js';
import type { InvitationAcceptance } from './invitation-redemption.js';

const deny = () => new IdentityKernelError('PC-AUTH-0006');
const hash = (value: Buffer) => createHash('sha256').update(value).digest();
const text = (value: Buffer) => `sha256:${value.toString('hex')}`;
const invitationDigest = (purpose: string, value: unknown) =>
  canonicalAuthorizationDigestBytes({
    purpose: `pc.identity.invitation-proof.${purpose}.v1`,
    value,
  });
const enrollmentDigest = (purpose: string, value: unknown) =>
  canonicalAuthorizationDigestBytes({
    purpose: `pc.identity.initial-self-enrollment.${purpose}.v1`,
    value,
  });

export interface InitialEnrollmentProvenance {
  participantId: string;
  principalId: string;
  privacyDomainId: string;
  invitationId: string;
  tokenVersion: string;
  operationId: string;
  result: InvitationAcceptance;
  evidenceCbor: Buffer;
  evidenceDigest: Buffer;
  coseSign1: Buffer;
  tokenDigest: Buffer;
  issuanceAuthority: unknown;
  recipient: readonly [string, string, string] | readonly [string, string, string, string];
  acceptedAt: Date;
}

/** Historical membership evidence is authenticated as a fact, never re-dated or
 * admitted as current serving/business authority. Current OIDC/session fences
 * are checked separately by the SQL owner and the enrollment transaction. */
export async function authenticateInitialEnrollmentProvenance(
  input: InitialEnrollmentProvenance,
  verifier: IdentityRuntimeVerifier,
): Promise<string> {
  const result = input.result;
  const payload = decodeIdentityAuthContextAssertionPayload(input.evidenceCbor);
  if (
    !hash(input.evidenceCbor).equals(input.evidenceDigest) ||
    !(await verifier.verifyCanonicalAssertion(input.evidenceCbor, input.coseSign1)) ||
    payload.assertionId !== input.operationId ||
    payload.actorKind !== 0 ||
    payload.senderBindingKind !== 1 ||
    !payload.actorKeyDigest.equals(
      identityActorKeyDigest(input.participantId, input.principalId),
    ) ||
    result.state !== 'ACCEPTED' ||
    result.bootstrap !== undefined ||
    result.participantId !== input.participantId ||
    result.privacyDomainId !== input.privacyDomainId ||
    result.membershipId !== input.principalId ||
    result.invitationId !== input.invitationId ||
    result.tokenVersion !== input.tokenVersion ||
    result.operationId !== input.operationId ||
    typeof result.roleIntent?.authorityGranted !== 'boolean' ||
    result.acceptedAt !== input.acceptedAt.toISOString() ||
    payload.expiresAtNs <= payload.issuedAtNs ||
    payload.expiresAtNs - payload.issuedAtNs > 60_000_000_000n ||
    payload.issuedAtNs > BigInt(input.acceptedAt.getTime()) * 1_000_000n ||
    payload.expiresAtNs <= BigInt(input.acceptedAt.getTime()) * 1_000_000n ||
    !payload.audienceDigest.equals(
      invitationDigest('redemption', [
        input.operationId,
        input.invitationId,
        input.tokenVersion,
        text(input.tokenDigest),
        input.participantId,
        input.privacyDomainId,
        canonicalAuthorizationDigest(input.recipient),
        canonicalAuthorizationDigest(input.issuanceAuthority),
        canonicalAuthorizationDigest(result),
      ]),
    )
  )
    throw deny();
  return text(input.evidenceDigest);
}

/** Called under the existing principal/credential fence, before any insert. No
 * existing or historical authenticator, recovery replacement, role or grant is
 * admitted through this first-self-enrollment path. */
export async function readInitialEnrollmentProvenance(
  client: PoolClient,
  participantId: string,
  principalId: string,
  sessionId: string,
  privacyDomainId: string,
  verifier: IdentityRuntimeVerifier,
): Promise<string> {
  await client.query(
    `select set_config('openpc.initial_enrollment_session_id',$1,true),set_config('openpc.initial_enrollment_principal_id',$2,true)`,
    [sessionId, principalId],
  );
  const rows = await client.query<{
    invitation_id: string;
    token_version: string;
    operation_id: string;
    result: InvitationAcceptance;
    evidence_cbor: Buffer;
    evidence_digest: Buffer;
    cose_sign1: Buffer;
    token_digest: Buffer;
    issuance_authority: unknown;
    recipient_issuer: string;
    recipient_subject: string;
    recipient_email: string | null;
    recipient_audience: string;
    accepted_at: Date;
  }>(
    `select a.invitation_id,a.token_version::text,a.operation_id,a.result,a.evidence_cbor,a.evidence_digest,a.cose_sign1,
      t.token_digest,t.issuance_authority,i.recipient_issuer,c.subject recipient_subject,i.recipient_email,i.recipient_audience,a.accepted_at
    from control.participant_invitation_acceptance a
    join control.participant_invitation i using(participant_id,privacy_domain_id,invitation_id)
    join control.participant_invitation_token t on t.participant_id=a.participant_id and t.privacy_domain_id=a.privacy_domain_id and t.invitation_id=a.invitation_id and t.token_version=a.token_version
    join control.participant_membership m on m.participant_id=a.participant_id and m.membership_id=a.membership_id and m.identity_subject_id=a.identity_subject_id
    join control.principal p on p.participant_id=m.participant_id and p.principal_id=m.membership_id and p.state='ACTIVE' and p.kind='USER'
    join control.session s on s.participant_id=p.participant_id and s.principal_id=p.principal_id
      and s.session_id=$3 and s.state='ACTIVE' and s.context_mode='PLATFORM' and s.step_up_verified_at is null
      and s.authority_epoch=p.authority_epoch and s.idle_expires_at>clock_timestamp() and s.absolute_expires_at>clock_timestamp()
    join control.credential c on c.participant_id=p.participant_id and c.principal_id=p.principal_id
      and c.kind='OIDC_SUBJECT' and c.state='ACTIVE' and c.credential_epoch>0
      and c.valid_from<=clock_timestamp() and (c.valid_until is null or c.valid_until>clock_timestamp())
      and c.issuer=i.recipient_issuer and c.audience=i.recipient_audience
      and (i.recipient_subject is null or c.subject=i.recipient_subject)
    where a.participant_id=$1 and a.membership_id=$2 and a.privacy_domain_id=$4 and i.state='ACCEPTED'
      and not exists(select 1 from control.credential w where w.participant_id=$1 and w.principal_id=$2 and w.kind='WEBAUTHN')
      and exists(select 1 from control.authentication_occurrence o join control.oidc_transaction tx on tx.transaction_id=o.source_id
        where o.participant_id=$1 and o.principal_id=$2 and o.session_id=$3 and o.credential_id=c.credential_id
          and o.method='OIDC_CODE_PKCE_S256' and o.context_mode='PLATFORM' and tx.purpose='SESSION'
          and tx.consumed_at is not null and tx.issuer=c.issuer and tx.client_id=c.audience
          and o.receipt_digest=sha256(o.receipt)
          and o.receipt=openpc.authentication_occurrence_receipt(o.occurrence_id,o.participant_id,o.privacy_domain_id,o.principal_id,o.session_id,o.operation_id,o.method,o.source_id,o.credential_id,o.context_mode,o.proof_digest,o.occurred_at))
    order by a.accepted_at desc limit 1`,
    [participantId, principalId, sessionId, privacyDomainId],
  );
  if (rows.rows.length !== 1) throw deny();
  const row = rows.rows[0]!;
  return authenticateInitialEnrollmentProvenance(
    {
      participantId,
      principalId,
      privacyDomainId,
      invitationId: row.invitation_id,
      tokenVersion: row.token_version,
      operationId: row.operation_id,
      result: row.result,
      evidenceCbor: row.evidence_cbor,
      evidenceDigest: row.evidence_digest,
      coseSign1: row.cose_sign1,
      tokenDigest: row.token_digest,
      issuanceAuthority: row.issuance_authority,
      recipient: row.recipient_email
        ? [row.recipient_issuer, row.recipient_subject, row.recipient_audience, row.recipient_email]
        : [row.recipient_issuer, row.recipient_subject, row.recipient_audience],
      acceptedAt: row.accepted_at,
    },
    verifier,
  );
}

/** This signed outbox fact cannot be substituted for ordinary mutation authority. */
export function createInitialSelfEnrollmentEvidence(input: {
  operationId: string;
  participantId: string;
  principalId: string;
  participantEpoch: string;
  principalEpoch: string;
  sessionId: string;
  sessionEpoch: string;
  sessionTokenDigest: string;
  enrollmentId: string;
  credentialId: string;
  candidateDigest: string;
  provenanceDigest: string;
  issuedAt: Date;
  validUntil: Date;
}): Buffer {
  const issued = input.issuedAt.getTime(),
    expires = Math.min(issued + 60_000, input.validUntil.getTime());
  if (
    !Number.isSafeInteger(issued) ||
    issued < 0 ||
    !Number.isSafeInteger(expires) ||
    expires <= issued
  )
    throw deny();
  return encodeIdentityAuthContextAssertionPayload({
    assertionId: input.operationId,
    actorKind: 0,
    actorKeyDigest: identityActorKeyDigest(input.participantId, input.principalId),
    participantContextDigest: enrollmentDigest('context', [
      input.participantId,
      input.participantEpoch,
      input.principalEpoch,
    ]),
    audienceDigest: enrollmentDigest('evidence-only', [
      input.operationId,
      input.enrollmentId,
      input.credentialId,
      input.candidateDigest,
    ]),
    senderBindingKind: 1,
    senderCredentialBindingDigest: enrollmentDigest('session', [
      input.sessionId,
      input.sessionEpoch,
      input.sessionTokenDigest,
    ]),
    assuranceProfileDigest: enrollmentDigest('assurance', [
      'verified-invited-oidc',
      'first-authenticator-only',
      'verified-webauthn-registration',
      'no-business-authority',
    ]),
    authorityVectorDigest: enrollmentDigest('provenance', [input.provenanceDigest]),
    authenticationEvidenceDigest: enrollmentDigest('registration', [input.candidateDigest]),
    issuedAtNs: BigInt(issued) * 1_000_000n,
    expiresAtNs: BigInt(expires) * 1_000_000n,
  });
}
