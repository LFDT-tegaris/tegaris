import type { PoolClient } from 'pg';
import type { SessionRow } from './session-row.js';

export interface SessionInsert {
  readonly sessionId: string;
  readonly participantId: string;
  readonly principalId: string;
  readonly contextMode: 'PLATFORM' | 'PARTICIPANT';
  readonly privacyDomainId: string | null;
  readonly contextEpoch?: string;
  readonly opaqueTokenDigest: Buffer;
  readonly authorityEpoch: string;
  readonly participantEpoch: string;
  readonly delegationEpoch: string;
  readonly sessionEpoch: string;
  readonly refreshFamilyId: string;
  readonly refreshTokenDigest: Buffer;
  readonly csrfSecret: Buffer;
  readonly issuedAt: Date;
  readonly lastSeenAt: Date;
  readonly idleExpiresAt: Date;
  readonly absoluteExpiresAt: Date;
  readonly clientFingerprintDigest: Buffer;
  readonly stepUpVerifiedAt?: Date | null;
  readonly oidcAuthenticatedAt?: Date | null;
  readonly durationProfile: NonNullable<SessionRow['duration_profile']>;
  readonly idleTimeoutMs: number;
  readonly absoluteTimeoutMs: number;
  readonly durationPolicyDigest?: string | null;
}

/** The caller retains its scoped transaction, authority fence and family lock. */
export function insertSession(client: PoolClient, input: SessionInsert) {
  return client.query<SessionRow>(
    `insert into control.session
      (session_id,participant_id,principal_id,context_mode,privacy_domain_id,context_epoch,
       opaque_token_digest,state,authority_epoch,participant_epoch,delegation_epoch,session_epoch,
       refresh_family_id,refresh_token_digest,refresh_used,csrf_secret,issued_at,last_seen_at,
       idle_expires_at,absolute_expires_at,client_fingerprint_digest,step_up_verified_at,
       oidc_authenticated_at,duration_profile,idle_timeout_ms,absolute_timeout_ms,duration_policy_digest)
     values ($1,$2,$3,$4,$5,$6,$7,'ACTIVE',$8,$9,$10,$11,$12,$13,false,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
     returning *,authority_epoch::text,participant_epoch::text,session_epoch::text,context_epoch::text`,
    [
      input.sessionId,
      input.participantId,
      input.principalId,
      input.contextMode,
      input.privacyDomainId,
      input.contextEpoch ?? '1',
      input.opaqueTokenDigest,
      input.authorityEpoch,
      input.participantEpoch,
      input.delegationEpoch,
      input.sessionEpoch,
      input.refreshFamilyId,
      input.refreshTokenDigest,
      input.csrfSecret,
      input.issuedAt,
      input.lastSeenAt,
      input.idleExpiresAt,
      input.absoluteExpiresAt,
      input.clientFingerprintDigest,
      input.stepUpVerifiedAt ?? null,
      input.oidcAuthenticatedAt ?? null,
      input.durationProfile,
      input.idleTimeoutMs,
      input.absoluteTimeoutMs,
      input.durationPolicyDigest ?? null,
    ],
  );
}
