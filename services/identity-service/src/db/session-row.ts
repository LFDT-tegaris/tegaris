import type { SessionSnapshot } from '../domain/identity-kernel.js';

export interface SessionRow {
  duration_profile?: 'C17' | 'LOCAL_QA' | 'LOCAL_QA_10X' | 'LOCAL_TEST';
  duration_policy_digest?: string | null;
  idle_timeout_ms?: number | string;
  absolute_timeout_ms?: number | string;
  session_id: string;
  participant_id: string;
  principal_id: string;
  context_mode: SessionSnapshot['contextMode'];
  privacy_domain_id: string | null;
  context_epoch: string;
  state: SessionSnapshot['state'];
  opaque_token_digest: Buffer;
  authority_epoch: string;
  participant_epoch: string;
  delegation_epoch: string;
  session_epoch: string;
  refresh_family_id: string;
  refresh_used: boolean;
  row_version: string;
  csrf_secret: Buffer;
  issued_at: Date;
  oidc_authenticated_at: Date | null;
  last_seen_at: Date;
  idle_expires_at: Date;
  absolute_expires_at: Date;
  step_up_verified_at: Date | null;
  step_up_mfa_challenge_id?: string | null;
}
