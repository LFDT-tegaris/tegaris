import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  jsonb,
  numeric,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';
import {
  bytea,
  control,
  participantIsolationPolicy,
  privacyDomainIsolationPolicy,
} from './common.js';
import { principals, privacyDomains } from './participants.js';
import { walletBindings } from './wallet-bindings.js';

const uint = (name: string) => numeric(name, { precision: 20, scale: 0, mode: 'bigint' });
const scope = () => ({
  participantId: uuid('participant_id').notNull(),
  privacyDomainId: uuid('privacy_domain_id').notNull(),
  principalId: uuid('principal_id').notNull(),
  walletBindingId: uuid('wallet_binding_id').notNull(),
  targetRuntimeId: uuid('target_runtime_id').notNull(),
});
/** One-use wallet possession challenges are independent of browser sessions. */
export const walletRpcChallenges = control
  .table(
    'wallet_rpc_challenge',
    {
      challengeId: uuid('challenge_id').primaryKey(),
      ...scope(),
      challengeDocument: jsonb('challenge_document').$type<Record<string, string>>().notNull(),
      message: text('message').notNull(),
      nonce: bytea('nonce').notNull(),
      walletEpoch: uint('wallet_epoch').notNull(),
      issuedAtMs: uint('issued_at_ms').notNull(),
      expiresAtMs: uint('expires_at_ms').notNull(),
      consumedAt: timestamp('consumed_at', { precision: 6, withTimezone: true, mode: 'string' }),
      consumedLeaseId: uuid('consumed_lease_id'),
      operationId: uuid('operation_id').notNull(),
      durationPolicyDigest: bytea('duration_policy_digest'),
    },
    (t) => [
      unique('wallet_rpc_challenge_scope_uq').on(t.participantId, t.privacyDomainId, t.challengeId),
      foreignKey({
        name: 'wallet_rpc_challenge_principal_fk',
        columns: [t.participantId, t.principalId],
        foreignColumns: [principals.participantId, principals.principalId],
      }),
      foreignKey({
        name: 'wallet_rpc_challenge_privacy_fk',
        columns: [t.participantId, t.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }),
      foreignKey({
        name: 'wallet_rpc_challenge_wallet_fk',
        columns: [t.walletBindingId],
        foreignColumns: [walletBindings.walletBindingId],
      }),
      check(
        'wallet_rpc_challenge_interval_ck',
        sql`${t.issuedAtMs}>0 and ${t.expiresAtMs}>${t.issuedAtMs} and ${t.expiresAtMs}<=18446744073709`,
      ),
      check(
        'wallet_rpc_challenge_bytes_ck',
        sql`octet_length(${t.nonce})=32 and octet_length(${t.message}) between 1 and 16384 and ${t.walletEpoch}>0 and (${t.durationPolicyDigest} is null or octet_length(${t.durationPolicyDigest})=32)`,
      ),
      check(
        'wallet_rpc_challenge_consumed_ck',
        sql`(${t.consumedAt} is null)=(${t.consumedLeaseId} is null)`,
      ),
      participantIsolationPolicy(t.participantId),
      privacyDomainIsolationPolicy(t.participantId, t.privacyDomainId),
    ],
  )
  .enableRLS();

/** Persist only the token digest and public claims. Signing keys and bearer
 * tokens stay out of source publications and database readback responses. */
export const walletRpcLeases = control
  .table(
    'wallet_rpc_lease',
    {
      leaseId: uuid('lease_id').primaryKey(),
      ...scope(),
      challengeId: uuid('challenge_id').notNull().unique(),
      identitySubjectId: uuid('identity_subject_id').notNull(),
      principalEpoch: uint('principal_epoch').notNull(),
      participantEpoch: uint('participant_epoch').notNull(),
      walletEpoch: uint('wallet_epoch').notNull(),
      chainId: uint('chain_id').notNull(),
      walletAddress: text('wallet_address').notNull(),
      audience: text('audience').notNull(),
      tokenDigest: bytea('token_digest').notNull(),
      claimsDocument: jsonb('claims_document').$type<Record<string, string | number>>().notNull(),
      sourceDigest: bytea('source_digest').notNull(),
      sourceValidUntilNs: uint('source_valid_until_ns').notNull(),
      walletSignature: bytea('wallet_signature').notNull(),
      issuedAtMs: uint('issued_at_ms').notNull(),
      expiresAtMs: uint('expires_at_ms').notNull(),
      state: text('state').notNull(),
      leaseEpoch: uint('lease_epoch').notNull(),
      operationId: uuid('operation_id').notNull(),
      durationPolicyDigest: bytea('duration_policy_digest'),
      revokedAt: timestamp('revoked_at', { precision: 6, withTimezone: true, mode: 'string' }),
    },
    (t) => [
      unique('wallet_rpc_lease_scope_uq').on(t.participantId, t.privacyDomainId, t.leaseId),
      foreignKey({
        name: 'wallet_rpc_lease_challenge_fk',
        columns: [t.participantId, t.privacyDomainId, t.challengeId],
        foreignColumns: [
          walletRpcChallenges.participantId,
          walletRpcChallenges.privacyDomainId,
          walletRpcChallenges.challengeId,
        ],
      }),
      foreignKey({
        name: 'wallet_rpc_lease_principal_fk',
        columns: [t.participantId, t.principalId],
        foreignColumns: [principals.participantId, principals.principalId],
      }),
      foreignKey({
        name: 'wallet_rpc_lease_privacy_fk',
        columns: [t.participantId, t.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }),
      foreignKey({
        name: 'wallet_rpc_lease_wallet_fk',
        columns: [t.walletBindingId],
        foreignColumns: [walletBindings.walletBindingId],
      }),
      check(
        'wallet_rpc_lease_state_ck',
        sql`${t.state} in ('ACTIVE','REVOKED') and ${t.leaseEpoch}>0 and (${t.state}='REVOKED')=(${t.revokedAt} is not null)`,
      ),
      check(
        'wallet_rpc_lease_interval_ck',
        sql`${t.issuedAtMs}>0 and ${t.expiresAtMs}>${t.issuedAtMs} and ${t.expiresAtMs}*1000000<=${t.sourceValidUntilNs} and ${t.sourceValidUntilNs}<=18446744073709551615`,
      ),
      check(
        'wallet_rpc_lease_epochs_ck',
        sql`${t.principalEpoch}>0 and ${t.participantEpoch}>0 and ${t.walletEpoch}>0 and ${t.chainId}>0 and ${t.chainId}<=18446744073709551615`,
      ),
      check(
        'wallet_rpc_lease_bytes_ck',
        sql`octet_length(${t.tokenDigest})=32 and octet_length(${t.sourceDigest})=32 and octet_length(${t.walletSignature})=65 and ${t.walletAddress} ~ '^0x[0-9a-f]{40}$' and (${t.durationPolicyDigest} is null or octet_length(${t.durationPolicyDigest})=32)`,
      ),
      participantIsolationPolicy(t.participantId),
      privacyDomainIsolationPolicy(t.participantId, t.privacyDomainId),
    ],
  )
  .enableRLS();
