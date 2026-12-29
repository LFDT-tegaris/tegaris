import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  index,
  numeric,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
  type PgColumn,
} from 'drizzle-orm/pg-core';
import {
  bytea,
  control,
  participantIsolationPolicy,
  privacyDomainIsolationPolicy,
} from './common.js';
import { identitySubjects } from './identity-subjects.js';
import { principals, privacyDomains } from './participants.js';
import { walletBindings } from './wallet-bindings.js';

const time = (name: string) => timestamp(name, { withTimezone: true, mode: 'date' });
const positiveNumber = (name: string) =>
  numeric(name, { precision: 20, scale: 0, mode: 'bigint' }).notNull();

const owner = () => ({
  participantId: uuid('participant_id').notNull(),
  privacyDomainId: uuid('privacy_domain_id').notNull(),
  principalId: uuid('principal_id').notNull(),
  identitySubjectId: uuid('identity_subject_id').notNull(),
});
const wallet = () => ({
  ...owner(),
  chainId: positiveNumber('chain_id'),
  walletAddress: text('wallet_address').notNull(),
});
const binding = () => ({
  ...wallet(),
  walletBindingId: uuid('wallet_binding_id').notNull(),
  bindingEpoch: positiveNumber('binding_epoch'),
});

function ownerConstraints(prefix: string, table: Record<keyof ReturnType<typeof owner>, PgColumn>) {
  return [
    foreignKey({
      name: `${prefix}_principal_scope_fk`,
      columns: [table.participantId, table.principalId],
      foreignColumns: [principals.participantId, principals.principalId],
    }).onDelete('restrict'),
    foreignKey({
      name: `${prefix}_privacy_scope_fk`,
      columns: [table.participantId, table.privacyDomainId],
      foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
    }).onDelete('restrict'),
    foreignKey({
      name: `${prefix}_human_fk`,
      columns: [table.identitySubjectId],
      foreignColumns: [identitySubjects.identitySubjectId],
    }).onDelete('restrict'),
    participantIsolationPolicy(table.participantId),
    privacyDomainIsolationPolicy(table.participantId, table.privacyDomainId),
  ];
}

function bindingConstraints(
  prefix: string,
  table: Record<keyof ReturnType<typeof binding>, PgColumn>,
) {
  return [
    ...ownerConstraints(prefix, table),
    foreignKey({
      name: `${prefix}_binding_fk`,
      columns: [table.walletBindingId],
      foreignColumns: [walletBindings.walletBindingId],
    }).onDelete('restrict'),
    check(
      `${prefix}_wallet_ck`,
      sql`${table.chainId} > 0 and ${table.bindingEpoch} > 0
      and ${table.walletAddress} ~ '^0x[0-9a-f]{40}$'`,
    ),
  ];
}

export const explorerWalletRequests = control
  .table(
    'explorer_wallet_request',
    {
      requestId: uuid('request_id').primaryKey(),
      ...wallet(),
      explorerBinding: bytea('explorer_binding').notNull(),
      operationId: uuid('operation_id'),
      walletBindingId: uuid('wallet_binding_id'),
      createdAt: time('created_at').notNull(),
      expiresAt: time('expires_at').notNull(),
      closedAt: time('closed_at'),
    },
    (table) => [
      ...ownerConstraints('explorer_wallet_request', table),
      foreignKey({
        name: 'explorer_wallet_request_binding_fk',
        columns: [table.walletBindingId],
        foreignColumns: [walletBindings.walletBindingId],
      }).onDelete('restrict'),
      check(
        'explorer_wallet_request_shape_ck',
        sql`${table.chainId} > 0
    and ${table.walletAddress} ~ '^0x[0-9a-f]{40}$' and octet_length(${table.explorerBinding}) = 32
    and ${table.expiresAt} > ${table.createdAt}`,
      ),
      check(
        'explorer_wallet_request_resolution_ck',
        sql`${table.walletBindingId} is null
    or (${table.operationId} is not null and ${table.closedAt} is not null)`,
      ),
      uniqueIndex('explorer_wallet_request_pending_uq')
        .on(
          table.participantId,
          table.privacyDomainId,
          table.principalId,
          table.chainId,
          table.walletAddress,
        )
        .where(sql`${table.closedAt} is null`),
      index('explorer_wallet_request_expiry_idx').on(table.expiresAt),
    ],
  )
  .enableRLS();

export const explorerWalletInvitations = control
  .table(
    'explorer_wallet_invitation',
    {
      invitationId: uuid('invitation_id').primaryKey(),
      tokenDigest: bytea('token_digest').notNull().unique(),
      ...binding(),
      explorerBinding: bytea('explorer_binding').notNull(),
      issuedBy: uuid('issued_by').notNull(),
      issuedAt: time('issued_at').notNull(),
      expiresAt: time('expires_at').notNull(),
      cancelledAt: time('cancelled_at'),
      consumedAt: time('consumed_at'),
    },
    (table) => [
      ...bindingConstraints('explorer_wallet_invite', table),
      foreignKey({
        name: 'explorer_wallet_invite_admin_fk',
        columns: [table.participantId, table.issuedBy],
        foreignColumns: [principals.participantId, principals.principalId],
      }).onDelete('restrict'),
      check(
        'explorer_wallet_invite_shape_ck',
        sql`octet_length(${table.tokenDigest}) = 32
    and octet_length(${table.explorerBinding}) = 32 and ${table.expiresAt} > ${table.issuedAt}
    and num_nonnulls(${table.cancelledAt}, ${table.consumedAt}) <= 1`,
      ),
      uniqueIndex('explorer_wallet_invite_current_uq')
        .on(table.walletBindingId, table.bindingEpoch)
        .where(sql`${table.cancelledAt} is null and ${table.consumedAt} is null`),
      index('explorer_wallet_invite_expiry_idx').on(table.expiresAt),
    ],
  )
  .enableRLS();

export const explorerWalletChallenges = control
  .table(
    'explorer_wallet_challenge',
    {
      challengeId: uuid('challenge_id').primaryKey(),
      flowDigest: bytea('flow_digest').notNull(),
      ...binding(),
      explorerBinding: bytea('explorer_binding').notNull(),
      invitationId: uuid('invitation_id'),
      nonceDigest: bytea('nonce_digest').notNull(),
      messageDigest: bytea('message_digest').notNull(),
      messageSealed: bytea('message_sealed'),
      issuedAt: time('issued_at').notNull(),
      expiresAt: time('expires_at').notNull(),
      consumedAt: time('consumed_at'),
    },
    (table) => [
      ...bindingConstraints('explorer_wallet_challenge', table),
      foreignKey({
        name: 'explorer_wallet_challenge_invite_fk',
        columns: [table.invitationId],
        foreignColumns: [explorerWalletInvitations.invitationId],
      }).onDelete('restrict'),
      check(
        'explorer_wallet_challenge_shape_ck',
        sql`octet_length(${table.flowDigest}) = 32
    and octet_length(${table.explorerBinding}) = 32 and octet_length(${table.nonceDigest}) = 32
    and octet_length(${table.messageDigest}) = 32 and ${table.expiresAt} > ${table.issuedAt}
    and ((${table.consumedAt} is null) = (${table.messageSealed} is not null))`,
      ),
      index('explorer_wallet_challenge_expiry_idx').on(table.expiresAt),
    ],
  )
  .enableRLS();

export const explorerWalletVerifications = control
  .table(
    'explorer_wallet_verification',
    {
      ...binding(),
      challengeId: uuid('challenge_id').notNull().unique(),
      verifiedAt: time('verified_at').notNull(),
      invalidatedAt: time('invalidated_at'),
    },
    (table) => [
      ...bindingConstraints('explorer_wallet_verification', table),
      primaryKey({
        name: 'explorer_wallet_verification_pk',
        columns: [table.walletBindingId, table.bindingEpoch],
      }),
      index('explorer_wallet_verification_viewer_idx')
        .on(table.participantId, table.privacyDomainId, table.principalId, table.chainId)
        .where(sql`${table.invalidatedAt} is null`),
    ],
  )
  .enableRLS();
