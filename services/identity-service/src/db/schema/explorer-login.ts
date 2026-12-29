import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  index,
  numeric,
  pgPolicy,
  pgRole,
  text,
  timestamp,
  uuid,
} from 'drizzle-orm/pg-core';
import { bytea, control } from './common.js';
import { identitySubjects, participantMemberships } from './identity-subjects.js';
import { credentials, principals, privacyDomains } from './participants.js';

const explorerIdentityRole = pgRole('openpc_explorer_identity').existing();
const identityOnlyPolicy = () =>
  pgPolicy('explorer_identity_owner', {
    for: 'all',
    to: explorerIdentityRole,
    using: sql`true`,
    withCheck: sql`true`,
  });

const time = (name: string) => timestamp(name, { withTimezone: true, mode: 'date' });
const unsigned = (name: string) => numeric(name, { precision: 20, scale: 0, mode: 'bigint' });

function viewerContext() {
  return {
    identitySubjectId: uuid('identity_subject_id'),
    participantId: uuid('participant_id'),
    principalId: uuid('principal_id'),
    privacyDomainId: uuid('privacy_domain_id'),
    targetId: uuid('target_id'),
    explorerBinding: bytea('explorer_binding'),
  };
}

function registeredClient() {
  return {
    clientId: text('client_id').notNull(),
    scopeId: text('scope_id').notNull(),
    registrationId: text('registration_id').notNull(),
  };
}

// The limited verified login records no ordinary workbench session or wallet RPC authority.
export const explorerVerifiedLogins = control
  .table(
    'explorer_verified_login',
    {
      loginRef: uuid('login_ref').primaryKey(),
      identitySubjectId: uuid('identity_subject_id').notNull(),
      participantId: uuid('participant_id').notNull(),
      principalId: uuid('principal_id').notNull(),
      credentialId: uuid('credential_id').notNull(),
      credentialRevision: unsigned('credential_revision').notNull(),
      verifiedAt: time('verified_at').notNull(),
      expiresAt: time('expires_at').notNull(),
      endedAt: time('ended_at'),
    },
    (table) => [
      identityOnlyPolicy(),
      foreignKey({
        name: 'explorer_login_subject_fk',
        columns: [table.identitySubjectId],
        foreignColumns: [identitySubjects.identitySubjectId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'explorer_login_membership_fk',
        columns: [table.principalId],
        foreignColumns: [participantMemberships.membershipId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'explorer_login_credential_scope_fk',
        columns: [table.participantId, table.principalId, table.credentialId],
        foreignColumns: [
          credentials.participantId,
          credentials.principalId,
          credentials.credentialId,
        ],
      }).onDelete('restrict'),
      check('explorer_login_credential_revision_ck', sql`${table.credentialRevision} > 0`),
      check('explorer_login_expiry_ck', sql`${table.expiresAt} > ${table.verifiedAt}`),
      index('explorer_login_expiry_idx').on(table.expiresAt),
    ],
  )
  .enableRLS();

// Transitions use compare-and-set predicates in the store. The database rejects
// partial viewer contexts and code records even before the flow is consumed.
export const explorerLoginFlows = control
  .table(
    'explorer_login_flow',
    {
      flowId: bytea('flow_id').primaryKey(),
      custodyDigest: bytea('custody_digest').notNull(),
      csrfDigest: bytea('csrf_digest').notNull(),
      ...registeredClient(),
      redirectUri: text('redirect_uri').notNull(),
      stateSealed: bytea('state_sealed').notNull(),
      pkceS256: text('pkce_s256').notNull(),
      createdAt: time('created_at').notNull(),
      expiresAt: time('expires_at').notNull(),
      loginRef: uuid('login_ref'),
      ...viewerContext(),
      codeDigest: bytea('code_digest').unique(),
      codeExpiresAt: time('code_expires_at'),
      consumedAt: time('consumed_at'),
      endedAt: time('ended_at'),
    },
    (table) => [
      identityOnlyPolicy(),
      foreignKey({
        name: 'explorer_flow_login_fk',
        columns: [table.loginRef],
        foreignColumns: [explorerVerifiedLogins.loginRef],
      }).onDelete('restrict'),
      foreignKey({
        name: 'explorer_flow_principal_scope_fk',
        columns: [table.participantId, table.principalId],
        foreignColumns: [principals.participantId, principals.principalId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'explorer_flow_privacy_scope_fk',
        columns: [table.participantId, table.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }).onDelete('restrict'),
      check(
        'explorer_flow_digests_ck',
        sql`octet_length(${table.flowId}) = 32
    and octet_length(${table.custodyDigest}) = 32 and octet_length(${table.csrfDigest}) = 32`,
      ),
      check(
        'explorer_flow_viewer_context_ck',
        sql`
    num_nonnulls(${table.loginRef}, ${table.identitySubjectId}, ${table.participantId}, ${table.principalId},
      ${table.privacyDomainId}, ${table.targetId}, ${table.explorerBinding}) in (0, 7)
    and (${table.explorerBinding} is null or octet_length(${table.explorerBinding}) = 32)`,
      ),
      check('explorer_flow_expiry_ck', sql`${table.expiresAt} > ${table.createdAt}`),
      check(
        'explorer_flow_code_ck',
        sql`
    ((${table.codeDigest} is null) = (${table.codeExpiresAt} is null))
    and (${table.codeDigest} is null or (${table.loginRef} is not null and octet_length(${table.codeDigest}) = 32
      and ${table.codeExpiresAt} <= ${table.expiresAt}))
    and (${table.consumedAt} is null or ${table.codeDigest} is not null)`,
      ),
      index('explorer_flow_expiry_idx').on(table.expiresAt),
      index('explorer_flow_login_idx').on(table.loginRef),
    ],
  )
  .enableRLS();

export const explorerAuthorizations = control
  .table(
    'explorer_authorization',
    {
      sid: uuid('sid').primaryKey(),
      refreshDigest: bytea('refresh_digest').notNull().unique(),
      ...registeredClient(),
      ...viewerContext(),
      loginRef: uuid('login_ref').notNull(),
      chainId: unsigned('chain_id').notNull(),
      genesisHash: bytea('genesis_hash').notNull(),
      createdAt: time('created_at').notNull(),
      lastActivityAt: time('last_activity_at').notNull(),
      idleExpiresAt: time('idle_expires_at').notNull(),
      absoluteExpiresAt: time('absolute_expires_at').notNull(),
      endedAt: time('ended_at'),
    },
    (table) => [
      identityOnlyPolicy(),
      foreignKey({
        name: 'explorer_auth_login_fk',
        columns: [table.loginRef],
        foreignColumns: [explorerVerifiedLogins.loginRef],
      }).onDelete('restrict'),
      foreignKey({
        name: 'explorer_auth_principal_scope_fk',
        columns: [table.participantId, table.principalId],
        foreignColumns: [principals.participantId, principals.principalId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'explorer_auth_privacy_scope_fk',
        columns: [table.participantId, table.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }).onDelete('restrict'),
      check(
        'explorer_auth_viewer_context_ck',
        sql`
    num_nonnulls(${table.identitySubjectId}, ${table.participantId}, ${table.principalId},
      ${table.privacyDomainId}, ${table.targetId}, ${table.explorerBinding}) = 6
    and octet_length(${table.explorerBinding}) = 32`,
      ),
      check(
        'explorer_auth_digests_ck',
        sql`octet_length(${table.refreshDigest}) = 32
    and octet_length(${table.genesisHash}) = 32`,
      ),
      check(
        'explorer_auth_chain_ck',
        sql`${table.chainId} > 0 and ${table.chainId} <= 18446744073709551615`,
      ),
      check(
        'explorer_auth_expiry_ck',
        sql`${table.createdAt} <= ${table.lastActivityAt}
    and ${table.lastActivityAt} < ${table.idleExpiresAt} and ${table.idleExpiresAt} <= ${table.absoluteExpiresAt}`,
      ),
      index('explorer_auth_login_idx').on(table.loginRef),
      index('explorer_auth_expiry_idx').on(table.absoluteExpiresAt),
    ],
  )
  .enableRLS();
