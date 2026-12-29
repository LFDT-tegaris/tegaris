import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  jsonb,
  pgPolicy,
  pgRole,
  primaryKey,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';

import {
  bytea,
  control,
  controlPlatformRuntimeRole,
  controlReaderRole,
  controlRuntimeRole,
  controlWorkerRole,
} from './common.js';
import {
  credentials,
  mfaChallenges,
  participants,
  privacyDomains,
  principals,
  sessions,
} from './participants.js';

export const platformInitialRuntimeRole = pgRole('openpc_platform_initial_runtime', {
  inherit: false,
});

/** One local installation root. Its signed document is not a business approval. */
export const platformInitialInstallations = control
  .table(
    'platform_initial_installation',
    {
      installationId: uuid('installation_id').primaryKey(),
      participantId: uuid('participant_id')
        .notNull()
        .references(() => participants.participantId),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      platformContextId: uuid('platform_context_id').notNull().unique(),
      environmentId: text('environment_id').notNull().unique(),
      document: jsonb('document').notNull(),
      semanticCbor: bytea('semantic_cbor').notNull(),
      semanticDigest: bytea('semantic_digest').notNull(),
      coseSign1: bytea('cose_sign1').notNull(),
      state: text('state').notNull().default('PREPARING'),
      expiresAt: timestamp('expires_at', { withTimezone: true, mode: 'string' }).notNull(),
      createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
        .notNull()
        .default(sql`clock_timestamp()`),
      activatedAt: timestamp('activated_at', { withTimezone: true, mode: 'string' }),
    },
    (table) => [
      unique('platform_initial_installation_scope_uq').on(
        table.installationId,
        table.participantId,
      ),
      foreignKey({
        name: 'platform_initial_installation_privacy_fk',
        columns: [table.participantId, table.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }),
      check(
        'platform_initial_installation_state_ck',
        sql`${table.state} in ('PREPARING','ACTIVE','CANCELLED')`,
      ),
      check(
        'platform_initial_installation_activation_ck',
        sql`(${table.state}='ACTIVE')=(${table.activatedAt} is not null)`,
      ),
      check(
        'platform_initial_installation_digest_ck',
        sql`octet_length(${table.semanticDigest})=32 and ${table.semanticDigest}=sha256(${table.semanticCbor}) and octet_length(${table.coseSign1})>0`,
      ),
      pgPolicy('platform_initial_installation_read', {
        for: 'select',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
      }),
      pgPolicy('platform_initial_installation_lock', {
        for: 'update',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
        withCheck: sql`false`,
      }),
      pgPolicy('platform_initial_installation_context_read', {
        for: 'select',
        to: [controlRuntimeRole, controlPlatformRuntimeRole, controlReaderRole, controlWorkerRole],
        using: sql`openpc.matches_participant(${table.participantId})`,
      }),
    ],
  )
  .enableRLS();

/** Operator identity is pending until its exact provider account is proved. */
export const platformInitialOperators = control
  .table(
    'platform_initial_operator',
    {
      installationId: uuid('installation_id').notNull(),
      participantId: uuid('participant_id').notNull(),
      principalId: uuid('principal_id').notNull(),
      state: text('state').notNull().default('PENDING'),
      sessionId: uuid('session_id').references(() => sessions.sessionId),
      sessionCustodyDigest: bytea('session_custody_digest'),
      oidcProof: jsonb('oidc_proof'),
      credentialId: uuid('credential_id').references(() => credentials.credentialId),
      provedAt: timestamp('proved_at', { withTimezone: true, mode: 'string' }),
      enrolledAt: timestamp('enrolled_at', { withTimezone: true, mode: 'string' }),
    },
    (table) => [
      primaryKey({ columns: [table.installationId, table.principalId] }),
      foreignKey({
        name: 'platform_initial_operator_installation_fk',
        columns: [table.installationId, table.participantId],
        foreignColumns: [
          platformInitialInstallations.installationId,
          platformInitialInstallations.participantId,
        ],
      }),
      foreignKey({
        name: 'platform_initial_operator_principal_fk',
        columns: [table.participantId, table.principalId],
        foreignColumns: [principals.participantId, principals.principalId],
      }),
      check(
        'platform_initial_operator_state_ck',
        sql`${table.state} in ('PENDING','PROVED','ENROLLED')`,
      ),
      check(
        'platform_initial_operator_proof_ck',
        sql`(${table.state}='PENDING' and ${table.sessionId} is null and ${table.sessionCustodyDigest} is null and ${table.oidcProof} is null and ${table.provedAt} is null and ${table.credentialId} is null and ${table.enrolledAt} is null) or (${table.state}='PROVED' and ${table.sessionId} is not null and octet_length(${table.sessionCustodyDigest})=32 and ${table.oidcProof} is not null and ${table.provedAt} is not null and ${table.credentialId} is null and ${table.enrolledAt} is null) or (${table.state}='ENROLLED' and ${table.sessionId} is not null and octet_length(${table.sessionCustodyDigest})=32 and ${table.oidcProof} is not null and ${table.provedAt} is not null and ${table.credentialId} is not null and ${table.enrolledAt} is not null)`,
      ),
      check(
        'platform_initial_operator_evidence_ck',
        sql`${table.oidcProof} is null or (jsonb_typeof(${table.oidcProof})='array' and jsonb_array_length(${table.oidcProof}) between 1 and 32)`,
      ),
      pgPolicy('platform_initial_operator_read', {
        for: 'select',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
      }),
      pgPolicy('platform_initial_operator_update', {
        for: 'update',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
        withCheck: sql`openpc.matches_participant(${table.participantId})`,
      }),
      pgPolicy('platform_initial_operator_context_read', {
        for: 'select',
        to: [controlRuntimeRole, controlPlatformRuntimeRole, controlReaderRole, controlWorkerRole],
        using: sql`openpc.matches_participant(${table.participantId})`,
      }),
    ],
  )
  .enableRLS();

/** Each verified assertion confirms one exact installation and provisioning policy. */
export const platformInitialConfirmations = control
  .table(
    'platform_initial_confirmation',
    {
      confirmationId: uuid('confirmation_id')
        .primaryKey()
        .default(sql`uuidv7()`),
      installationId: uuid('installation_id').notNull(),
      participantId: uuid('participant_id').notNull(),
      principalId: uuid('principal_id').notNull(),
      credentialId: uuid('credential_id')
        .notNull()
        .references(() => credentials.credentialId),
      challengeId: uuid('challenge_id')
        .notNull()
        .unique()
        .references(() => mfaChallenges.mfaChallengeId),
      intentDigest: bytea('intent_digest').notNull(),
      challenge: text('challenge').notNull(),
      assertion: text('assertion').notNull(),
      createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
        .notNull()
        .default(sql`clock_timestamp()`),
    },
    (table) => [
      foreignKey({
        name: 'platform_initial_confirmation_operator_fk',
        columns: [table.installationId, table.principalId],
        foreignColumns: [
          platformInitialOperators.installationId,
          platformInitialOperators.principalId,
        ],
      }).onDelete('restrict'),
      check('platform_initial_confirmation_digest_ck', sql`octet_length(${table.intentDigest})=32`),
      check(
        'platform_initial_confirmation_proof_ck',
        sql`length(${table.challenge}) between 32 and 256 and length(${table.assertion}) between 1 and 32768`,
      ),
      pgPolicy('platform_initial_confirmation_access', {
        for: 'all',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
        withCheck: sql`openpc.matches_participant(${table.participantId})`,
      }),
    ],
  )
  .enableRLS();
