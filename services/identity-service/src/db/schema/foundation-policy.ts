import { sql } from 'drizzle-orm';
import {
  check,
  foreignKey,
  jsonb,
  pgPolicy,
  text,
  timestamp,
  uniqueIndex,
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
  platformInitialInstallations,
  platformInitialOperators,
  platformInitialRuntimeRole,
} from './platform-initial-installation.js';
import { credentials, mfaChallenges } from './participants.js';

/** One immutable, installation-bound policy becomes effective only after the ceremony. */
export const foundationPolicies = control
  .table(
    'foundation_policy',
    {
      policyId: uuid('policy_id').primaryKey(),
      installationId: uuid('installation_id').notNull(),
      participantId: uuid('participant_id').notNull(),
      document: jsonb('document').notNull(),
      semanticCbor: bytea('semantic_cbor').notNull(),
      semanticDigest: bytea('semantic_digest').notNull(),
      coseSign1: bytea('cose_sign1').notNull(),
      state: text('state').notNull().default('PENDING'),
      createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
        .notNull()
        .default(sql`clock_timestamp()`),
      activatedAt: timestamp('activated_at', { withTimezone: true, mode: 'string' }),
      supersededAt: timestamp('superseded_at', { withTimezone: true, mode: 'string' }),
    },
    (table) => [
      foreignKey({
        name: 'foundation_policy_installation_fk',
        columns: [table.installationId, table.participantId],
        foreignColumns: [
          platformInitialInstallations.installationId,
          platformInitialInstallations.participantId,
        ],
      }).onDelete('restrict'),
      uniqueIndex('foundation_policy_active_installation_uq')
        .on(table.installationId)
        .where(sql`${table.state}='ACTIVE'`),
      check(
        'foundation_policy_state_ck',
        sql`${table.state} in ('PENDING','ACTIVE','SUPERSEDED','CANCELLED')`,
      ),
      check(
        'foundation_policy_activation_ck',
        sql`(${table.state} in ('ACTIVE','SUPERSEDED'))=(${table.activatedAt} is not null) and (${table.state}='SUPERSEDED')=(${table.supersededAt} is not null) and (${table.supersededAt} is null or ${table.supersededAt}>=${table.activatedAt})`,
      ),
      check(
        'foundation_policy_digest_ck',
        sql`octet_length(${table.semanticDigest})=32 and ${table.semanticDigest}=sha256(${table.semanticCbor}) and octet_length(${table.coseSign1})>0`,
      ),
      pgPolicy('foundation_policy_active_read', {
        for: 'select',
        to: [controlRuntimeRole, controlPlatformRuntimeRole, controlReaderRole, controlWorkerRole],
        using: sql`${table.state} in ('ACTIVE','SUPERSEDED')`,
      }),
      pgPolicy('foundation_policy_lock_only', {
        for: 'update',
        to: [controlRuntimeRole, controlPlatformRuntimeRole, controlReaderRole, controlWorkerRole],
        using: sql`${table.state}='ACTIVE'`,
        withCheck: sql`false`,
      }),
      pgPolicy('foundation_policy_lock_no_write', {
        as: 'restrictive',
        for: 'update',
        to: [controlRuntimeRole, controlPlatformRuntimeRole, controlReaderRole, controlWorkerRole],
        using: sql`true`,
        withCheck: sql`false`,
      }),
      pgPolicy('foundation_policy_ceremony_read', {
        for: 'select',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
      }),
      pgPolicy('foundation_policy_ceremony_update', {
        for: 'update',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
        withCheck: sql`openpc.matches_participant(${table.participantId})`,
      }),
      pgPolicy('foundation_policy_governed_insert', {
        for: 'insert',
        to: platformInitialRuntimeRole,
        withCheck: sql`openpc.matches_participant(${table.participantId})`,
      }),
    ],
  )
  .enableRLS();

/** A confirmation is attributable to one enrolled operator and one WebAuthn challenge. */
export const foundationPolicyConfirmations = control
  .table(
    'foundation_policy_confirmation',
    {
      confirmationId: uuid('confirmation_id')
        .primaryKey()
        .default(sql`uuidv7()`),
      policyId: uuid('policy_id').notNull(),
      installationId: uuid('installation_id').notNull(),
      participantId: uuid('participant_id').notNull(),
      principalId: uuid('principal_id').notNull(),
      credentialId: uuid('credential_id').notNull(),
      challengeId: uuid('challenge_id').notNull(),
      intentDigest: bytea('intent_digest').notNull(),
      challenge: text('challenge').notNull(),
      assertion: text('assertion').notNull(),
      createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
        .notNull()
        .default(sql`clock_timestamp()`),
    },
    (table) => [
      uniqueIndex('foundation_confirmation_challenge_uq').on(table.challengeId),
      foreignKey({
        name: 'foundation_confirmation_policy_fk',
        columns: [table.policyId],
        foreignColumns: [foundationPolicies.policyId],
      }),
      foreignKey({
        name: 'foundation_confirmation_credential_fk',
        columns: [table.credentialId],
        foreignColumns: [credentials.credentialId],
      }),
      foreignKey({
        name: 'foundation_confirmation_challenge_fk',
        columns: [table.challengeId],
        foreignColumns: [mfaChallenges.mfaChallengeId],
      }),
      foreignKey({
        name: 'foundation_confirmation_operator_fk',
        columns: [table.installationId, table.principalId],
        foreignColumns: [
          platformInitialOperators.installationId,
          platformInitialOperators.principalId,
        ],
      }).onDelete('restrict'),
      check('foundation_confirmation_digest_ck', sql`octet_length(${table.intentDigest})=32`),
      check(
        'foundation_confirmation_proof_ck',
        sql`length(${table.challenge}) between 32 and 256 and length(${table.assertion}) between 1 and 32768`,
      ),
      pgPolicy('foundation_confirmation_ceremony', {
        for: 'all',
        to: platformInitialRuntimeRole,
        using: sql`openpc.matches_participant(${table.participantId})`,
        withCheck: sql`openpc.matches_participant(${table.participantId})`,
      }),
    ],
  )
  .enableRLS();
