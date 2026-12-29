import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  integer,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import { bytea, control, participantIsolationPolicy } from './common.js';
import { participantBootstrapCustody } from './participant-bootstrap.js';
import { participantInvitations } from './invitations.js';
import { credentials, mfaChallenges, principals, sessions } from './participants.js';

/** Per-person progress under the single Platform-approved bootstrap proposal. */
export const participantBootstrapInvitees = control
  .table(
    'participant_bootstrap_invitee',
    {
      invitationId: uuid('invitation_id').primaryKey(),
      mandateId: uuid('mandate_id').notNull(),
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      position: integer('position').notNull(),
      state: text('state').notNull().default('INVITED'),
      membershipId: uuid('membership_id'),
      sessionId: uuid('session_id'),
      credentialId: uuid('credential_id'),
      challengeId: uuid('challenge_id'),
      intentDigest: bytea('intent_digest'),
      challenge: text('challenge'),
      assertion: text('assertion'),
      confirmedAt: timestamp('confirmed_at', {
        withTimezone: true,
        mode: 'string',
      }),
      rowVersion: bigint('row_version', { mode: 'bigint' })
        .notNull()
        .default(sql`1`),
    },
    (table) => [
      uniqueIndex('bootstrap_invitee_current_position_uq')
        .on(table.mandateId, table.position)
        .where(sql`${table.state} <> 'CANCELLED'`),
      foreignKey({
        name: 'bootstrap_invitee_custody_fk',
        columns: [table.participantId, table.mandateId],
        foreignColumns: [
          participantBootstrapCustody.participantId,
          participantBootstrapCustody.mandateId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'bootstrap_invitee_invitation_fk',
        columns: [table.participantId, table.privacyDomainId, table.invitationId],
        foreignColumns: [
          participantInvitations.participantId,
          participantInvitations.privacyDomainId,
          participantInvitations.invitationId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'bootstrap_invitee_member_fk',
        columns: [table.participantId, table.membershipId],
        foreignColumns: [principals.participantId, principals.principalId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'bootstrap_invitee_session_fk',
        columns: [table.participantId, table.membershipId, table.sessionId],
        foreignColumns: [sessions.participantId, sessions.principalId, sessions.sessionId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'bootstrap_invitee_credential_fk',
        columns: [table.participantId, table.membershipId, table.credentialId],
        foreignColumns: [
          credentials.participantId,
          credentials.principalId,
          credentials.credentialId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'bootstrap_invitee_challenge_fk',
        columns: [table.participantId, table.membershipId, table.sessionId, table.challengeId],
        foreignColumns: [
          mfaChallenges.participantId,
          mfaChallenges.principalId,
          mfaChallenges.sessionId,
          mfaChallenges.mfaChallengeId,
        ],
      }).onDelete('restrict'),
      check('bootstrap_invitee_position_ck', sql`${table.position} in (1,2)`),
      check(
        'bootstrap_invitee_state_ck',
        sql`${table.state} in ('INVITED','CLAIM_PENDING','READY','ACTIVE','CANCELLED')`,
      ),
      check(
        'bootstrap_invitee_member_ck',
        sql`(${table.membershipId} is null)=(${table.sessionId} is null)
          and (${table.state} <> 'INVITED' or ${table.membershipId} is null)
          and (${table.state} not in ('CLAIM_PENDING','READY','ACTIVE') or ${table.membershipId} is not null)`,
      ),
      check(
        'bootstrap_invitee_proof_ck',
        sql`(${table.state} in ('READY','ACTIVE','CANCELLED') and ${table.membershipId} is not null
      and ${table.credentialId} is not null and ${table.challengeId} is not null and ${table.intentDigest} is not null
      and octet_length(${table.intentDigest})=32 and ${table.challenge} is not null and length(${table.challenge}) between 32 and 256
      and ${table.assertion} is not null and length(${table.assertion}) between 1 and 32768 and ${table.confirmedAt} is not null)
      or (${table.state} in ('INVITED','CLAIM_PENDING','CANCELLED') and ${table.credentialId} is null and ${table.challengeId} is null
      and ${table.intentDigest} is null and ${table.challenge} is null and ${table.assertion} is null and ${table.confirmedAt} is null)`,
      ),
      check('bootstrap_invitee_version_ck', sql`${table.rowVersion}>0`),
      participantIsolationPolicy(table.participantId),
    ],
  )
  .enableRLS();
