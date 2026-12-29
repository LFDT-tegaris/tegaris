import { sql } from 'drizzle-orm';
import { check, foreignKey, jsonb, unique, uuid } from 'drizzle-orm/pg-core';

import { authorityEnvelopes, assignments } from './authority.js';
import { control, participantIsolationPolicy } from './common.js';
import { participantInvitations } from './invitations.js';
import { participantAdministrationRoots } from './participant-administration-root.js';

/** Provenance of a role grant created by a verified, approved invitation. */
export const participantRoleGrants = control
  .table(
    'participant_role_grant',
    {
      envelopeId: uuid('envelope_id').primaryKey(),
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      invitationId: uuid('invitation_id').notNull(),
      assignmentId: uuid('assignment_id').notNull(),
      rootId: uuid('root_id').notNull(),
      membershipId: uuid('membership_id').notNull(),
      document: jsonb('document').notNull(),
    },
    (table) => [
      unique('participant_role_grant_invitation_uq').on(table.participantId, table.invitationId),
      unique('participant_role_grant_assignment_uq').on(table.participantId, table.assignmentId),
      foreignKey({
        name: 'participant_role_grant_envelope_fk',
        columns: [table.participantId, table.envelopeId],
        foreignColumns: [authorityEnvelopes.participantId, authorityEnvelopes.authorityEnvelopeId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_grant_assignment_fk',
        columns: [table.participantId, table.assignmentId],
        foreignColumns: [assignments.participantId, assignments.assignmentId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_grant_invitation_fk',
        columns: [table.participantId, table.privacyDomainId, table.invitationId],
        foreignColumns: [
          participantInvitations.participantId,
          participantInvitations.privacyDomainId,
          participantInvitations.invitationId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_grant_root_fk',
        columns: [table.rootId],
        foreignColumns: [participantAdministrationRoots.rootId],
      }).onDelete('restrict'),
      check('participant_role_grant_document_ck', sql`jsonb_typeof(${table.document})='object'`),
      participantIsolationPolicy(table.participantId),
    ],
  )
  .enableRLS();
