import { sql } from 'drizzle-orm';
import { check, foreignKey, jsonb, unique, uuid } from 'drizzle-orm/pg-core';

import { assignments, authorityEnvelopes } from './authority.js';
import { control, participantIsolationPolicy } from './common.js';
import { participantAdministrationRoots } from './participant-administration-root.js';
import { principals, privacyDomains } from './participants.js';
import { mutationCandidates } from './workflow.js';

/** Immutable provenance for an approved role assigned to an existing member. */
export const participantRoleAssignmentAuthorities = control
  .table(
    'participant_role_assignment_authority',
    {
      envelopeId: uuid('envelope_id').primaryKey(),
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      assignmentId: uuid('assignment_id').notNull(),
      rootId: uuid('root_id').notNull(),
      membershipId: uuid('membership_id').notNull(),
      candidateId: uuid('candidate_id').notNull(),
      operationId: uuid('operation_id').notNull(),
      document: jsonb('document').notNull(),
    },
    (table) => [
      unique('participant_role_assignment_authority_assignment_uq').on(
        table.participantId,
        table.assignmentId,
      ),
      unique('participant_role_assignment_authority_operation_uq').on(
        table.participantId,
        table.operationId,
      ),
      foreignKey({
        name: 'participant_role_assignment_authority_envelope_fk',
        columns: [table.participantId, table.envelopeId],
        foreignColumns: [authorityEnvelopes.participantId, authorityEnvelopes.authorityEnvelopeId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_assignment_authority_assignment_fk',
        columns: [table.participantId, table.assignmentId],
        foreignColumns: [assignments.participantId, assignments.assignmentId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_assignment_authority_root_fk',
        columns: [table.rootId],
        foreignColumns: [participantAdministrationRoots.rootId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_assignment_authority_member_fk',
        columns: [table.participantId, table.membershipId],
        foreignColumns: [principals.participantId, principals.principalId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_assignment_authority_privacy_fk',
        columns: [table.participantId, table.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'participant_role_assignment_authority_candidate_fk',
        columns: [table.participantId, table.candidateId],
        foreignColumns: [mutationCandidates.participantId, mutationCandidates.mutationCandidateId],
      }).onDelete('restrict'),
      check(
        'participant_role_assignment_authority_document_ck',
        sql`jsonb_typeof(${table.document})='object'`,
      ),
      participantIsolationPolicy(table.participantId),
    ],
  )
  .enableRLS();
