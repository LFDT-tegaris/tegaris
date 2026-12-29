import { sql } from 'drizzle-orm';
import { check, foreignKey, jsonb, primaryKey, text, uuid } from 'drizzle-orm/pg-core';
import { control, participantIsolationPolicy } from './common.js';
import { privacyDomains, principals } from './participants.js';
import { mutationCandidates } from './workflow.js';

/** Immutable evidence and encrypted maker custody for one exact creation request. */
export const participantCreationContinuations = control
  .table(
    'participant_creation_continuation',
    {
      candidateId: uuid('candidate_id')
        .notNull()
        .references(() => mutationCandidates.mutationCandidateId, {
          onDelete: 'restrict',
        }),
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      purpose: text('purpose').notNull(),
      principalId: uuid('principal_id').notNull(),
      authority: jsonb('authority').notNull(),
      encryptedReview: text('encrypted_review'),
    },
    (table) => [
      primaryKey({ columns: [table.candidateId, table.purpose] }),
      foreignKey({
        name: 'creation_continuation_candidate_fk',
        columns: [table.participantId, table.candidateId],
        foreignColumns: [mutationCandidates.participantId, mutationCandidates.mutationCandidateId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'creation_continuation_privacy_fk',
        columns: [table.participantId, table.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'creation_continuation_principal_fk',
        columns: [table.participantId, table.principalId],
        foreignColumns: [principals.participantId, principals.principalId],
      }).onDelete('restrict'),
      check('creation_continuation_purpose_ck', sql`${table.purpose} in ('MAKER','CHECKER')`),
      check(
        'creation_continuation_review_ck',
        sql`(${table.purpose}='MAKER' and ${table.encryptedReview} is not null and length(${table.encryptedReview}) between 80 and 65536) or (${table.purpose}='CHECKER' and ${table.encryptedReview} is null)`,
      ),
      participantIsolationPolicy(table.participantId),
    ],
  )
  .enableRLS();
