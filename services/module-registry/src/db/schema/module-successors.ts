import { sql } from 'drizzle-orm';
import { check, foreignKey, uuid } from 'drizzle-orm/pg-core';
import { control, bytea, auditTime, tenant, privacy } from './common.js';
import { moduleLifecycleEvaluations } from './index.js';

/** One immutable cohort is bound by the existing anchor operation's receipt. */
export const moduleSuccessorTransitions = control
  .table(
    'module_successor_transition',
    {
      operationId: uuid('operation_id').primaryKey(),
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      sourceDigest: bytea('source_digest').notNull(),
      successorDigest: bytea('successor_digest').notNull(),
      membersCbor: bytea('members_cbor').notNull(),
      membersDigest: bytea('members_digest').notNull(),
      preservationEvidence: bytea('preservation_evidence').notNull(),
      preservationDigest: bytea('preservation_digest').notNull(),
      comparisonEvidence: bytea('comparison_evidence').notNull(),
      comparisonDigest: bytea('comparison_digest').notNull(),
      createdAt: auditTime('created_at')
        .notNull()
        .default(sql`clock_timestamp()`),
    },
    (table) => [
      foreignKey({
        name: 'module_successor_transition_evaluation_fk',
        columns: [table.operationId],
        foreignColumns: [moduleLifecycleEvaluations.operationId],
      }).onDelete('restrict'),
      check(
        'module_successor_transition_digests_ck',
        sql`
    octet_length(${table.sourceDigest})=32 AND octet_length(${table.successorDigest})=32
    AND octet_length(${table.membersDigest})=32 AND ${table.membersDigest}=sha256(${table.membersCbor})
    AND octet_length(${table.preservationDigest})=32 AND ${table.preservationDigest}=sha256(${table.preservationEvidence})
    AND octet_length(${table.comparisonDigest})=32 AND ${table.comparisonDigest}=sha256(${table.comparisonEvidence})`,
      ),
      check(
        'module_successor_transition_size_ck',
        sql`
    octet_length(${table.membersCbor}) BETWEEN 1 AND 65536
    AND octet_length(${table.preservationEvidence}) BETWEEN 1 AND 65536
    AND octet_length(${table.comparisonEvidence}) BETWEEN 1 AND 65536`,
      ),
      tenant(table.participantId),
      privacy(table.participantId, table.privacyDomainId),
    ],
  )
  .enableRLS();
