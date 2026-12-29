import { sql } from 'drizzle-orm';
import { check, foreignKey, jsonb, timestamp, uuid } from 'drizzle-orm/pg-core';

import { bytea, control, participantIsolationPolicy } from './common.js';
import { participantBootstrapCustody } from './participant-bootstrap.js';

/** Signed, Participant-bound grant ceiling established by the two-person handoff. */
export const participantAdministrationRoots = control
  .table(
    'participant_administration_root',
    {
      participantId: uuid('participant_id').primaryKey(),
      mandateId: uuid('mandate_id').notNull(),
      rootId: uuid('root_id').notNull().unique(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      document: jsonb('document').notNull(),
      semanticCbor: bytea('semantic_cbor').notNull(),
      semanticDigest: bytea('semantic_digest').notNull().unique(),
      coseSign1: bytea('cose_sign1').notNull(),
      createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
        .notNull()
        .default(sql`clock_timestamp()`),
    },
    (table) => [
      foreignKey({
        name: 'participant_administration_root_custody_fk',
        columns: [table.participantId, table.mandateId],
        foreignColumns: [
          participantBootstrapCustody.participantId,
          participantBootstrapCustody.mandateId,
        ],
      }).onDelete('restrict'),
      check(
        'participant_administration_root_digest_ck',
        sql`octet_length(${table.semanticDigest})=32 and ${table.semanticDigest}=sha256(${table.semanticCbor}) and octet_length(${table.coseSign1})>0`,
      ),
      participantIsolationPolicy(table.participantId),
    ],
  )
  .enableRLS();
