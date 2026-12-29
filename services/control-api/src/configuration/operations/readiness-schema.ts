import { sql } from 'drizzle-orm';
import {
  bigint,
  boolean,
  customType,
  foreignKey,
  jsonb,
  primaryKey,
  text,
  uniqueIndex,
  uuid,
} from 'drizzle-orm/pg-core';
import { evidenceControlSchema as control } from '../../evidence/schema.js';
import { operationsGenerations, operationsInstallations } from './schema.js';

const roleOid = customType<{ data: number }>({ dataType: () => 'oid' });
const sourceScope = () => ({
  participantId: uuid('participant_id').notNull(),
  privacyDomainId: uuid('privacy_domain_id').notNull(),
  environmentId: text('environment_id').notNull(),
  requirementId: text('requirement_id').notNull(),
  publisher: roleOid('publisher').notNull(),
});

export const operationsSourceOwners = control
  .table(
    'operations_source_owner',
    {
      ...sourceScope(),
      enrollmentId: uuid('enrollment_id')
        .notNull()
        .default(sql`uuidv7()`),
    },
    (t) => [
      primaryKey({ columns: [t.environmentId, t.requirementId] }),
      foreignKey({
        name: 'operations_source_installation_fk',
        columns: [t.participantId, t.privacyDomainId, t.environmentId],
        foreignColumns: [
          operationsInstallations.participantId,
          operationsInstallations.privacyDomainId,
          operationsInstallations.environmentId,
        ],
      }),
    ],
  )
  .enableRLS();

export const operationsSourceRecords = control
  .table(
    'operations_source_record',
    {
      ...sourceScope(),
      generationId: uuid('generation_id').notNull(),
      enrollmentId: uuid('enrollment_id').notNull(),
      sourceDigest: text('source_digest').notNull(),
      original: jsonb('original').notNull(),
      validUntilMs: bigint('valid_until_ms', { mode: 'bigint' }).notNull(),
      withdrawn: boolean('withdrawn').notNull().default(false),
    },
    (t) => [
      primaryKey({ columns: [t.environmentId, t.generationId, t.requirementId, t.sourceDigest] }),
      foreignKey({
        name: 'operations_source_generation_fk',
        columns: [t.participantId, t.privacyDomainId, t.environmentId, t.generationId],
        foreignColumns: [
          operationsGenerations.participantId,
          operationsGenerations.privacyDomainId,
          operationsGenerations.environmentId,
          operationsGenerations.generationId,
        ],
      }),
      uniqueIndex('operations_one_live_source')
        .on(t.environmentId, t.generationId, t.requirementId)
        .where(sql`not ${t.withdrawn}`),
    ],
  )
  .enableRLS();
