import { sql } from 'drizzle-orm';
import { check, foreignKey, index, pgPolicy, text, timestamp, uuid } from 'drizzle-orm/pg-core';
import {
  bytea,
  control,
  controlRuntimeRole,
  controlPlatformRuntimeRole,
  controlReaderRole,
  controlWorkerRole,
} from './common.js';
import { platformContexts } from './platform-context.js';
import { participants, privacyDomains } from './participants.js';

/** Explicit runtime admissions. Immutable evidence; an expiry or Platform
 * epoch change makes it unavailable without rewriting the administrative root. */
export const platformRuntimeCeilings = control
  .table(
    'platform_runtime_ceiling',
    {
      ceilingId: uuid('ceiling_id').primaryKey(),
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      platformContextId: uuid('platform_context_id')
        .notNull()
        .references(() => platformContexts.platformContextId),
      platformEpoch: text('platform_epoch').notNull(),
      platformDigest: bytea('platform_digest').notNull(),
      targetParticipantId: uuid('target_participant_id')
        .notNull()
        .references(() => participants.participantId),
      targetPrivacyDomainId: uuid('target_privacy_domain_id').notNull(),
      predecessorId: uuid('predecessor_id').unique(),
      scopeCbor: bytea('scope_cbor').notNull(),
      admissionCbor: bytea('admission_cbor').notNull(),
      admissionDigest: bytea('admission_digest').notNull(),
      operationId: uuid('operation_id').notNull().unique(),
      validFrom: timestamp('valid_from', {
        withTimezone: true,
        precision: 6,
        mode: 'string',
      }).notNull(),
      validUntil: timestamp('valid_until', {
        withTimezone: true,
        precision: 6,
        mode: 'string',
      }).notNull(),
    },
    (t) => [
      // The owning INSERT guard forbids overlapping intervals, including
      // concurrent admissions. Expired signed history is retained.
      index('platform_runtime_ceiling_scope_interval_idx').on(
        t.platformContextId,
        t.targetParticipantId,
        t.targetPrivacyDomainId,
        t.validFrom,
        t.validUntil,
      ),
      foreignKey({
        name: 'platform_runtime_ceiling_owner_privacy_fk',
        columns: [t.participantId, t.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }),
      foreignKey({
        name: 'platform_runtime_ceiling_target_privacy_fk',
        columns: [t.targetParticipantId, t.targetPrivacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }),
      check(
        'platform_runtime_ceiling_bytes_ck',
        sql`octet_length(${t.scopeCbor}) between 1 and 60000 and octet_length(${t.admissionCbor}) between 1 and 65536 and octet_length(${t.platformDigest})=32 and octet_length(${t.admissionDigest})=32 and ${t.admissionDigest}=sha256(${t.admissionCbor})`,
      ),
      check(
        'platform_runtime_ceiling_validity_ck',
        sql`${t.validUntil}>${t.validFrom} and ${t.platformEpoch} ~ '^[1-9][0-9]{0,19}$'`,
      ),
      pgPolicy('runtime_ceiling_owner_insert', {
        for: 'insert',
        to: [controlRuntimeRole, controlPlatformRuntimeRole],
        withCheck: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})`,
      }),
      pgPolicy('runtime_ceiling_scoped_read', {
        for: 'select',
        to: [controlRuntimeRole, controlPlatformRuntimeRole, controlReaderRole, controlWorkerRole],
        using: sql`(openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})) or (openpc.matches_participant(${t.targetParticipantId}) and openpc.matches_privacy(${t.targetPrivacyDomainId}))`,
      }),
    ],
  )
  .enableRLS();
