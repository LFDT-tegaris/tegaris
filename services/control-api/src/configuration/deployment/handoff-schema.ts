import { sql } from 'drizzle-orm';
import {
  check,
  customType,
  foreignKey,
  pgPolicy,
  pgRole,
  pgSchema,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';
import { deploymentAddressReservations } from './schema.js';

const bytea = customType<{ data: Buffer }>({ dataType: () => 'bytea' });
const worker = pgRole('openpc_control_worker', { inherit: false });
const readers = ['openpc_control_runtime', 'openpc_control_reader'].map((name) =>
  pgRole(name, { inherit: false }),
);

/** Immutable original handoff evidence, never permission for a replayed POST.
 * Assertions, keys and raw transactions remain with their existing owners. */
export const deploymentHandoffEnvelopes = pgSchema('control').table(
  'deployment_handoff_envelope',
  {
    attemptId: uuid('attempt_id').primaryKey(),
    commandId: uuid('command_id').notNull(),
    participantId: uuid('participant_id').notNull(),
    privacyDomainId: uuid('privacy_domain_id').notNull(),
    signedBytes: bytea('signed_bytes').notNull(),
    envelopeDigest: text('envelope_digest').notNull(),
    bodySourceDigest: text('body_source_digest').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true, precision: 3, mode: 'string' })
      .notNull()
      .default(sql`clock_timestamp()`),
  },
  (t) => [
    unique('deployment_handoff_command_uq').on(t.commandId),
    foreignKey({
      name: 'deployment_handoff_reservation_fk',
      columns: [t.attemptId],
      foreignColumns: [deploymentAddressReservations.attemptId],
    }).onDelete('restrict'),
    check('deployment_handoff_bytes_ck', sql`octet_length(${t.signedBytes}) between 1 and 8192`),
    check(
      'deployment_handoff_digest_ck',
      sql`${t.envelopeDigest}='sha256:'||encode(sha256(${t.signedBytes}),'hex') and ${t.bodySourceDigest} ~ '^sha256:[0-9a-f]{64}$'`,
    ),
    pgPolicy('deployment_handoff_scope', {
      for: 'all',
      to: [worker],
      using: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})`,
      withCheck: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})`,
    }),
    pgPolicy('deployment_handoff_read_scope', {
      for: 'select',
      to: readers,
      using: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId}) and openpc.current_action_intent_id() in ('ACT-DEPLOYMENT_SUBMISSIONS_READ_RESOURCE-V1','ACT-OPERATIONS_READ_OPERATION-V1')`,
    }),
  ],
);
