import { sql } from 'drizzle-orm';
import { check, foreignKey, jsonb, primaryKey, text, unique, uuid } from 'drizzle-orm/pg-core';
import { configurationWork, runtimeTargets } from '../schema.js';
import {
  evidenceControlSchema as control,
  evidenceBytes as bytes,
  evidenceOrdinal as ordinal,
  evidenceTimestamp as time,
  evidenceScopePolicies as scoped,
} from '../../evidence/schema.js';

/** Immutable native effects for data-only descendants of approved policy work.
 * A row is neither an approval nor independently observed request readiness. */
export const runtimeDataRefreshObservations = control
  .table(
    'runtime_data_refresh_observation',
    {
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id').notNull(),
      runtimeTargetId: uuid('runtime_target_id').notNull(),
      refreshId: uuid('runtime_data_refresh_id').notNull(),
      originalWorkId: uuid('original_work_id').notNull(),
      capsuleGeneration: ordinal('capsule_generation').notNull(),
      predecessorDigest: text('predecessor_digest').notNull(),
      capsuleDigest: text('capsule_digest').notNull(),
      xdsVersionDigest: text('xds_version_digest').notNull(),
      identityManifestDigest: bytes('identity_manifest_digest').notNull(),
      ptvIndexDigest: bytes('ptv_index_digest'),
      capsuleValidUntilNs: ordinal('capsule_valid_until_ns').notNull(),
      signedCapsule: bytes('signed_capsule').notNull(),
      activationToken: bytes('activation_token').notNull(),
      activationReceipt: bytes('activation_receipt').notNull(),
      lineageCbor: bytes('lineage_cbor').notNull(),
      sourceProof: jsonb('source_proof').notNull(),
      observedAt: time('observed_at')
        .notNull()
        .default(sql`clock_timestamp()`),
    },
    (t) => [
      primaryKey({ columns: [t.participantId, t.privacyDomainId, t.refreshId] }),
      unique('runtime_data_refresh_digest_uq').on(t.runtimeTargetId, t.capsuleDigest),
      unique('runtime_data_refresh_generation_uq').on(t.runtimeTargetId, t.capsuleGeneration),
      foreignKey({
        name: 'runtime_data_refresh_work_fk',
        columns: [t.originalWorkId],
        foreignColumns: [configurationWork.configurationWorkId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'runtime_data_refresh_target_fk',
        columns: [t.participantId, t.privacyDomainId, t.runtimeTargetId],
        foreignColumns: [
          runtimeTargets.participantId,
          runtimeTargets.privacyDomainId,
          runtimeTargets.runtimeTargetId,
        ],
      }).onDelete('restrict'),
      check(
        'runtime_data_refresh_identity_ck',
        sql`${t.capsuleGeneration} between 1 and 18446744073709551615
          and ${t.capsuleValidUntilNs} between 1 and 18446744073709551615
          and ${t.capsuleDigest} ~ '^sha256:[0-9a-f]{64}$'
          and ${t.predecessorDigest} ~ '^sha256:[0-9a-f]{64}$'
          and ${t.xdsVersionDigest} ~ '^sha256:[0-9a-f]{64}$'
          and octet_length(${t.identityManifestDigest})=32 and octet_length(${t.ptvIndexDigest})=32`,
      ),
      check(
        'runtime_data_refresh_custody_size_ck',
        sql`octet_length(${t.signedCapsule}) between 1 and 1049600
          and octet_length(${t.activationToken}) between 1 and 8192
          and octet_length(${t.activationReceipt}) between 1 and 8192
          and octet_length(${t.lineageCbor}) between 1 and 1057792
          and jsonb_typeof(${t.sourceProof})='object'
          and octet_length(${t.sourceProof}::text)<=32768`,
      ),
      ...scoped(t),
    ],
  )
  .enableRLS();
