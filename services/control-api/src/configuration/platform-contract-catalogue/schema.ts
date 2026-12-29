import { sql } from 'drizzle-orm';
import {
  bigint,
  check,
  foreignKey,
  jsonb,
  pgPolicy,
  text,
  timestamp,
  unique,
  uuid,
  type AnyPgColumn,
} from 'drizzle-orm/pg-core';
import {
  control,
  controlOwnerRole,
  controlRuntimeRole,
  controlPlatformRuntimeRole,
  controlWorkerRole,
  controlReaderRole,
  bytea,
} from '../../../../identity-service/src/db/schema/common.js';
import { platformContexts } from '../../../../identity-service/src/db/schema/platform-context.js';
import { privacyDomains } from '../../../../identity-service/src/db/schema/participants.js';
import { abiArtifacts, logicalContracts, runtimeBindings } from '../schema.js';

const key = (name: string) =>
  uuid(name)
    .primaryKey()
    .default(sql`uuidv7()`);
const created = () =>
  timestamp('created_at', { withTimezone: true, precision: 6, mode: 'string' })
    .notNull()
    .default(sql`clock_timestamp()`);
const revision = () =>
  bigint('revision', { mode: 'bigint' })
    .notNull()
    .default(sql`1`);
const root = () => uuid('platform_context_id').notNull();
const rootForeignKey = (name: string, column: AnyPgColumn) =>
  foreignKey({
    name,
    columns: [column],
    foreignColumns: [platformContexts.platformContextId],
  }).onDelete('restrict');
const digest = (name: string, value: unknown) =>
  check(name, sql`${value} ~ '^sha256:[0-9a-f]{64}$'`);

/** SQL scope only. The command owner must separately retain the authenticated
 * Platform grant, independent approval and step-up before binding this scope.
 * Participant requests never receive the canonical Root binding. */
// Set transaction-locally only after the existing current Platform authority
// fence returns this context. Avoid recursive envelope/Platform RLS expansion.
const platformScope = (
  context: unknown,
) => sql`current_setting('openpc.context_mode',true)='PARTICIPANT'
  and ${context}::text=current_setting('openpc.platform_catalogue_context_id',true)`;
const platformPolicy = (context: unknown) =>
  pgPolicy('platform_catalogue_scope', {
    for: 'all',
    to: [controlOwnerRole, controlRuntimeRole, controlPlatformRuntimeRole],
    using: platformScope(context),
    withCheck: platformScope(context),
  });
const recipientRead = (participant: unknown, privacy: unknown) =>
  pgPolicy('allocation_recipient_read', {
    for: 'select',
    to: [controlRuntimeRole, controlWorkerRole, controlReaderRole, controlOwnerRole],
    using: sql`openpc.matches_participant(${participant}) and openpc.matches_privacy(${privacy})`,
  });
const immutablePlatformPolicies = (context: unknown) => [
  pgPolicy('platform_catalogue_read', {
    for: 'select',
    to: [controlOwnerRole, controlRuntimeRole, controlPlatformRuntimeRole],
    using: platformScope(context),
  }),
  pgPolicy('platform_catalogue_insert', {
    for: 'insert',
    to: [controlOwnerRole, controlRuntimeRole, controlPlatformRuntimeRole],
    withCheck: platformScope(context),
  }),
];

export const platformContracts = control
  .table(
    'platform_contract',
    {
      platformContractId: key('platform_contract_id'),
      platformContextId: root(),
      logicalName: text('logical_name').notNull(),
      displayName: text('display_name').notNull(),
      state: text('state').notNull().default('ACTIVE'),
      revision: revision(),
      createdAt: created(),
    },
    (t) => [
      unique('platform_contract_scope_id_uq').on(t.platformContextId, t.platformContractId),
      rootForeignKey('platform_contract_context_fk', t.platformContextId),
      unique('platform_contract_scope_name_uq').on(t.platformContextId, t.logicalName),
      check(
        'platform_contract_name_ck',
        sql`length(${t.displayName}) between 1 and 256 and length(${t.logicalName}) between 1 and 256`,
      ),
      check(
        'platform_contract_state_ck',
        sql`${t.state} in ('ACTIVE','QUARANTINED','RETIRED') and ${t.revision}>0`,
      ),
      platformPolicy(t.platformContextId),
    ],
  )
  .enableRLS();

/** Immutable original source and canonical ABI bytes, shared by versioned
 * bindings. Participant projections preserve these bytes and digests. */
export const platformAbiArtifacts = control
  .table(
    'platform_abi_artifact',
    {
      platformAbiArtifactId: key('platform_abi_artifact_id'),
      platformContextId: root(),
      canonicalAbi: jsonb('canonical_abi').notNull(),
      canonicalAbiBytes: bytea('canonical_abi_bytes').notNull(),
      abiDigest: text('abi_digest').notNull(),
      sourceDocument: bytea('source_document').notNull(),
      sourceDigest: text('source_digest').notNull(),
      provenance: jsonb('provenance').notNull(),
      createdAt: created(),
    },
    (t) => [
      unique('platform_abi_scope_id_uq').on(t.platformContextId, t.platformAbiArtifactId),
      rootForeignKey('platform_abi_context_fk', t.platformContextId),
      unique('platform_abi_scope_digest_uq').on(t.platformContextId, t.abiDigest),
      check(
        'platform_abi_bytes_ck',
        sql`octet_length(${t.canonicalAbiBytes}) between 1 and 4194304
    and jsonb_typeof(${t.canonicalAbi})='array'
    and ${t.abiDigest}='sha256:'||encode(sha256(${t.canonicalAbiBytes}),'hex')
    and octet_length(${t.sourceDocument}) between 1 and 4194304
    and ${t.sourceDigest}='sha256:'||encode(sha256(${t.sourceDocument}),'hex')`,
      ),
      digest('platform_abi_digest_ck', t.abiDigest),
      digest('platform_abi_source_digest_ck', t.sourceDigest),
      ...immutablePlatformPolicies(t.platformContextId),
    ],
  )
  .enableRLS();

export const platformContractVersions = control
  .table(
    'platform_contract_version',
    {
      platformContractVersionId: key('platform_contract_version_id'),
      platformContextId: root(),
      platformContractId: uuid('platform_contract_id').notNull(),
      platformAbiArtifactId: uuid('platform_abi_artifact_id').notNull(),
      versionLabel: text('version_label').notNull(),
      // The existing ABI-bound runtime binding parser owns this exact immutable
      // network/address/code/proxy document; it contains no deployment authority.
      binding: jsonb('binding').notNull(),
      bindingDigest: text('binding_digest').notNull(),
      state: text('state').notNull().default('ACTIVE'),
      revision: revision(),
      createdAt: created(),
    },
    (t) => [
      unique('platform_version_scope_id_uq').on(t.platformContextId, t.platformContractVersionId),
      rootForeignKey('platform_version_context_fk', t.platformContextId),
      unique('platform_version_label_uq').on(
        t.platformContextId,
        t.platformContractId,
        t.versionLabel,
      ),
      foreignKey({
        name: 'platform_version_contract_fk',
        columns: [t.platformContextId, t.platformContractId],
        foreignColumns: [platformContracts.platformContextId, platformContracts.platformContractId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'platform_version_abi_fk',
        columns: [t.platformContextId, t.platformAbiArtifactId],
        foreignColumns: [
          platformAbiArtifacts.platformContextId,
          platformAbiArtifacts.platformAbiArtifactId,
        ],
      }).onDelete('restrict'),
      check(
        'platform_version_state_ck',
        sql`${t.state} in ('ACTIVE','QUARANTINED','RETIRED') and ${t.revision}>0
    and length(${t.versionLabel}) between 1 and 64 and jsonb_typeof(${t.binding})='object'`,
      ),
      digest('platform_version_binding_digest_ck', t.bindingDigest),
      platformPolicy(t.platformContextId),
    ],
  )
  .enableRLS();

export const platformContractAllocations = control
  .table(
    'platform_contract_allocation',
    {
      allocationId: key('allocation_id'),
      platformContextId: root(),
      platformContractVersionId: uuid('platform_contract_version_id').notNull(),
      recipientParticipantId: uuid('recipient_participant_id').notNull(),
      recipientPrivacyDomainId: uuid('recipient_privacy_domain_id').notNull(),
      methodSignatures: text('method_signatures').array().notNull(),
      eventSignatures: text('event_signatures').array().notNull(),
      state: text('state').notNull().default('ACTIVE'),
      revision: revision(),
      createdAt: created(),
    },
    (t) => [
      unique('platform_allocation_scope_id_uq').on(
        t.platformContextId,
        t.recipientParticipantId,
        t.recipientPrivacyDomainId,
        t.allocationId,
      ),
      rootForeignKey('platform_allocation_context_fk', t.platformContextId),
      unique('platform_allocation_version_recipient_uq').on(
        t.platformContractVersionId,
        t.recipientParticipantId,
        t.recipientPrivacyDomainId,
      ),
      foreignKey({
        name: 'platform_allocation_version_fk',
        columns: [t.platformContextId, t.platformContractVersionId],
        foreignColumns: [
          platformContractVersions.platformContextId,
          platformContractVersions.platformContractVersionId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'platform_allocation_recipient_fk',
        columns: [t.recipientParticipantId, t.recipientPrivacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }).onDelete('restrict'),
      check(
        'platform_allocation_state_ck',
        sql`${t.state} in ('ACTIVE','REVOKED') and ${t.revision}>0`,
      ),
      check(
        'platform_allocation_selection_ck',
        sql`cardinality(${t.methodSignatures})<=4096 and cardinality(${t.eventSignatures})<=4096
    and array_position(${t.methodSignatures},null) is null and array_position(${t.eventSignatures},null) is null`,
      ),
      platformPolicy(t.platformContextId),
      recipientRead(t.recipientParticipantId, t.recipientPrivacyDomainId),
    ],
  )
  .enableRLS();

/** Maps existing scoped IDs; it never substitutes a cross-tenant contract FK. */
export const platformContractProjections = control
  .table(
    'platform_contract_projection',
    {
      allocationId: uuid('allocation_id').primaryKey(),
      platformContextId: root(),
      recipientParticipantId: uuid('recipient_participant_id').notNull(),
      recipientPrivacyDomainId: uuid('recipient_privacy_domain_id').notNull(),
      logicalContractId: uuid('logical_contract_id').notNull(),
      abiArtifactId: uuid('abi_artifact_id').notNull(),
      runtimeBindingId: uuid('runtime_binding_id').notNull(),
      createdAt: created(),
    },
    (t) => [
      unique('platform_projection_binding_uq').on(
        t.recipientParticipantId,
        t.recipientPrivacyDomainId,
        t.runtimeBindingId,
      ),
      rootForeignKey('platform_projection_context_fk', t.platformContextId),
      foreignKey({
        name: 'platform_projection_allocation_fk',
        columns: [
          t.platformContextId,
          t.recipientParticipantId,
          t.recipientPrivacyDomainId,
          t.allocationId,
        ],
        foreignColumns: [
          platformContractAllocations.platformContextId,
          platformContractAllocations.recipientParticipantId,
          platformContractAllocations.recipientPrivacyDomainId,
          platformContractAllocations.allocationId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'platform_projection_logical_fk',
        columns: [t.recipientParticipantId, t.recipientPrivacyDomainId, t.logicalContractId],
        foreignColumns: [
          logicalContracts.participantId,
          logicalContracts.privacyDomainId,
          logicalContracts.logicalContractId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'platform_projection_abi_fk',
        columns: [t.recipientParticipantId, t.recipientPrivacyDomainId, t.abiArtifactId],
        foreignColumns: [
          abiArtifacts.participantId,
          abiArtifacts.privacyDomainId,
          abiArtifacts.abiArtifactId,
        ],
      }).onDelete('restrict'),
      foreignKey({
        name: 'platform_projection_binding_fk',
        columns: [t.recipientParticipantId, t.recipientPrivacyDomainId, t.runtimeBindingId],
        foreignColumns: [
          runtimeBindings.participantId,
          runtimeBindings.privacyDomainId,
          runtimeBindings.runtimeBindingId,
        ],
      }).onDelete('restrict'),
      platformPolicy(t.platformContextId),
      recipientRead(t.recipientParticipantId, t.recipientPrivacyDomainId),
    ],
  )
  .enableRLS();
