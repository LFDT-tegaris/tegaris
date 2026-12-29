import { sql } from 'drizzle-orm';
import { check, foreignKey, pgPolicy, text, timestamp, unique, uuid } from 'drizzle-orm/pg-core';
import {
  bytea,
  control,
  controlRuntimeRole,
  controlPlatformRuntimeRole,
  controlWorkerRole,
  controlReaderRole,
} from './common.js';
import { principals, privacyDomains, sessions } from './participants.js';

/** SEM-145: immutable authentication facts, never a permission or step-up grant.
 * Platform-mode login belongs to the Participant's root audit privacy domain;
 * that custody scope does not select a Participant session context.
 */
export const authenticationOccurrences = control
  .table(
    'authentication_occurrence',
    {
      occurrenceId: uuid('occurrence_id').primaryKey(),
      participantId: uuid('participant_id').notNull(),
      privacyDomainId: uuid('privacy_domain_id'),
      principalId: uuid('principal_id').notNull(),
      sessionId: uuid('session_id'),
      operationId: uuid('operation_id').notNull(),
      method: text('method').notNull(),
      sourceId: uuid('source_id').notNull(),
      credentialId: uuid('credential_id').notNull(),
      contextMode: text('context_mode').notNull(),
      proofDigest: bytea('proof_digest').notNull(),
      occurredAt: timestamp('occurred_at', {
        withTimezone: true,
        precision: 6,
        mode: 'string',
      }).notNull(),
      receipt: bytea('receipt').notNull(),
      receiptDigest: bytea('receipt_digest').notNull(),
    },
    (t) => [
      unique('authentication_occurrence_source_uq').on(t.participantId, t.method, t.sourceId),
      foreignKey({
        name: 'authentication_occurrence_principal_fk',
        columns: [t.participantId, t.principalId],
        foreignColumns: [principals.participantId, principals.principalId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'authentication_occurrence_privacy_fk',
        columns: [t.participantId, t.privacyDomainId],
        foreignColumns: [privacyDomains.participantId, privacyDomains.privacyDomainId],
      }).onDelete('restrict'),
      foreignKey({
        name: 'authentication_occurrence_session_fk',
        columns: [t.participantId, t.sessionId],
        foreignColumns: [sessions.participantId, sessions.sessionId],
      }).onDelete('restrict'),
      check(
        'authentication_occurrence_method_ck',
        sql`${t.method} in ('OIDC_CODE_PKCE_S256','WEBAUTHN_ASSERTION','TLS13_MTLS')`,
      ),
      check(
        'authentication_occurrence_context_ck',
        sql`(${t.method}='TLS13_MTLS' and ${t.contextMode}='WORKLOAD' and ${t.sessionId} is null)
         or (${t.method}<>'TLS13_MTLS' and ${t.contextMode} in ('PLATFORM','PARTICIPANT') and ${t.sessionId} is not null)`,
      ),
      check(
        'authentication_occurrence_digest_ck',
        sql`octet_length(${t.proofDigest})=32 and octet_length(${t.receiptDigest})=32
    and sha256(${t.receipt})=${t.receiptDigest} and octet_length(${t.receipt}) between 1 and 4096`,
      ),
      // The producer is still unselected during OIDC login. A separate guarded
      // INSERT policy admits only its verified session's exact audit scope.
      pgPolicy('authentication_occurrence_insert', {
        for: 'insert',
        to: [controlRuntimeRole, controlPlatformRuntimeRole],
        withCheck: sql`openpc.matches_participant(${t.participantId})`,
      }),
      pgPolicy('authentication_occurrence_read', {
        for: 'select',
        to: [controlWorkerRole, controlReaderRole],
        using: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})`,
      }),
      // The verification transaction may validate only its own new receipt.
      // Platform login keeps INSERT-only access; historical receipts remain
      // behind their protected and preservation actions.
      pgPolicy('authentication_occurrence_step_up_source', {
        for: 'select',
        to: [controlRuntimeRole],
        using: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})
          and ${t.method}='WEBAUTHN_ASSERTION'
          and ${t.operationId}=openpc.current_operation_id()
          and current_setting('openpc.action_intent_id',true)='ACT-IDENTITY_UPDATE_STEP_UP-V1'`,
      }),
      // First self-enrollment reads only this session's minimized OIDC receipt.
      // It does not open historical authentication evidence to administration.
      pgPolicy('authentication_occurrence_initial_enrollment_source', {
        for: 'select',
        to: [controlRuntimeRole],
        using: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})
          and ${t.method}='OIDC_CODE_PKCE_S256' and ${t.contextMode}='PLATFORM'
          and ${t.sessionId}::text=current_setting('openpc.initial_enrollment_session_id',true)
          and ${t.principalId}::text=current_setting('openpc.initial_enrollment_principal_id',true)
          and current_setting('openpc.action_intent_id',true)='ACT-IDENTITY_UPDATE_STEP_UP-V1'
          and exists(select 1 from control.session s join control.principal p on p.participant_id=s.participant_id and p.principal_id=s.principal_id
            where s.participant_id=${t.participantId} and s.session_id=${t.sessionId} and s.principal_id=${t.principalId}
              and s.state='ACTIVE' and s.context_mode='PLATFORM' and s.authority_epoch=p.authority_epoch and p.state='ACTIVE' and p.kind='USER'
              and s.step_up_verified_at is null and s.idle_expires_at>clock_timestamp() and s.absolute_expires_at>clock_timestamp())`,
      }),
      pgPolicy('authentication_occurrence_protected_source', {
        for: 'select',
        to: [controlRuntimeRole],
        using: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})
          and current_setting('openpc.action_intent_id',true) in ('ACT-PROTECTED_PROOFS_READ_SOURCE-V1','ACT-PROTECTED_PROOFS_CREATE_RESOURCE-V1','ACT-EVIDENCE_RECORDS_READ_RESOURCE-V1',
            'ACT-PROTECTED_PROOFS_READ_COLLECTION-V1','ACT-EVIDENCE_DELETIONS_READ_RESOURCE-V1','ACT-EVIDENCE_DELETIONS_CREATE_RAW_BATCH-V1','ACT-EVIDENCE_DELETIONS_CREATE_PROJECTION_BATCH-V1')`,
      }),
      // Preservation examines the immutable, minimized authentication receipt;
      // protected assertion bytes remain behind their separate disclosure owner.
      pgPolicy('authentication_occurrence_preservation_source', {
        for: 'select',
        to: [controlRuntimeRole],
        using: sql`openpc.matches_participant(${t.participantId}) and openpc.matches_privacy(${t.privacyDomainId})
          and current_setting('openpc.action_intent_id',true) in (
            'ACT-EVIDENCE_HOLDS_READ_RESOURCE-V1','ACT-EVIDENCE_HOLDS_READ_COLLECTION-V1',
            'ACT-EVIDENCE_RECORDS_READ_COLLECTION-V1',
            'ACT-EVIDENCE_DELETIONS_CREATE_RESOURCE-V1','ACT-EVIDENCE_DELETIONS_CREATE_BATCH-V1',
            'ACT-EVIDENCE_DELETIONS_READ_RESOURCE-V1','ACT-EVIDENCE_DELETIONS_READ_COLLECTION-V1')`,
      }),
    ],
  )
  .enableRLS();
