import { readFile } from 'node:fs/promises';
import type { PoolClient } from 'pg';
import { z } from 'zod';
import { administrativeOperation, participantAdministrativeReads } from '@openpc/security-kernel';
import {
  participantAdministrationModel,
  participantSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';
import { createLocalIdentityRuntimeVerifier } from '../domain/identity-runtime-crypto.js';
import { verifyCurrentInitialParticipantAuthority } from '../domain/initial-participant-authority-verifier.js';
import type { BoundAuthority, GrantAuthority } from './authority-fence.js';

/** Verify a direct initial administrator for a server-registered Participant operation. */
export async function participantSuperAdminFenceEligible(
  client: PoolClient,
  participantId: string,
  authority: GrantAuthority | BoundAuthority,
): Promise<boolean> {
  const sessionBound = 'sessionId' in authority;
  if (sessionBound && !z.uuid().safeParse(authority.sessionId).success) return false;
  // Only previously captured envelope business authority may outlive its
  // browser session. New user commands still require their normal session fence.
  if (
    (!sessionBound &&
      !['ID-OP-ENVELOPE-CREATE', 'ID-OP-ENVELOPE-ACTIVATE'].includes(
        authority.catalogOperationId ?? '',
      )) ||
    !z.uuidv7().safeParse(authority.resourceId).success
  )
    return false;
  const action = await client.query<{ resource_type: string; operation_class: string }>(
    'select resource_type,operation_class from control.action_intent where action_intent_id=$1',
    [authority.actionIntentId],
  );
  const metadata = action.rows[0];
  const operation =
    metadata && authority.catalogOperationId
      ? administrativeOperation({
          catalogOperationId: authority.catalogOperationId,
          actionIntentId: authority.actionIntentId,
          resourceType: metadata.resource_type,
          operationClass: metadata.operation_class,
        })
      : undefined;
  const read =
    metadata && !authority.catalogOperationId && metadata.operation_class === 'READ'
      ? participantAdministrativeReads.find(
          (entry) =>
            entry.actionIntentId === authority.actionIntentId &&
            entry.resourceType === metadata.resource_type &&
            (!entry.collection || authority.resourceId === participantId),
        )
      : undefined;
  if (action.rowCount !== 1 || (operation?.context !== 'PARTICIPANT' && !read)) return false;
  const binding = await client.query(
    `select 1 from control.assignment assignment
     join control.authority_envelope envelope on envelope.participant_id=assignment.participant_id
       and envelope.authority_envelope_id=assignment.authority_envelope_id
       and envelope.principal_id=assignment.principal_id
       and envelope.bootstrap_mandate_id=assignment.bootstrap_mandate_id
     join control.participant_bootstrap_custody custody on custody.participant_id=assignment.participant_id
       and custody.mandate_id=assignment.bootstrap_mandate_id and custody.state='ACCEPTED'
     join control.participant_administration_root root on root.participant_id=custody.participant_id
       and root.mandate_id=custody.mandate_id and root.privacy_domain_id=$5::uuid
       and root.document->>'administratorClass'=$7 and root.document->>'administrationModel'=$8
     left join control.session session on session.participant_id=assignment.participant_id
       and session.principal_id=assignment.principal_id and session.session_id=$4
       and session.state='ACTIVE' and session.context_mode='PARTICIPANT'
       and session.privacy_domain_id=$5::uuid
     where assignment.participant_id=$1 and assignment.principal_id=$2 and assignment.assignment_id=$3
       and assignment.authority_envelope_id=$6 and assignment.bootstrap_mandate_id is not null
       and assignment.authority_group_id is null and assignment.onward_delegation_depth=0
       and ($4::uuid is null or session.session_id is not null)`,
    [
      participantId,
      authority.principalId,
      authority.assignmentId,
      sessionBound ? authority.sessionId : null,
      authority.privacyDomainId,
      authority.authorityEnvelopeId,
      participantSuperAdminAuthority,
      participantAdministrationModel,
    ],
  );
  if (binding.rowCount !== 1) return false;
  const files =
    process.env.IDENTITY_RUNTIME_TRUSTED_PUBLIC_KEY_FILES ??
    process.env.PARTICIPANT_IDENTITY_RUNTIME_TRUSTED_PUBLIC_KEY_FILES ??
    process.env.POLICY_IDENTITY_RUNTIME_TRUSTED_PUBLIC_KEY_FILES ??
    process.env.CONTROL_API_IDENTITY_RUNTIME_TRUSTED_PUBLIC_KEY_FILES;
  if (!files) throw new Error('Identity verification trust is unavailable');
  const verifier = createLocalIdentityRuntimeVerifier(
    await Promise.all(files.split(',').map((file) => readFile(file))),
  );
  if (
    !verifier.verifyInitialParticipantAuthority ||
    !verifier.verifyParticipantAdministrationRoot ||
    !verifier.verifyParticipantRoleGrant
  )
    throw new Error('Identity verification trust is incomplete');
  await verifyCurrentInitialParticipantAuthority(
    client,
    {
      verifyInitialParticipantAuthority: verifier.verifyInitialParticipantAuthority,
      verifyParticipantAdministrationRoot: verifier.verifyParticipantAdministrationRoot,
      verifyParticipantRoleGrant: verifier.verifyParticipantRoleGrant,
      verifyCanonicalAssertion: async (payload, signature) =>
        Boolean(await verifier.verifyCanonicalAssertion(payload, signature)),
    },
    {
      participantId,
      principalId: authority.principalId,
      envelopeId: authority.authorityEnvelopeId,
      assignmentId: authority.assignmentId,
    },
  );
  return true;
}
