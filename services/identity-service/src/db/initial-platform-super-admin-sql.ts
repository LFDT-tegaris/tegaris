import {
  platformAdministrationModel,
  platformSuperAdminAuthority,
} from '../../../../packages/security-kernel/src/administrative-authority-classes.js';
import { platformProvisioningResourceScope } from '../domain/platform-provisioning-scope.js';

/**
 * Select only the direct initial Platform binding. The caller must establish
 * exact Platform operation context and verify the signed grant before use.
 * Placeholders are the shared policy-authority selector's parameters.
 */
export const initialPlatformSuperAdminSelectionSql = `($9 and assignment.principal_id=$5
  and assignment.role_id is null and assignment.authority_group_id is null
  and assignment.onward_delegation_depth=0 and exists (
    select 1 from control.platform_initial_installation initial
    join control.platform_initial_operator operator on operator.installation_id=initial.installation_id
      and operator.participant_id=initial.participant_id and operator.principal_id=$5
      and operator.state='ENROLLED'
    join control.authority_envelope initial_envelope on initial_envelope.participant_id=assignment.participant_id
      and initial_envelope.authority_envelope_id=assignment.authority_envelope_id
      and initial_envelope.principal_id=$5 and initial_envelope.representation='LEGACY'
      and initial_envelope.platform_context_id=initial.platform_context_id
      and initial_envelope.resource_ids=array['${platformProvisioningResourceScope}']::text[]
    join control.session initial_session on initial_session.participant_id=initial.participant_id
      and initial_session.principal_id=$5 and initial_session.session_id=$6
      and initial_session.state='ACTIVE' and initial_session.context_mode='PLATFORM'
      and initial_session.privacy_domain_id is null
    where initial.participant_id=$1 and initial.state='ACTIVE'
      and initial.document->>'authorityClass'='${platformSuperAdminAuthority}'
      and initial.document->>'platformAuthorityModel'='${platformAdministrationModel}'
  ))`;

/** A Platform-owned target must be an explicit canonical UUID. */
export function initialPlatformSuperAdminTargetSql(target: '$4' | '$11'): string {
  return `(${initialPlatformSuperAdminSelectionSql} and ${target}::text ~
    '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')`;
}
