import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { bindPolicyAuthoritySelectionSql } from '../../../identity-service/src/db/policy-authority-selection.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import type { PoolClient } from 'pg';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';
import { currentPlatformEnvelopeSql } from '../../../identity-service/src/db/current-platform-envelope.js';

/** Event reader discovery discloses identity/role/assignment metadata, not
 * module inventory. Each selected relationship needs its own current read path. */
function eventChoiceRead(
  resource: 'principal.principal_id' | 'role.authority_role_id' | 'assignment.assignment_id',
) {
  return `exists(select 1 from (${bindPolicyAuthoritySelectionSql(
    [
      '$1::uuid',
      '$2::uuid',
      `'${onboardingActions.readParticipant}'`,
      `${resource}::text`,
      '$8::uuid',
      '$9::uuid',
      'false',
      'false',
      'true',
      'null::text',
      'null::text',
    ],
    false,
  )}) event_reader_read)`;
}

export interface HumanSimulationChoice {
  readonly identitySubjectId: string;
  readonly principalId: string;
  readonly displayLabel: string;
  readonly assignmentId: string;
  readonly roleId: string;
  readonly roleName: string;
  readonly walletBindingId: string | null;
  readonly chainId: string | null;
  readonly walletAddress: string | null;
}

/** Current direct human assignments and public wallet metadata only. This is a
 * paged administrative selection; native source evaluation remains mandatory. */
export async function readHumanSimulationChoices(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    /** null selects visibility scope; it never substitutes an invocation capability. */
    capability: string | null;
    readAuthority?: { readonly principalId: string; readonly sessionId: string };
    search: string;
    limit: number;
    after?: { assignmentId: string; walletBindingId: string | null };
  },
): Promise<HumanSimulationChoice[]> {
  if (input.capability === null && !input.readAuthority)
    throw new ContractError(
      policyErrors.unavailableAuthority,
      'Event reader discovery authority required',
    );
  const result = await client.query<HumanSimulationChoice>(
    `
    select member.identity_subject_id::text as "identitySubjectId",
      principal.principal_id::text as "principalId", principal.display_label as "displayLabel",
      assignment.assignment_id::text as "assignmentId", role.role_id as "roleId",
      role.display_name as "roleName", wallet.wallet_binding_id::text as "walletBindingId",
      wallet.chain_id::text as "chainId",wallet.wallet_address as "walletAddress"
    from control.participant_membership member
    join control.principal principal on principal.participant_id=member.participant_id and principal.principal_id=member.membership_id
    join control.assignment assignment on assignment.participant_id=principal.participant_id and assignment.principal_id=principal.principal_id
    join control.authority_role role on role.participant_id=assignment.participant_id and role.role_id=assignment.role_id
    join control.authority_envelope envelope on envelope.participant_id=assignment.participant_id and envelope.authority_envelope_id=assignment.authority_envelope_id
    left join control.wallet_binding wallet on wallet.participant_id=principal.participant_id and wallet.subject_id=principal.principal_id
      and wallet.privacy_domain_id=$2 and wallet.state='ACTIVE' and $3::text is not null
    where member.participant_id=$1 and principal.kind='USER' and principal.state='ACTIVE'
      and assignment.state='ACTIVE' and assignment.valid_during @> transaction_timestamp() and assignment.authority_group_id is null
      and $2::text=any(assignment.privacy_domain_ids) and ($3::text is null or $3::text=any(assignment.runtime_capability_ids))
      and role.role_class='${authorityRoleClasses.runtime}' and role.state='ACTIVE' and ($3::text is null or $3::text=any(role.runtime_capability_ids))
      and envelope.state='ACTIVE' and envelope.representation='TYPED_V1' and envelope.valid_from<=transaction_timestamp()
      and (envelope.valid_until is null or envelope.valid_until>transaction_timestamp())
      and $2::text=any(envelope.privacy_domain_ids) and ($3::text is null or $3::text=any(envelope.runtime_capability_ids))
      and ${currentPlatformEnvelopeSql('envelope', true)}
      and not exists(select 1 from control.revocation revoked where revoked.participant_id=member.participant_id
        and revoked.effective_at<=transaction_timestamp() and revoked.target_id in (principal.principal_id,assignment.assignment_id,envelope.authority_envelope_id))
      and ($3::text is not null or (${eventChoiceRead('principal.principal_id')} and ${eventChoiceRead('role.authority_role_id')} and ${eventChoiceRead('assignment.assignment_id')}))
      and ($4='' or position(lower($4) in lower(principal.display_label))>0 or position(lower($4) in lower(role.display_name))>0
        or member.identity_subject_id::text=$4 or principal.principal_id::text=$4 or assignment.assignment_id::text=$4
        or wallet.wallet_address=$4)
      and ($5::uuid is null or (assignment.assignment_id,coalesce(wallet.wallet_binding_id,'00000000-0000-0000-0000-000000000000'::uuid))
        > ($5::uuid,coalesce($6::uuid,'00000000-0000-0000-0000-000000000000'::uuid)))
    order by assignment.assignment_id,coalesce(wallet.wallet_binding_id,'00000000-0000-0000-0000-000000000000'::uuid)
    limit $7`,
    [
      input.participantId,
      input.privacyDomainId,
      input.capability,
      input.search,
      input.after?.assignmentId ?? null,
      input.after?.walletBindingId ?? null,
      input.limit + 1,
      input.readAuthority?.principalId ?? null,
      input.readAuthority?.sessionId ?? null,
    ],
  );
  return result.rows;
}
