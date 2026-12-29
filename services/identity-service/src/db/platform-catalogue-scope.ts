import type { PoolClient } from 'pg';
import {
  platformContractCatalogueOperations,
  platformContractCatalogueOperation,
  platformContractCatalogueRead,
} from '../../../../packages/security-kernel/src/platform-contract-catalogue-operations.js';
import { currentMutationCandidateSql } from './mutation-candidate-fence.js';

/** A fixed, stored command relationship, never a caller-selected SQL fragment. */
export function storedPlatformCatalogueCommandSql(alias: string): string {
  if (!/^[a-z][a-z0-9_]*$/u.test(alias)) throw Error('Invalid candidate alias');
  return `(${platformContractCatalogueOperations
    .map(
      (operation) =>
        `(${alias}.catalog_operation_id='${operation.catalogOperationId}' and ${alias}.action_intent_id='${operation.actionIntentId}' and ${alias}.resource_type='${operation.resourceType}' and ${alias}.operation_class='CREATE' and ${alias}.expected_revision=0)`,
    )
    .join(' or ')})`;
}

/** Supplies a Root binding, never permission. The ordinary selector separately
 * checks the same current grant for both the decision and its business action. */
export function storedPlatformCatalogueRootSql(alias: string): string {
  return `(select root.platform_context_id::text from control.platform_context root
    join control.authority_envelope issuer on issuer.participant_id=${alias}.participant_id
      and issuer.authority_envelope_id=${alias}.maker_authority_envelope_id
      and issuer.platform_context_id=root.platform_context_id
      and issuer.platform_authority_epoch=root.authority_epoch
    join control.participant owner on owner.participant_id=root.owner_participant_id
    where ${storedPlatformCatalogueCommandSql(alias)} and root.state='ACTIVE'
      and root.owner_participant_id=${alias}.participant_id
      and owner.root_privacy_domain_id=${alias}.privacy_domain_id
      and root.platform_context_id::text=${alias}.candidate_document->>'platformContextId')`;
}

async function readCatalogueApprovalRoot(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    principalId: string;
    resourceId: string;
  },
  deciding: boolean,
): Promise<string | undefined> {
  const approval = await client.query<{ rootId: string | null }>(
    `select ${storedPlatformCatalogueRootSql('c')} as "rootId" from control.approval_request r
     join control.mutation_candidate c on c.participant_id=r.participant_id
       and c.privacy_domain_id=r.privacy_domain_id and c.mutation_candidate_id=r.subject_id
       and c.candidate_digest=r.subject_digest and c.expected_revision=r.subject_version
       and c.action_intent_id=r.action_intent_id and c.maker_principal_id=r.maker_principal_id
     where r.participant_id=$1 and r.privacy_domain_id=$2 and r.approval_request_id::text=$3
       and r.subject_type='CONFIGURATION_CANDIDATE' and ${storedPlatformCatalogueCommandSql('c')}
       and ($5 and r.checker_principal_id=$4 and r.maker_principal_id<>$4
         and r.state in ('OPEN','APPROVED') and r.expires_at>clock_timestamp()
         and c.state in ('APPROVAL_REQUESTED','APPROVED') and c.expires_at>clock_timestamp()
         and ${currentMutationCandidateSql('c')}
         or not $5 and (r.maker_principal_id=$4 or r.checker_principal_id=$4))`,
    [input.participantId, input.privacyDomainId, input.resourceId, input.principalId, deciding],
  );
  return approval.rows[0]?.rootId ?? undefined;
}

/** Closed context admission for catalogue commands and their exact stored
 * approval/UV ceremonies. Normal policy selection still authorizes the actor. */
export async function platformCataloguePolicyScope(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    principalId: string;
    actionIntentId: string;
    resourceId: string;
    catalogOperationId?: string;
    stepUpCandidateDigest?: string;
    approvalCandidateDigest?: string;
    stagedMutation?: { candidateDigest: string; expectedRevision: string };
    proposedMutation?: { candidate: unknown; expectedRevision: string };
  },
): Promise<boolean> {
  const operation = platformContractCatalogueOperation(input.catalogOperationId);
  if (operation && operation.actionIntentId === input.actionIntentId) return true;
  const read = platformContractCatalogueRead(input.catalogOperationId);
  if (read && read.actionIntentId === input.actionIntentId) return true;
  if (input.actionIntentId === 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1') {
    return Boolean(await readCatalogueApprovalRoot(client, input, false));
  }
  const approvalCreation =
    input.actionIntentId === 'ACT-APPROVAL_REQUESTS_CREATE_RESOURCE-V1' &&
    input.resourceId === input.principalId;
  const verification = input.actionIntentId === 'ACT-IDENTITY_UPDATE_STEP_UP-V1';
  const business = platformContractCatalogueOperations.some(
    (entry) => entry.actionIntentId === input.actionIntentId,
  );
  if (!approvalCreation && !verification && !business) return false;
  const digest = approvalCreation
    ? input.approvalCandidateDigest
    : (input.stepUpCandidateDigest ?? input.stagedMutation?.candidateDigest);
  // UV binds the complete approval request. Actual request creation separately
  // validates its exact candidate and independent Checker. This opens only
  // context admission for the Maker's already-permitted self action.
  if (
    approvalCreation &&
    digest === undefined &&
    /^sha256:[0-9a-f]{64}$/u.test(input.stepUpCandidateDigest ?? '')
  ) {
    const pending = await client.query(
      `select 1 from control.mutation_candidate c
      where c.participant_id=$1 and c.privacy_domain_id=$2 and c.maker_principal_id=$3
        and ${storedPlatformCatalogueCommandSql('c')} and ${storedPlatformCatalogueRootSql('c')} is not null
        and c.state in ('PROPOSED','APPROVAL_REQUESTED','APPROVED') and c.expires_at>clock_timestamp()
        and ${currentMutationCandidateSql('c')} limit 1`,
      [input.participantId, input.privacyDomainId, input.principalId],
    );
    return pending.rowCount === 1;
  }
  if (!digest || !/^sha256:[0-9a-f]{64}$/u.test(digest)) return false;
  const selected = await client.query(
    `select 1 from control.mutation_candidate c where c.participant_id=$1
      and c.privacy_domain_id=$2 and c.maker_principal_id=$3
      and c.candidate_digest=$4 and ${storedPlatformCatalogueCommandSql('c')}
      and ($5 or c.resource_id::text=$6) and (not $7 or c.action_intent_id=$8)
      and ${storedPlatformCatalogueRootSql('c')} is not null
      and c.state in ('PROPOSED','APPROVAL_REQUESTED','APPROVED')
      and c.expires_at>clock_timestamp() and ${currentMutationCandidateSql('c')} limit 2`,
    [
      input.participantId,
      input.privacyDomainId,
      input.principalId,
      Buffer.from(digest.slice(7), 'hex'),
      approvalCreation,
      input.resourceId,
      business,
      input.actionIntentId,
    ],
  );
  return selected.rowCount === 1;
}

/** Canonical children are administered through their current Root permission.
 * The child remains the candidate, approval, WebAuthn and durable effect target.
 * A claimed Root only selects input: the actual selected envelope must bind it. */
export async function readPlatformCataloguePermission(
  client: PoolClient,
  input: {
    participantId: string;
    privacyDomainId: string;
    principalId: string;
    resourceId: string;
    actionIntentId: string;
    catalogOperationId?: string;
    authorityEnvelopeId?: string;
    contextAssignmentId?: string | null;
    proposedMutation?: { candidate: unknown; expectedRevision: string };
    stepUpCandidateDigest?: string;
    stagedMutation?: { candidateDigest: string; expectedRevision: string };
    stored?: true;
  },
): Promise<{ valid: boolean; resourceId: string; requiredActionIntentId: string } | undefined> {
  const operation = platformContractCatalogueOperation(input.catalogOperationId);
  const read = platformContractCatalogueRead(input.catalogOperationId);
  const business =
    input.stepUpCandidateDigest !== undefined &&
    platformContractCatalogueOperations.some(
      (entry) => entry.actionIntentId === input.actionIntentId,
    );
  const approvalRead = input.actionIntentId === 'ACT-APPROVAL_REQUESTS_READ_RESOURCE-V1';
  const approvalDecision = input.actionIntentId === 'ACT-POLICY_APPROVE_REQUEST-V1';
  const verifying = input.stored && input.actionIntentId === 'ACT-IDENTITY_UPDATE_STEP_UP-V1';
  if (input.catalogOperationId !== undefined && !operation && !read && !verifying) return undefined;
  if (!operation && !read && !business && !verifying && !approvalRead && !approvalDecision)
    return undefined;
  const invalid = {
    valid: false,
    resourceId: input.resourceId,
    requiredActionIntentId: input.actionIntentId,
  };
  if (
    ((operation ?? read)?.actionIntentId !== undefined &&
      (operation ?? read)!.actionIntentId !== input.actionIntentId) ||
    (operation && input.proposedMutation && input.proposedMutation.expectedRevision !== '0')
  )
    return invalid;
  const approvalRoot =
    approvalRead || approvalDecision
      ? await readCatalogueApprovalRoot(client, input, approvalDecision)
      : undefined;
  if ((approvalRead || approvalDecision) && !approvalRoot) return undefined;
  let document = approvalRoot
      ? { platformContextId: approvalRoot }
      : input.proposedMutation?.candidate,
    action = input.actionIntentId;
  if (document === undefined) {
    const digest = input.stepUpCandidateDigest ?? input.stagedMutation?.candidateDigest;
    if (digest !== undefined && !/^sha256:[0-9a-f]{64}$/u.test(digest)) return invalid;
    const selected = await client.query<{ document: unknown; action: string }>(
      `select jsonb_build_object('platformContextId',c.candidate_document->'platformContextId') document,c.action_intent_id action from control.mutation_candidate c
      where c.participant_id=$1 and c.privacy_domain_id=$2 and c.resource_id::text=$3
        and ${storedPlatformCatalogueCommandSql('c')} and ($4 or c.action_intent_id=$5)
        and ($6::text is null or c.catalog_operation_id=$6)
        and ($7::bytea is null or c.candidate_digest=$7)
        and (c.maker_principal_id=$8 or exists(select 1 from control.approval_request approval
          where approval.participant_id=c.participant_id and approval.privacy_domain_id=c.privacy_domain_id
            and approval.subject_type='CONFIGURATION_CANDIDATE' and approval.subject_id=c.mutation_candidate_id
            and approval.subject_digest=c.candidate_digest and approval.subject_version=c.expected_revision
            and approval.maker_principal_id=c.maker_principal_id and approval.checker_principal_id=$8
            and approval.action_intent_id=c.action_intent_id
            and approval.state in ('OPEN','APPROVED') and approval.expires_at>clock_timestamp()))
        and c.state in ('PROPOSED','APPROVAL_REQUESTED','APPROVED','CONSUMED')
        and c.expires_at>clock_timestamp() and ${currentMutationCandidateSql('c')} limit 2`,
      [
        input.participantId,
        input.privacyDomainId,
        input.resourceId,
        verifying === true,
        input.actionIntentId,
        operation?.catalogOperationId ?? null,
        digest ? Buffer.from(digest.slice(7), 'hex') : null,
        input.principalId,
      ],
    );
    if (selected.rowCount !== 1 || !selected.rows[0]) return operation ? invalid : undefined;
    ({ document, action } = selected.rows[0]);
  }
  const rootId =
    document && typeof document === 'object' && !Array.isArray(document)
      ? (document as { platformContextId?: unknown }).platformContextId
      : undefined;
  if (typeof rootId !== 'string' || !/^[0-9a-f-]{36}$/u.test(rootId)) return invalid;
  const source = await client.query<{ id: string }>(
    `select root.platform_context_id::text id from control.assignment binding
      join control.authority_envelope issuer on issuer.participant_id=binding.participant_id
        and issuer.authority_envelope_id=binding.authority_envelope_id
      join control.platform_context root on root.platform_context_id=issuer.platform_context_id
        and root.authority_epoch=issuer.platform_authority_epoch and root.state='ACTIVE'
        and root.owner_participant_id=binding.participant_id
      join control.participant owner on owner.participant_id=binding.participant_id and owner.root_privacy_domain_id=$2
      where binding.participant_id=$1 and binding.principal_id=$3 and root.platform_context_id=$4
        and ($5::uuid is null or binding.assignment_id=$5) and ($6::uuid is null or issuer.authority_envelope_id=$6)
        and binding.state='ACTIVE' and binding.valid_during @> clock_timestamp()
        and issuer.state='ACTIVE' and issuer.valid_from<=clock_timestamp()
        and (issuer.valid_until is null or issuer.valid_until>clock_timestamp()) limit 2`,
    [
      input.participantId,
      input.privacyDomainId,
      input.principalId,
      rootId,
      input.contextAssignmentId ?? null,
      input.authorityEnvelopeId ?? null,
    ],
  );
  return source.rowCount === 1
    ? { valid: true, resourceId: rootId, requiredActionIntentId: action }
    : invalid;
}
