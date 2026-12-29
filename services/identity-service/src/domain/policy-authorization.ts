import type { ParticipantIdentityReadScope } from '../identity-route-helpers.js';
import { readPlatformCataloguePermission } from '../db/platform-catalogue-scope.js';
import { platformContractCatalogueOperation } from '../../../../packages/security-kernel/src/platform-contract-catalogue-operations.js';
import { readFoundationReviewRenewalOperation } from '../db/foundation-review-renewal.js';
import { participantEnvelopePolicySubject } from '../db/participant-envelope-policy-subject.js';
import {
  platformPolicyAuthoritySelectionSql,
  participantPolicyAuthoritySelectionSql,
  policyAuthoritySelectionSql,
} from '../db/policy-authority-selection.js';
import { z } from 'zod';
import {
  onboardingActions,
  onboardingErrors,
} from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import {
  administrativeOperation,
  administrativeOperations,
  participantAdministrativeReads,
  policyLifecycleOperationForAction,
} from '@openpc/security-kernel';
import { foundationPolicyAdministration } from '../../../../packages/security-kernel/src/foundation-policy-contract.js';
import { assertAdministrativeOperationContext } from './administrative-operation-context.js';
import { platformAdministrativeOperationTarget } from './platform-administrative-operation.js';
import type { Pool } from 'pg';
import { assertRecoveryPrincipalAction } from './recovery-principal.js';

import { currentMutationCandidateSql } from '../db/mutation-candidate-fence.js';
import { runScopedTransaction } from '../db/scoped-transaction.js';
import { IdentityKernel, IdentityKernelError } from './identity-kernel.js';
import type { SessionSnapshot } from './identity-kernel.js';
import { localOperationId } from './local-operation-id.js';
import { platformBootstrapPolicyScope } from './platform-bootstrap-policy.js';
import { verifyCurrentInitialPlatformGrant } from './platform-initial-grant-verifier.js';
import { verifyCurrentInitialParticipantAuthority } from './initial-participant-authority-verifier.js';
import { authorizeFoundationPolicy } from './foundation-policy-authorization.js';
import { participantRolePermitsPolicyRequest } from './scoped-participant-permission.js';
import { readActiveFoundationPolicy } from './foundation-policy-store.js';
import { assertFoundationPolicyUpdateRequest } from './foundation-policy-update-authorization.js';
import { isFoundationPolicyUpdateStepUp } from './foundation-policy-step-up.js';
import { participantAdministrationStepUpOperation } from './participant-administration-step-up.js';
import { isFoundationPolicyApprovalScope } from './platform-foundation-policy-approval.js';
import { isRuntimeCeilingGovernanceScope } from './platform-runtime-ceiling-governance.js';
import { discoveryCertificateRecoveryPolicyScope } from './discovery-certificate-recovery-policy.js';
import {
  readPolicyVersionApprovalByRequest,
  policyVersionApprovalOperation,
} from '../db/policy-version-approval-reads.js';
import type { DiscoveryApprovalResumePurpose } from '../contracts/discovery-certificate-recovery.js';

export interface PolicyAuthorizationRequest {
  readonly recordActivity?: boolean;
  readonly sessionToken: string;
  readonly privacyDomainId: string;
  readonly actionIntentId: string;
  readonly resourceId: string;
  readonly stepUpRequired: boolean;
  /** Supplied by the authenticated Participant read owner. */
  readonly participantReadScope?: ParticipantIdentityReadScope;
  readonly catalogOperationId?: string;
  readonly stepUpCandidateDigest?: string;
  /** Strict-parsed approval body selector from the authenticated server owner. */
  readonly approvalCandidateDigest?: string;
  /** Canonical mutation parsed by the authenticated public Identity owner. */
  readonly proposedMutation?: { readonly candidate: unknown; readonly expectedRevision: string };
  readonly approvalResume?: DiscoveryApprovalResumePurpose;
  /** Selection of an existing candidate by the authenticated configuration owner. */
  readonly stagedMutation?: { readonly candidateDigest: string; readonly expectedRevision: string };
  readonly allowPlatformContextSelection?: boolean;
}

export interface PolicyAuthorizationContext {
  readonly sessionId: string;
  readonly sessionEpoch: string;
  readonly sessionIssuedAt: Date;
  readonly sessionIdleExpiresAt: Date;
  readonly sessionAbsoluteExpiresAt: Date;
  readonly participantId: string;
  readonly principalId: string;
  readonly participantEpoch: string;
  readonly principalEpoch: string;
  readonly assignmentId: string;
  readonly roleId?: string | null;
  readonly assignmentRowVersion: string;
  readonly authorityEnvelopeId: string;
  readonly authorityEpoch: string;
  readonly delegationEpoch: string;
  /** Earliest grant, envelope or external-group freshness deadline. */
  readonly authorityValidUntil?: Date | null;
  readonly foundationPolicyDigest?: string;
  readonly foundationFacts?: 'NOT_REQUIRED';
}

export async function authorizeLocalPolicyAction(
  pool: Pool,
  kernel: IdentityKernel,
  input: PolicyAuthorizationRequest,
): Promise<PolicyAuthorizationContext> {
  const session = await kernel.sessionSnapshot(input.sessionToken, {
    recordActivity: input.recordActivity !== false,
  });
  return authorizeLocalPolicyActionForSession(pool, kernel, input, session);
}

/** Internal owner entry point using the snapshot already validated for this request.
 * The policy selection below still checks the live session and current authority. */
export async function authorizeLocalPolicyActionForSession(
  pool: Pool,
  kernel: IdentityKernel,
  input: PolicyAuthorizationRequest,
  session: SessionSnapshot,
): Promise<PolicyAuthorizationContext> {
  // Legacy policy transports carry the exact action, not a catalog field.
  // Resolve only this server-owned, unambiguous lifecycle registry; an explicit
  // different operation (e.g. governed renewal) keeps its own owner semantics.
  const lifecycle = policyLifecycleOperationForAction(input.actionIntentId);
  if (lifecycle && input.catalogOperationId === undefined)
    input = { ...input, catalogOperationId: lifecycle.catalogOperationId };
  if (session.sessionToken !== input.sessionToken)
    throw new IdentityKernelError(onboardingErrors.invalidSession);
  if (
    input.allowPlatformContextSelection &&
    !(
      (input.actionIntentId === 'ACT-IDENTITY_CREATE_SESSION-V1' &&
        input.resourceId === session.participantId) ||
      (input.actionIntentId === 'ACT-IDENTITY_DELETE_SESSION-V1' &&
        input.resourceId === session.sessionId) ||
      (input.actionIntentId === 'ACT-IDENTITY_UPDATE_STEP_UP-V1' &&
        input.resourceId === session.sessionId)
    )
  ) {
    throw new IdentityKernelError('PC-IDENTITY-1005');
  }
  return runScopedTransaction(
    pool,
    {
      participantId: session.participantId,
      privacyDomainId: input.privacyDomainId,
      actionIntentId: input.actionIntentId,
    },
    localOperationId,
    async (client) => {
      await assertAdministrativeOperationContext(client, {
        catalogOperationId: input.catalogOperationId,
        actionIntentId: input.actionIntentId,
        contextMode: session.contextMode,
      });
      const discovery =
        session.contextMode === 'PLATFORM'
          ? await discoveryCertificateRecoveryPolicyScope(
              client,
              session.participantId,
              session.principalId,
              session.sessionId,
              input,
            )
          : undefined;
      if (discovery === false) throw new IdentityKernelError('PC-IDENTITY-1002');
      const runtimeCeilingGovernance =
        session.contextMode === 'PLATFORM' &&
        (await isRuntimeCeilingGovernanceScope(
          client,
          session.participantId,
          session.principalId,
          input,
        ));
      const platformBootstrap =
        session.contextMode === 'PLATFORM' &&
        (discovery !== undefined ||
          runtimeCeilingGovernance ||
          (await platformBootstrapPolicyScope(
            client,
            session.participantId,
            session.principalId,
            session.sessionId,
            input,
          )));
      await assertRecoveryPrincipalAction(client, {
        ...input,
        participantId: session.participantId,
        principalId: session.principalId,
        sessionId: session.sessionId,
      });
      // Resolve the business permission from the authoritative approval, never
      // from a caller-provided action or resource. The decision persists one
      // grant, so both permissions must survive that same complete chain.
      let business:
        | {
            actionIntentId: string;
            resourceId: string;
            catalogOperationId: string;
            resourceType: string;
            operationClass: string;
          }
        | undefined;
      if (input.actionIntentId === 'ACT-POLICY_APPROVE_REQUEST-V1') {
        const approval = await client.query<{
          subjectType: string;
          actionIntentId: string | null;
          resourceId: string | null;
          catalogOperationId: string | null;
          resourceType: string | null;
          operationClass: string | null;
        }>(
          `select r.subject_type as "subjectType",c.action_intent_id as "actionIntentId",c.catalog_operation_id as "catalogOperationId",
                  c.resource_type as "resourceType",c.operation_class as "operationClass",
                  c.resource_id::text as "resourceId"
             from control.approval_request r
             left join control.mutation_candidate c
               on r.subject_type='CONFIGURATION_CANDIDATE'
              and c.participant_id=r.participant_id and c.privacy_domain_id=r.privacy_domain_id
              and c.mutation_candidate_id=r.subject_id and c.action_intent_id=r.action_intent_id
              and c.candidate_digest=r.subject_digest and c.expected_revision=r.subject_version
              and c.maker_principal_id=r.maker_principal_id
              and r.state in ('OPEN','APPROVED') and r.expires_at>clock_timestamp()
              and c.maker_principal_id<>$4
              and (r.checker_principal_id is null or r.checker_principal_id=$4)
              and c.expires_at>clock_timestamp() and ${currentMutationCandidateSql('c')}
              and c.state in ('APPROVAL_REQUESTED','APPROVED','CONSUMED')
            where r.participant_id=$1 and r.privacy_domain_id=$2 and r.approval_request_id=$3`,
          [session.participantId, input.privacyDomainId, input.resourceId, session.principalId],
        );
        const selected = approval.rows[0];
        if (selected?.subjectType === 'POLICY_VERSION') {
          const version = await readPolicyVersionApprovalByRequest(
            client,
            {
              participantId: session.participantId,
              privacyDomainId: input.privacyDomainId,
            },
            input.resourceId,
          );
          if (
            !version ||
            version.makerPrincipalId === session.principalId ||
            (typeof version.checkerPrincipalId === 'string' &&
              version.checkerPrincipalId !== session.principalId)
          )
            throw new IdentityKernelError(onboardingErrors.invalidAuthentication);
          business = policyVersionApprovalOperation(version);
        }
        if (selected?.subjectType === 'CONFIGURATION_CANDIDATE') {
          if (
            approval.rowCount !== 1 ||
            !selected.actionIntentId ||
            !selected.resourceId ||
            !selected.catalogOperationId ||
            !selected.resourceType ||
            !selected.operationClass
          )
            throw new IdentityKernelError('PC-IDENTITY-1002');
          business = {
            actionIntentId: selected.actionIntentId,
            resourceId: selected.resourceId,
            catalogOperationId: selected.catalogOperationId,
            resourceType: selected.resourceType,
            operationClass: selected.operationClass,
          };
        }
        if (business) {
          await assertRecoveryPrincipalAction(client, {
            participantId: session.participantId,
            privacyDomainId: input.privacyDomainId,
            principalId: session.principalId,
            sessionId: session.sessionId,
            actionIntentId: business.actionIntentId,
            catalogOperationId: business.catalogOperationId,
            resourceId: business.resourceId,
          });
        }
      }
      if (
        !business &&
        session.contextMode === 'PARTICIPANT' &&
        input.actionIntentId === onboardingActions.updateApproval &&
        (input.approvalResume?.foundationReview || input.stepUpCandidateDigest)
      ) {
        business = await readFoundationReviewRenewalOperation(
          client,
          {
            participantId: session.participantId,
            privacyDomainId: input.privacyDomainId,
            principalId: session.principalId,
          },
          input.resourceId,
          input.approvalResume,
        );
      }
      if (!business && session.contextMode === 'PARTICIPANT')
        business = await participantEnvelopePolicySubject(
          client,
          session.participantId,
          session.principalId,
          input,
        );
      const policyUpdateStepUp =
        session.contextMode === 'PLATFORM' &&
        platformBootstrap &&
        (await isFoundationPolicyUpdateStepUp(
          client,
          session.participantId,
          session.principalId,
          input,
        ));
      const catalogue =
        session.contextMode === 'PLATFORM'
          ? await readPlatformCataloguePermission(client, {
              ...input,
              participantId: session.participantId,
              principalId: session.principalId,
            })
          : undefined;
      const catalogueBusiness =
        session.contextMode === 'PLATFORM' &&
        business &&
        platformContractCatalogueOperation(business.catalogOperationId)
          ? await readPlatformCataloguePermission(client, {
              ...business,
              participantId: session.participantId,
              principalId: session.principalId,
              privacyDomainId: input.privacyDomainId,
            })
          : undefined;
      if (
        catalogue?.valid === false ||
        (business &&
          platformContractCatalogueOperation(business.catalogOperationId) &&
          catalogueBusiness?.valid !== true)
      )
        throw new IdentityKernelError('PC-IDENTITY-1002');
      const registeredPlatformOperation =
        catalogue?.valid === true ||
        catalogueBusiness?.valid === true ||
        runtimeCeilingGovernance ||
        policyUpdateStepUp ||
        (business
          ? administrativeOperation(business)?.context === 'PLATFORM'
          : administrativeOperations.some(
              (operation) =>
                operation.context === 'PLATFORM' &&
                operation.catalogOperationId === input.catalogOperationId &&
                operation.actionIntentId === input.actionIntentId,
            ));
      const registeredPolicyRead =
        input.catalogOperationId === undefined &&
        input.actionIntentId === foundationPolicyAdministration.readAction;
      const runtimeCeilingRead =
        session.contextMode === 'PLATFORM' &&
        input.catalogOperationId === undefined &&
        (await platformAdministrativeOperationTarget(client, {
          ...input,
          participantId: session.participantId,
        })) === true;
      const registeredPolicyUpdate =
        input.catalogOperationId === foundationPolicyAdministration.updateOperation &&
        input.actionIntentId === foundationPolicyAdministration.updateAction;
      // Only the server's exact operation and an explicit resource may select
      // the Participant class. The selected grant is verified below and current
      // policy and the owning feature still decide whether the action is allowed.
      const stepUpOperation =
        session.contextMode === 'PARTICIPANT'
          ? await participantAdministrationStepUpOperation(
              client,
              session.participantId,
              session.principalId,
              input,
            )
          : undefined;
      const participantOperation = business
        ? administrativeOperation(business)
        : (stepUpOperation ??
          administrativeOperations.find(
            (operation) =>
              operation.catalogOperationId === input.catalogOperationId &&
              operation.actionIntentId === input.actionIntentId,
          ));
      const read =
        !business && !input.catalogOperationId
          ? participantAdministrativeReads.find(
              (entry) =>
                entry.actionIntentId === input.actionIntentId &&
                (!entry.collection || input.resourceId === session.participantId),
            )
          : undefined;
      const readRegistered =
        read &&
        (await client.query(
          `select 1 from control.action_intent where action_intent_id=$1 and resource_type=$2 and operation_class='READ'`,
          [read.actionIntentId, read.resourceType],
        ));
      const participantClassEligible =
        session.contextMode === 'PARTICIPANT' &&
        (participantOperation?.context === 'PARTICIPANT' || readRegistered?.rowCount === 1) &&
        z.uuidv7().safeParse(business?.resourceId ?? input.resourceId).success;
      const result = await client.query<PolicyAuthorizationContext>(
        (platformBootstrap || catalogueBusiness?.valid === true) &&
          (registeredPlatformOperation || registeredPolicyRead || runtimeCeilingRead)
          ? platformPolicyAuthoritySelectionSql
          : participantClassEligible
            ? participantPolicyAuthoritySelectionSql
            : policyAuthoritySelectionSql,
        [
          session.participantId,
          input.privacyDomainId,
          input.actionIntentId,
          catalogue?.resourceId ?? input.resourceId,
          session.principalId,
          session.sessionId,
          input.stepUpRequired,
          input.allowPlatformContextSelection ?? false,
          platformBootstrap || catalogueBusiness?.valid === true,
          business?.actionIntentId ?? null,
          catalogueBusiness?.resourceId ?? business?.resourceId ?? null,
        ],
      );
      if (!result.rowCount) {
        process.stderr.write(
          `${JSON.stringify({
            boundary: 'local_policy_authorization',
            stage: 'grant_selection',
            actionIntentId: input.actionIntentId,
            contextMode: session.contextMode,
            sessionId: session.sessionId,
            principalId: session.principalId,
            platformContextEligible: platformBootstrap,
            stepUpRequired: input.stepUpRequired,
            selectedGrantCount: result.rowCount,
            disposition: 'DENIED',
          })}\n`,
        );
        throw new IdentityKernelError('PC-IDENTITY-1002');
      }
      const candidates =
        discovery === undefined
          ? result.rows
          : result.rows.filter(
              (authority) => authority.authorityEnvelopeId === discovery.authorityEnvelopeId,
            );
      if (candidates.length === 0) throw new IdentityKernelError('PC-IDENTITY-1002');
      const trustKeyFile = process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE;
      if (!trustKeyFile) throw new IdentityKernelError('PC-AUTH-0002');
      for (const authority of candidates) {
        try {
          const requiredCatalogue = catalogueBusiness ?? catalogue;
          if (requiredCatalogue) {
            const liveScope = await readPlatformCataloguePermission(client, {
              ...(catalogueBusiness ? business! : input),
              participantId: session.participantId,
              principalId: session.principalId,
              privacyDomainId: input.privacyDomainId,
              contextAssignmentId: authority.assignmentId,
              authorityEnvelopeId: authority.authorityEnvelopeId,
            });
            if (!liveScope?.valid || liveScope.resourceId !== requiredCatalogue.resourceId)
              continue;
          }
          if (
            authority.participantEpoch !== session.participantEpoch ||
            authority.principalEpoch !== session.authorityEpoch
          )
            continue;
          await verifyCurrentInitialParticipantAuthority(client, kernel, {
            participantId: session.participantId,
            principalId: session.principalId,
            envelopeId: authority.authorityEnvelopeId,
            assignmentId: authority.assignmentId,
          });
          const initialPlatformGrant =
            session.contextMode === 'PLATFORM'
              ? await verifyCurrentInitialPlatformGrant(client, {
                  participantId: session.participantId,
                  principalId: session.principalId,
                  envelopeId: authority.authorityEnvelopeId,
                  assignmentId: authority.assignmentId,
                  ...(process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE
                    ? { trustKeyFile: process.env.IDENTITY_PLATFORM_INITIAL_TRUST_KEY_FILE }
                    : {}),
                })
              : undefined;
          const governanceApproval =
            session.contextMode === 'PLATFORM' &&
            platformBootstrap &&
            initialPlatformGrant &&
            (await isFoundationPolicyApprovalScope(
              client,
              session.participantId,
              session.principalId,
              input,
            ));
          if (governanceApproval) {
            const current = await readActiveFoundationPolicy(client, {
              participantId: session.participantId,
              envelopeId: authority.authorityEnvelopeId,
              trustKeyFile,
            });
            return {
              ...authority,
              foundationPolicyDigest: `sha256:${current.digest.toString('hex')}`,
              foundationFacts: 'NOT_REQUIRED',
            };
          }
          if (
            (registeredPolicyRead || registeredPolicyUpdate || policyUpdateStepUp) &&
            platformBootstrap &&
            initialPlatformGrant
          ) {
            const current = await readActiveFoundationPolicy(client, {
              participantId: session.participantId,
              envelopeId: authority.authorityEnvelopeId,
              trustKeyFile,
            });
            if (current.policyId !== input.resourceId) continue;
            if (registeredPolicyUpdate)
              await assertFoundationPolicyUpdateRequest(client, input, authority, current);
            if (policyUpdateStepUp)
              await assertFoundationPolicyUpdateRequest(
                client,
                {
                  ...input,
                  catalogOperationId: foundationPolicyAdministration.updateOperation,
                  stagedMutation: {
                    candidateDigest: input.stepUpCandidateDigest!,
                    expectedRevision: String(current.policy.revision),
                  },
                },
                authority,
                current,
              );
            return {
              ...authority,
              foundationPolicyDigest: `sha256:${current.digest.toString('hex')}`,
              foundationFacts: 'NOT_REQUIRED',
            };
          }
          const foundation = await authorizeFoundationPolicy(
            client,
            input,
            authority,
            trustKeyFile,
          );
          if (
            session.contextMode === 'PARTICIPANT' &&
            !(await participantRolePermitsPolicyRequest(
              client,
              authority,
              foundation.request,
              input.participantReadScope,
            ))
          )
            continue;
          return {
            ...authority,
            foundationPolicyDigest: foundation.digest,
            foundationFacts: foundation.facts,
          };
        } catch (error) {
          if (!(error instanceof IdentityKernelError)) throw error;
        }
      }
      throw new IdentityKernelError('PC-IDENTITY-1002');
    },
  );
}
