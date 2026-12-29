import type { Pool } from 'pg';
import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { readPinnedPolicyEventMetadata } from '../../../control-api/src/configuration/contract-abi/policy-metadata.js';
import { describeAbiEvents } from '../../../control-api/src/configuration/contract-abi/event-catalogue.js';
import {
  eventLifecycleRepresentation,
  eventPolicyLifecycleReadSchema,
} from '../event-policy-read-contract.js';
import { eventPolicyIdentity } from '../domain/event-policy-identity.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';
import { assertEventPolicySourceRead, readEventPolicySource } from './event-policy-source.js';
import { inScope, assertActionIntent, type PublicApprovalScope } from './public-approval-store.js';
import type { PolicySemanticDocument } from '../domain/policy-semantics.js';

export function readEventPolicyLifecycle(
  pool: Pool,
  scope: PublicApprovalScope,
  versionId: string,
) {
  return inScope(pool, scope, async (client) => {
    await assertActionIntent(client, scope, 'READ', ['policy-version']);
    await assertEventPolicySourceRead(client, scope, versionId);
    const source = await readEventPolicySource(client, scope, versionId);
    const identity = eventPolicyIdentity(source.document, source.policyId);
    const metadata = await readPinnedPolicyEventMetadata(client, {
      ...scope,
      runtimeBindingId: identity.bindingId,
      bindingRevision: identity.bindingRevision,
      abiDigest: identity.abiDigest,
    });
    const descriptors =
      metadata.canonicalAbi === null ? null : describeAbiEvents(metadata.canonicalAbi);
    const events = (document: PolicySemanticDocument) =>
      (document.visibilityPolicies ?? [])
        .filter((policy) => policy.ownerPolicyId === source.policyId)
        .map((policy) => {
          if (policy.selector.kind !== 'EVENT')
            throw new ContractError(policyErrors.invalidSemantics);
          const selector = policy.selector;
          const descriptor =
            descriptors?.find((event) => event.signature === selector.eventSignature) ?? null;
          if (descriptors && !descriptor)
            throw new ContractError(
              policyErrors.invalidSemantics,
              'Historical event ABI relationship rejected',
            );
          return {
            policyId: policy.policyId,
            signature: selector.eventSignature,
            descriptor,
            filter: policy.eventFilter ?? { indexedTopics: {} },
          };
        });
    const kind = source.document.eventComposition?.kind ?? 'UPSERT';
    const originalId = source.document.eventComposition?.sourcePolicyVersionId ?? null;
    let historicalEvents: {
      status: 'AVAILABLE' | 'UNAVAILABLE' | 'NOT_APPLICABLE';
      events: ReturnType<typeof events>;
    } = {
      status: 'NOT_APPLICABLE',
      events: [],
    };
    if (kind === 'WITHDRAW') {
      if (!originalId) throw new ContractError(policyErrors.invalidSemantics);
      let disclosed = true;
      try {
        await assertEventPolicySourceRead(client, scope, originalId);
      } catch (error) {
        if (!(error instanceof ContractError) || error.code !== policyErrors.unavailableAuthority)
          throw error;
        disclosed = false;
      }
      if (disclosed) {
        const original = await readEventPolicySource(client, scope, originalId);
        const originalIdentity = eventPolicyIdentity(original.document, source.policyId);
        if (
          original.policyId !== source.policyId ||
          originalIdentity.bindingId !== identity.bindingId ||
          originalIdentity.roleId !== identity.roleId ||
          originalIdentity.bindingRevision !== identity.bindingRevision ||
          originalIdentity.abiDigest !== identity.abiDigest
        )
          throw new ContractError(
            policyErrors.invalidSemantics,
            'Withdrawal history relationship rejected',
          );
        const originalEvents = events(original.document);
        if (!originalEvents.length)
          throw new ContractError(
            policyErrors.invalidSemantics,
            'Withdrawal source has no owned events',
          );
        historicalEvents = { status: 'AVAILABLE', events: originalEvents };
      } else historicalEvents = { status: 'UNAVAILABLE', events: [] };
    }
    const role = await client.query<{ name: string }>(
      `select role.display_name as name from control.authority_role role where role.participant_id=$1 and role.role_id=$3
        and ${resourceReadAuthoritySql(onboardingActions.readParticipant, 'role.authority_role_id')}`,
      [
        scope.participantId,
        scope.privacyDomainId,
        identity.roleId,
        scope.principalId,
        scope.authority.sessionId,
      ],
    );
    return eventPolicyLifecycleReadSchema.parse({
      representation: eventLifecycleRepresentation,
      policyVersionId: `urn:openpc:policy-version:${versionId}`,
      policySetId: `urn:openpc:policy-set:${source.policyId}`,
      semanticVersion: source.semanticVersion,
      kind,
      sourcePolicyVersionId: originalId === null ? null : `urn:openpc:policy-version:${originalId}`,
      roleId: identity.roleId,
      roleName: role.rows[0]?.name ?? null,
      runtimeBindingId: `urn:openpc:resource:${identity.bindingId}`,
      bindingRevision: identity.bindingRevision,
      abiDigest: identity.abiDigest,
      metadata: metadata.metadata,
      events: events(source.document),
      historicalEvents,
    });
  });
}
