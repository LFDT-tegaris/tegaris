import { onboardingActions } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';
import type { Pool } from 'pg';
import { readBoundAbi } from '../../../control-api/src/configuration/contract-abi/read-events.js';
import { describeAbiEvents } from '../../../control-api/src/configuration/contract-abi/event-catalogue.js';
import { eventPolicyReadSchema } from '../event-policy-read-contract.js';
import { validatePolicySemantics } from '../domain/policy-semantics.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { inScope, assertActionIntent, type PublicApprovalScope } from './public-approval-store.js';

/** Immutable event meaning plus current owner metadata. Stale ABI is an explicit
 * unavailable source; never substitute the latest binding or browser draft. */
export function readEventPolicyVersion(pool: Pool, scope: PublicApprovalScope, versionId: string) {
  return inScope(pool, scope, async (client) => {
    await assertActionIntent(client, scope, 'READ', ['policy-version']);
    const selected = await client.query<{
      policyId: string;
      version: string;
      semanticCbor: Buffer;
      semanticDigest: Buffer;
    }>(
      `select policy_id::text as "policyId",version,semantic_cbor as "semanticCbor",semantic_digest as "semanticDigest"
       from control.policy_version where participant_id=$1 and privacy_domain_id=$2 and policy_version_id=$3`,
      [scope.participantId, scope.privacyDomainId, versionId],
    );
    const row = selected.rows[0];
    if (selected.rowCount !== 1 || !row)
      throw new ContractError(policyErrors.invalidSemantics, 'Event version unavailable');
    const source = validatePolicySemantics(Array.from(row.semanticCbor), 'DECODE_SEMANTICS');
    const policies =
      source.document.visibilityPolicies?.filter(
        (policy) => policy.ownerPolicyId === row.policyId,
      ) ?? [];
    const first = policies[0];
    if (
      !source.digest.equals(row.semanticDigest) ||
      source.document.participantId !== scope.participantId ||
      source.document.privacyDomainId !== scope.privacyDomainId ||
      first?.selector.kind !== 'EVENT' ||
      first.subject.kind !== 'ROLE'
    )
      throw new ContractError(policyErrors.invalidSemantics, 'Event version unavailable');
    const selector = first.selector;
    const roleId = first.subject.roleId;
    if (
      policies.some(
        (policy) =>
          policy.selector.kind !== 'EVENT' ||
          policy.subject.kind !== 'ROLE' ||
          policy.subject.roleId !== roleId ||
          policy.selector.runtimeBindingId !== selector.runtimeBindingId ||
          policy.selector.bindingRevision !== selector.bindingRevision ||
          policy.selector.abiDigest !== selector.abiDigest,
      )
    )
      throw new ContractError(policyErrors.invalidSemantics, 'Event group is inconsistent');
    const binding = await readBoundAbi(client, {
      participantId: scope.participantId,
      privacyDomainId: scope.privacyDomainId,
      runtimeBindingId: selector.runtimeBindingId,
    });
    if (binding.revision !== selector.bindingRevision || binding.abi_digest !== selector.abiDigest)
      throw new ContractError(policyErrors.invalidSemantics, 'Event binding changed');
    const descriptors = describeAbiEvents(binding.canonical_abi);
    const role = await client.query<{ displayName: string }>(
      `select role.display_name as "displayName" from control.authority_role role
        where role.participant_id=$1 and role.role_id=$3
          and ${resourceReadAuthoritySql(onboardingActions.readParticipant, 'role.authority_role_id')}`,
      [
        scope.participantId,
        scope.privacyDomainId,
        roleId,
        scope.principalId,
        scope.authority.sessionId,
      ],
    );
    return eventPolicyReadSchema.parse({
      policyVersionId: `urn:openpc:policy-version:${versionId}`,
      policySetId: `urn:openpc:policy-set:${row.policyId}`,
      semanticVersion: row.version,
      roleId,
      roleName: role.rows[0]?.displayName ?? null,
      runtimeBindingId: `urn:openpc:resource:${selector.runtimeBindingId}`,
      bindingRevision: selector.bindingRevision,
      abiDigest: selector.abiDigest,
      contractName: binding.display_name,
      contractAddress: binding.contract_address,
      chainId: binding.chain_id,
      events: policies.map((policy) => {
        const eventSelector = policy.selector;
        return {
          policyId: policy.policyId,
          descriptor:
            eventSelector.kind === 'EVENT'
              ? descriptors.find(
                  (descriptor) => descriptor.signature === eventSelector.eventSignature,
                )
              : undefined,
          filter: policy.eventFilter ?? { indexedTopics: {} },
        };
      }),
    });
  });
}
