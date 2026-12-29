import type { PoolClient } from 'pg';
import type { PublicApprovalScope } from './public-approval-store.js';
import type { RetainedModuleReleaseVerifier } from '../domain/module-release.js';
import {
  eventPolicyWithdrawalSchema,
  type EventPolicyWithdrawal,
} from '../event-policy-contract.js';
import { policySemanticSchemaVersions } from '../domain/policy-semantic-schema.js';
import { eventPolicyIdentity } from '../domain/event-policy-identity.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { canonicalJson } from '../domain/digest.js';
import { assertEventPolicySourceRead, readEventPolicySource } from './event-policy-source.js';
import { assertEventAuthoringSourceReads } from './event-authoring-authority.js';
import { readEventAuthoringBase } from './event-authoring-base.js';
import { readEventAuthoringModules } from './event-authoring-modules.js';

/** Remove exactly the reviewed owner's current contribution. Neither retired
 * role state nor unavailable current ABI may prevent withdrawing a stored grant. */
export async function materializeEventWithdrawal(
  client: PoolClient,
  scope: PublicApprovalScope,
  policyId: string,
  input: EventPolicyWithdrawal,
  verifyModules: RetainedModuleReleaseVerifier,
) {
  const parsed = eventPolicyWithdrawalSchema.parse(input);
  const versionId = parsed.sourcePolicyVersionId.slice(-36);
  await assertEventPolicySourceRead(client, scope, versionId);
  const source = await readEventPolicySource(client, scope, versionId);
  if (source.policyId !== policyId)
    throw new ContractError(policyErrors.invalidSemantics, 'Foreign event source');
  const identity = eventPolicyIdentity(source.document, policyId);
  await assertEventAuthoringSourceReads(client, scope, {
    runtimeBindingId: `urn:openpc:resource:${identity.bindingId}`,
    predecessor: parsed.predecessor,
  });
  const base = await readEventAuthoringBase(client, scope, parsed.predecessor);
  const sourcePolicies =
    source.document.visibilityPolicies?.filter((policy) => policy.ownerPolicyId === policyId) ?? [];
  const currentPolicies =
    base.visibilityPolicies?.filter((policy) => policy.ownerPolicyId === policyId) ?? [];
  const sourceRpc = source.document.rpcPolicies.filter(
    (policy) => policy.eventScope?.ownerPolicyId === policyId,
  );
  const currentRpc = base.rpcPolicies.filter(
    (policy) => policy.eventScope?.ownerPolicyId === policyId,
  );
  if (
    !sourcePolicies.length ||
    !sourceRpc.length ||
    canonicalJson(sourcePolicies) !== canonicalJson(currentPolicies) ||
    canonicalJson(sourceRpc) !== canonicalJson(currentRpc)
  )
    throw new ContractError(
      policyErrors.invalidSemantics,
      'Current owned contribution differs from the reviewed source',
    );
  const moduleBindings = await readEventAuthoringModules(client, base, verifyModules);
  return {
    ...base,
    schemaVersion: policySemanticSchemaVersions.eventLifecycle,
    moduleBindings,
    eventComposition: {
      ownerPolicyId: policyId,
      predecessor: parsed.predecessor,
      kind: 'WITHDRAW' as const,
      sourcePolicyVersionId: versionId,
      identity: {
        runtimeBindingId: identity.bindingId,
        bindingRevision: identity.bindingRevision,
        abiDigest: identity.abiDigest,
        roleId: identity.roleId,
      },
    },
    visibilityPolicies: (base.visibilityPolicies ?? []).filter(
      (policy) => policy.ownerPolicyId !== policyId,
    ),
    rpcPolicies: base.rpcPolicies.filter((policy) => policy.eventScope?.ownerPolicyId !== policyId),
  };
}
