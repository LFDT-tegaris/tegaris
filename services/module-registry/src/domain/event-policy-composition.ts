import { eventVisibility } from '../../../../packages/security-kernel/src/event-visibility.js';
import { ContractError, policyErrors } from './errors.js';
import { uuidV7 } from './operation-id.js';
import type { PolicySemanticDocument } from './policy-semantics.js';
import { policySemanticSchemaVersions } from './policy-semantic-schema.js';
import type { VisibilityPolicy } from './visibility-policy.js';

export interface ResolvedEventContribution {
  readonly signature: string;
  readonly fields: readonly string[];
  readonly filter: NonNullable<VisibilityPolicy['eventFilter']>;
}

/** Replace exactly one owned static-event group, retaining every peer family.
 * Scope/currentness and module closure are fenced by the caller's transaction. */
export function composeEventPolicy(input: {
  readonly policyId: string;
  readonly predecessor: NonNullable<PolicySemanticDocument['eventComposition']>['predecessor'];
  readonly base: PolicySemanticDocument;
  readonly moduleBindings: PolicySemanticDocument['moduleBindings'];
  readonly runtimeBindingId: string;
  readonly bindingRevision: string;
  readonly abiDigest: string;
  readonly roleId: string;
  readonly events: readonly ResolvedEventContribution[];
}): PolicySemanticDocument {
  const { base } = input;
  const owned = (base.visibilityPolicies ?? []).filter(
    (policy) => policy.ownerPolicyId === input.policyId,
  );
  if (
    owned.some(
      (policy) =>
        policy.subject.kind !== 'ROLE' ||
        policy.subject.roleId !== input.roleId ||
        policy.selector.kind !== 'EVENT' ||
        policy.selector.runtimeBindingId !== input.runtimeBindingId,
    )
  )
    throw new ContractError(
      policyErrors.invalidSemantics,
      'Clone the policy to change its role or contract',
    );
  // The owner resolves the complete verified successor union before composing.
  const modules = new Map(input.moduleBindings.map((binding) => [binding.moduleId, binding]));
  if (
    modules.size !== input.moduleBindings.length ||
    base.moduleBindings.some((binding) => !modules.has(binding.moduleId))
  )
    throw new ContractError(policyErrors.invalidSemantics, 'Composition module closure incomplete');
  const policies: VisibilityPolicy[] = input.events.map((event) => ({
    policyId:
      owned.find(
        (policy) =>
          policy.selector.kind === 'EVENT' && policy.selector.eventSignature === event.signature,
      )?.policyId ?? uuidV7(),
    ownerPolicyId: input.policyId,
    selector: {
      kind: 'EVENT',
      runtimeBindingId: input.runtimeBindingId,
      bindingRevision: input.bindingRevision,
      abiDigest: input.abiDigest,
      eventSignature: event.signature,
    },
    mode: 'STATIC',
    effect: 'ALLOW',
    subject: { kind: 'ROLE', roleId: input.roleId },
    purpose: eventVisibility.purpose,
    requiredRoles: [input.roleId],
    dimensions: ['EXISTENCE', 'METADATA', 'PAYLOAD'],
    fields: event.fields,
    conditions: [],
    eventFilter: event.filter,
  }));
  return {
    ...base,
    eventComposition: {
      ownerPolicyId: input.policyId,
      predecessor: input.predecessor,
      kind: 'UPSERT',
      identity: {
        runtimeBindingId: input.runtimeBindingId,
        bindingRevision: input.bindingRevision,
        abiDigest: input.abiDigest,
        roleId: input.roleId,
      },
    },
    schemaVersion: policySemanticSchemaVersions.eventLifecycle,
    moduleBindings: [...modules.values()].sort((a, b) =>
      a.moduleId < b.moduleId ? -1 : a.moduleId > b.moduleId ? 1 : 0,
    ),
    visibilityPolicies: [
      ...(base.visibilityPolicies ?? []).filter(
        (policy) => policy.ownerPolicyId !== input.policyId,
      ),
      ...policies,
    ],
    rpcPolicies: [
      ...base.rpcPolicies.filter((policy) => policy.eventScope?.ownerPolicyId !== input.policyId),
      {
        schemaVersion: policySemanticSchemaVersions.roleEvents,
        participantId: base.participantId,
        privacyDomainId: base.privacyDomainId,
        eventScope: {
          ownerPolicyId: input.policyId,
          runtimeBindingId: input.runtimeBindingId,
          roleId: input.roleId,
        },
        rules: eventVisibility.methods.map((method) => ({
          method,
          effect: 'ALLOW',
          requiredRoles: [input.roleId],
        })),
      },
    ],
  };
}
