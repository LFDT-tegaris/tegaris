import { policySemanticSchemaVersions } from './policy-semantic-schema.js';
import { PolicyDocumentRejection } from './errors.js';
import type { PolicySemanticDocument } from './policy-semantics.js';

export function eventPolicyIdentity(document: PolicySemanticDocument, policyId: string) {
  const lifecycle = document.eventComposition;
  if (document.schemaVersion === policySemanticSchemaVersions.eventLifecycle) {
    if (lifecycle?.ownerPolicyId !== policyId || !lifecycle.identity || !lifecycle.kind)
      throw new PolicyDocumentRejection();
    return {
      roleId: lifecycle.identity.roleId,
      bindingId: lifecycle.identity.runtimeBindingId,
      bindingRevision: lifecycle.identity.bindingRevision,
      abiDigest: lifecycle.identity.abiDigest,
    };
  }
  const owned =
    document.visibilityPolicies?.filter((policy) => policy.ownerPolicyId === policyId) ?? [];
  const first = owned[0];
  if (
    document.eventComposition?.ownerPolicyId !== policyId ||
    first?.subject.kind !== 'ROLE' ||
    first.selector.kind !== 'EVENT'
  )
    throw new PolicyDocumentRejection();
  const roleId = first.subject.roleId;
  const bindingId = first.selector.runtimeBindingId;
  const bindingRevision = first.selector.bindingRevision;
  const abiDigest = first.selector.abiDigest;
  if (
    owned.some(
      (policy) =>
        policy.subject.kind !== 'ROLE' ||
        policy.subject.roleId !== roleId ||
        policy.selector.kind !== 'EVENT' ||
        policy.selector.runtimeBindingId !== bindingId ||
        policy.selector.bindingRevision !== bindingRevision ||
        policy.selector.abiDigest !== abiDigest,
    )
  )
    throw new PolicyDocumentRejection();
  return {
    roleId,
    bindingId,
    bindingRevision: first.selector.bindingRevision,
    abiDigest: first.selector.abiDigest,
  };
}
