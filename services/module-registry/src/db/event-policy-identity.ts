import { eventPolicyIdentity } from '../domain/event-policy-identity.js';
import type { PoolClient } from 'pg';
import { ContractError, PolicyDocumentRejection, policyErrors } from '../domain/errors.js';
import { validatePolicySemantics } from '../domain/policy-semantics.js';
import {
  policySemanticSchemaDigest,
  policySemanticSchemaVersions,
  isEventSemanticSchemaVersion,
} from '../domain/policy-semantic-schema.js';
import { lockModuleAdmission } from './module-admission-lock.js';
import { readEventPolicySource } from './event-policy-source.js';

/** All immutable-version entrypoints take these fences in the same order.
 * Serializable predicate conflicts retry the original transaction when a first
 * version committed after its snapshot. Neither fence spans external I/O. */
export async function fenceEventPolicyIdentity(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string; policyId: string },
): Promise<void> {
  await lockModuleAdmission(client, scope, true);
  await client.query('select pg_advisory_xact_lock(hashtextextended($1,0))', [
    `event-policy-identity:${scope.participantId}:${scope.privacyDomainId}:${scope.policyId}`,
  ]);
}

/** Historical canonical source pins identity independently of the selected base.
 * Never load a current ABI merely to establish what an immutable version named. */
export async function assertEventPolicyIdentity(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string; policyId: string },
  candidateBytes: Buffer,
): Promise<void> {
  const previous = await client.query<{ bytes: Buffer; digest: Buffer }>(
    `select semantic_cbor as bytes,semantic_digest as digest from control.policy_version
      where participant_id=$1 and privacy_domain_id=$2 and policy_id=$3 and schema_digest=any($4::bytea[])
      order by created_at,policy_version_id limit 1`,
    [
      scope.participantId,
      scope.privacyDomainId,
      scope.policyId,
      [
        policySemanticSchemaDigest(policySemanticSchemaVersions.roleEvents),
        policySemanticSchemaDigest(policySemanticSchemaVersions.eventLifecycle),
      ],
    ],
  );
  const candidate = validatePolicySemantics(
    Array.from(candidateBytes),
    'DECODE_SEMANTICS',
  ).document;
  const prior = previous.rows[0];
  if (!prior && !isEventSemanticSchemaVersion(candidate.schemaVersion)) return;
  const proposed = eventPolicyIdentity(candidate, scope.policyId);
  if (candidate.eventComposition?.kind === 'WITHDRAW') {
    const versionId = candidate.eventComposition.sourcePolicyVersionId;
    if (!versionId) throw new PolicyDocumentRejection();
    const source = await readEventPolicySource(client, scope, versionId);
    if (
      source.policyId !== scope.policyId ||
      !(source.document.visibilityPolicies ?? []).some(
        (policy) => policy.ownerPolicyId === scope.policyId,
      )
    )
      throw new PolicyDocumentRejection();
    const original = eventPolicyIdentity(source.document, scope.policyId);
    if (
      original.roleId !== proposed.roleId ||
      original.bindingId !== proposed.bindingId ||
      original.bindingRevision !== proposed.bindingRevision ||
      original.abiDigest !== proposed.abiDigest
    )
      throw new PolicyDocumentRejection();
  }
  if (!prior) return;
  const canonical = validatePolicySemantics(Array.from(prior.bytes), 'DECODE_SEMANTICS');
  if (
    !canonical.digest.equals(prior.digest) ||
    canonical.document.participantId !== scope.participantId ||
    canonical.document.privacyDomainId !== scope.privacyDomainId
  )
    throw new ContractError(policyErrors.invalidSemantics, 'Historical event identity unavailable');
  const pinned = eventPolicyIdentity(canonical.document, scope.policyId);
  if (pinned.roleId !== proposed.roleId || pinned.bindingId !== proposed.bindingId)
    throw new PolicyDocumentRejection();
}
