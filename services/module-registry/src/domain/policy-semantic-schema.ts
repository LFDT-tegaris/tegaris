import { createHash } from 'node:crypto';

/** Schema meanings have distinct identities; historical v1 bytes keep theirs. */
export const policySemanticSchemaVersions = Object.freeze({
  legacy: '1.0.0',
  roleEvents: '1.1.0',
  eventLifecycle: '1.2.0',
} as const);
export type PolicySemanticSchemaVersion =
  (typeof policySemanticSchemaVersions)[keyof typeof policySemanticSchemaVersions];

const digestLabels = Object.freeze({
  [policySemanticSchemaVersions.legacy]:
    'OpenPC typed RPC/contract/argument policy semantic document v1',
  [policySemanticSchemaVersions.roleEvents]:
    'OpenPC typed RPC/contract/argument policy semantic document v1.1',
  [policySemanticSchemaVersions.eventLifecycle]:
    'OpenPC typed RPC/contract/argument policy semantic document v1.2',
});

export function isEventSemanticSchemaVersion(value: unknown): boolean {
  return (
    value === policySemanticSchemaVersions.roleEvents ||
    value === policySemanticSchemaVersions.eventLifecycle
  );
}

export function policySemanticSchemaDigest(
  version: PolicySemanticSchemaVersion = policySemanticSchemaVersions.legacy,
): Buffer {
  return createHash('sha256').update(digestLabels[version]).digest();
}

export function isPolicySemanticSchemaDigest(digest: Buffer): boolean {
  return Object.values(policySemanticSchemaVersions).some((version) =>
    digest.equals(policySemanticSchemaDigest(version)),
  );
}
