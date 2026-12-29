import { configurationMutationOperation } from '../../../packages/security-kernel/src/configuration-operations';
export const providerReviewKinds = [
  'provider-profile',
  'provider-qualification',
  'provider-observation-renewal',
] as const;
export type ProviderReviewKind = (typeof providerReviewKinds)[number];
const registry = {
  'provider-profile': {
    operation: 'CFG-OP-CREATE-PROVIDER-PROFILE',
    evidence: 'CREATE_PROVIDER_PROFILES',
  },
  'provider-qualification': {
    operation: 'CFG-OP-QUALIFY-PROVIDER-PROFILE',
    evidence: 'APPROVE_PROVIDER_PROFILE',
  },
  'provider-observation-renewal': {
    operation: 'CFG-OP-UPDATE-PROVIDER-PROFILE',
    evidence: 'UPDATE_PROVIDER_PROFILES',
  },
} as const;
export async function providerReviewAction(kind: ProviderReviewKind) {
  const item = registry[kind],
    op = configurationMutationOperation(item.operation);
  const bytes = new TextEncoder().encode(
    [
      op.actionIntentId,
      op.resourceType,
      op.operationClass,
      'HIGH',
      'true',
      'true',
      'true',
      'AUTHORIZED_ONLY',
      'REDACTED',
      item.evidence,
    ].join('\0'),
  );
  const hash = await crypto.subtle.digest('SHA-256', bytes);
  return {
    id: op.actionIntentId,
    digest:
      'sha256:' + Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join(''),
  };
}
