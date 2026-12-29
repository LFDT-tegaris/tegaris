import type { FoundationPolicy } from './foundation-policy.js';

export type FoundationPolicyRequest =
  | { readonly kind: 'READ_OR_SESSION'; readonly actionIntentId: string }
  | {
      readonly kind: 'MUTATION';
      readonly actionIntentId: string;
      readonly catalogOperationId: string;
    }
  | {
      readonly kind: 'APPROVAL';
      readonly actionIntentId: string;
      readonly candidateActionIntentId: string;
      readonly candidateOperationId: string;
    };

export type FoundationPolicyDecision =
  | { readonly decision: 'ALLOW'; readonly facts: 'NOT_REQUIRED' }
  | { readonly decision: 'DENY' | 'UNAVAILABLE' };

function supportedMutation(policy: FoundationPolicy, action: string, operation: string): boolean {
  return policy.mutations.some(([id, intent]) => id === operation && intent === action);
}

/** This evaluates policy only. The caller must separately fence the verified actor,
 * current authority, scope, action and candidate in the transaction that uses it. */
export function evaluateFoundationPolicy(
  policy: FoundationPolicy,
  request: FoundationPolicyRequest,
  nowMs: number,
): FoundationPolicyDecision {
  if (!Number.isSafeInteger(nowMs) || nowMs < policy.validFromMs || nowMs >= policy.validUntilMs)
    return { decision: 'UNAVAILABLE' };
  const allowed =
    request.kind === 'READ_OR_SESSION'
      ? policy.readActions.some((action) => action === request.actionIntentId)
      : request.kind === 'MUTATION'
        ? supportedMutation(policy, request.actionIntentId, request.catalogOperationId)
        : policy.approvalActions.some((action) => action === request.actionIntentId) &&
          supportedMutation(policy, request.candidateActionIntentId, request.candidateOperationId);
  return allowed ? { decision: 'ALLOW', facts: 'NOT_REQUIRED' } : { decision: 'DENY' };
}
