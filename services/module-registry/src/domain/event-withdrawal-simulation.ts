import type { PolicySemanticDocument } from './policy-semantics.js';

/** Internal owner-resolved prediction data; never accepted from the browser. */
export interface WithdrawalSimulationSource {
  readonly sourcePolicyVersionId: string;
  readonly document: PolicySemanticDocument;
  readonly canonicalAbiBytes: readonly number[];
}

export const eventWithdrawalSimulationDenial = 'TYPED_EVENT_WITHDRAWAL_DENY' as const;
