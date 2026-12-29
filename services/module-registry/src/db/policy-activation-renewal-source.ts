import {
  policyActivationRenewalSourceSchema,
  type PolicyActivationRenewalSource,
  type RenewPolicyActivation,
} from '../policy-activation-renewal-contract.js';
import { canonicalJson } from '../domain/digest.js';
import { ContractError } from '../domain/errors.js';

export function assertPolicyRenewalSource(
  input: RenewPolicyActivation,
  current: PolicyActivationRenewalSource,
): void {
  const commandFields = new Set(['command', 'actionIntentId', 'actionIntentDigest', 'reason']);
  const source = Object.fromEntries(
    Object.entries(input).filter(([key]) => !commandFields.has(key)),
  );
  const parsed = policyActivationRenewalSourceSchema.safeParse(source);
  if (!parsed.success || canonicalJson(parsed.data) !== canonicalJson(current))
    throw new ContractError('PC-POLICY-2003');
}
