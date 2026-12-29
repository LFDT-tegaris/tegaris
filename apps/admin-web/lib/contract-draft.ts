import { z } from 'zod';
import { simulationActor } from './event-simulation';

export const contractDraftKinds = [
  'contract-asset',
  'contract-binding',
  'contract-abi',
  'contract-method',
] as const;
export type ContractDraftKind = (typeof contractDraftKinds)[number];
export const contractDraft = z.strictObject({
  actor: simulationActor,
  values: z.record(z.string(), z.string()),
  reason: z.string(),
});
export type ContractDraft = z.infer<typeof contractDraft>;
export const contractDraftKey = (kind: ContractDraftKind) =>
  `openpc:contract-registration-draft:v1:${kind}`;
export function contractDraftPresent() {
  try {
    for (const kind of contractDraftKinds) {
      const raw = localStorage.getItem(contractDraftKey(kind));
      if (raw === null) continue;
      const value = contractDraft.safeParse(JSON.parse(raw));
      if (!value.success || value.data.reason || Object.values(value.data.values).some(Boolean))
        return true;
    }
    return false;
  } catch {
    return true;
  }
}
