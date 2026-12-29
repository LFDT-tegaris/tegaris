import { z } from 'zod';
import { simulationActor } from './event-simulation';

import { deploymentCustodyKey } from './transaction-custody-keys';
export { deploymentCustodyKey };
export const deploymentHistoryKey = 'openpc:deployment-transaction-history:v1';
export function deploymentOriginalPresent() {
  try {
    return localStorage.getItem(deploymentCustodyKey) !== null;
  } catch {
    return true;
  }
}
const legacyValue = z
  .object({
    reviewToken: z.string().optional(),
    approvalId: z.string().optional(),
    kind: z.string().optional(),
  })
  .strict();
const legacyRecord = z.object({ actor: simulationActor, value: legacyValue });
export function legacyDeploymentPresent() {
  try {
    for (const storage of [localStorage, sessionStorage]) {
      for (let i = 0; i < storage.length; i++) {
        const name = storage.key(i);
        // Wallet binding is a deployment stage, but the older Workbench stores
        // that stage under its own mode rather than the deployment mode.
        if (
          !name?.startsWith('openpc:transaction-workbench:v1:deployment') &&
          !name?.startsWith('openpc:transaction-workbench:v1:wallets') &&
          !name?.startsWith('openpc:transaction-workbench:v1:policy')
        )
          continue;
        const raw = storage.getItem(name);
        if (raw === null) continue;
        const parsed = legacyRecord.safeParse(JSON.parse(raw));
        if (!parsed.success || parsed.data.value.reviewToken || parsed.data.value.approvalId)
          return true;
      }
    }
    return false;
  } catch {
    return true;
  }
}
