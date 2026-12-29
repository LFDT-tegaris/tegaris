import { contractCounts } from '../generated/contracts.js';

export const moduleInventoryLimit = contractCounts.modules;
const retainedVersionsPerModule = 32;

/** Shared finite retained-catalogue and provenance traversal ceiling. */
export const moduleReleaseHistoryLimit = moduleInventoryLimit * retainedVersionsPerModule;
