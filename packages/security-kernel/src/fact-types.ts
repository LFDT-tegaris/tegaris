/** Closed Fact Bridge transport classes; a class grants no fact authority. */
export const factTypes = [
  'CONTRACT_STATE_CALL',
  'RELATIONSHIP',
  'EXTERNAL_DECISION',
  'TRANSACTION_VISIBILITY',
] as const;
export type FactType = (typeof factTypes)[number];

/** Existing registered operation; transport credentials do not grant admission. */
export const factArtifactUpdateOperation = {
  actionIntentId: 'ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1',
  actionIntentDigest: 'sha256:1e0f1ff216ab9a4d35b7467f767710e05e827dc8e40943aa35d6719298c5ac2a',
} as const;
