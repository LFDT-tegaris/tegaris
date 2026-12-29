import { z } from 'zod';
import { runtimeBindingResponseSchema } from '../contract-assets.js';
import type { TransactionPolicy } from '../transaction-policy.js';

export interface RuntimeBindingRecord {
  readonly runtimeBindingId: string;
  readonly logicalContractId: string;
  readonly abiArtifactId: string;
  readonly chainId: string;
  readonly networkId: string;
  readonly contractAddress: string;
  readonly codeDigest: string;
  readonly genesisDigest: string;
  readonly proxyAddress: string | null;
  readonly implementationAddress: string | null;
  readonly implementationCodeDigest: string | null;
  readonly abiDigest: string;
  readonly abiVersion: string;
  readonly transactionPolicy: TransactionPolicy | null;
  readonly state: string;
  readonly policyGenerationDigest: string | null;
  readonly revision: string;
  readonly createdAt: string;
}

export interface RuntimeBindingCatalogueRecord extends RuntimeBindingRecord {
  readonly logicalName: string;
  readonly displayName: string;
}

export function bindingRecord<
  T extends Pick<
    RuntimeBindingRecord,
    'runtimeBindingId' | 'logicalContractId' | 'abiArtifactId' | 'createdAt'
  >,
>(row: T): T {
  return {
    ...row,
    runtimeBindingId: `urn:openpc:resource:${row.runtimeBindingId}`,
    logicalContractId: `urn:openpc:resource:${row.logicalContractId}`,
    abiArtifactId: `urn:openpc:resource:${row.abiArtifactId}`,
    createdAt: new Date(row.createdAt).toISOString().replace(/\.([0-9]{3})Z$/u, '.$1000Z'),
  };
}

export const runtimeBindingCatalogueRecordSchema = runtimeBindingResponseSchema.extend({
  logicalName: z.string(),
  displayName: z.string(),
});
