import { availableRecipientAllocation } from '../platform-contract-catalogue/recipient-reads.js';
import type { PoolClient } from 'pg';
import { selectPage, type ListRequest } from '../pagination.js';
import { canonicalAbiBytes } from '../contract-assets.js';
import { sha256 } from '../digest.js';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';
const urn = (value: string) => `urn:openpc:resource:${value}`;
const timestamp = (value: string) =>
  new Date(value).toISOString().replace(/\.([0-9]{3})Z$/u, '.$1000Z');

export interface AbiArtifactRecord {
  readonly abiArtifactId: string;
  readonly abiDigest: string;
  readonly provenance: {
    readonly source: string;
    readonly locator: string;
    readonly retrievedAt: string;
    readonly sourceDigest: string;
  };
  readonly canonicalAbi: readonly unknown[];
  readonly policyGenerationDigest: string | null;
  readonly revision: string;
  readonly createdAt: string;
}
export type AbiArtifactSummary = Omit<AbiArtifactRecord, 'canonicalAbi'>;

export function abiRecord(row: {
  readonly abiArtifactId: string;
  readonly abiDigest: string;
  readonly provenanceSource: string;
  readonly provenanceLocator: string;
  readonly provenanceRetrievedAt: string;
  readonly provenanceSourceDigest: string;
  readonly canonicalAbi: readonly unknown[];
  readonly policyGenerationDigest: string | null;
  readonly revision: string;
  readonly createdAt: string;
}): AbiArtifactRecord {
  return {
    abiArtifactId: urn(row.abiArtifactId),
    abiDigest: row.abiDigest,
    provenance: {
      source: row.provenanceSource,
      locator: row.provenanceLocator,
      retrievedAt: row.provenanceRetrievedAt,
      sourceDigest: row.provenanceSourceDigest,
    },
    canonicalAbi: row.canonicalAbi,
    policyGenerationDigest: row.policyGenerationDigest,
    revision: row.revision,
    createdAt: timestamp(row.createdAt),
  };
}

export const abiProjection = `abi_artifact_id as "abiArtifactId",abi_digest as "abiDigest",
  provenance_source as "provenanceSource",provenance_locator as "provenanceLocator",
  to_char(provenance_retrieved_at at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') as "provenanceRetrievedAt",
  provenance_source_digest as "provenanceSourceDigest",canonical_abi as "canonicalAbi",
  policy_generation_digest as "policyGenerationDigest",revision::text,
  created_at::text as "createdAt"`;

type AbiRow = Parameters<typeof abiRecord>[0] & { readonly updatedAt: string };

/** Paged inventory and exact-digest reuse under per-artifact disclosure authority. This
 * lookup does not depend on a deployed binding or active event policy. */
export function readAbiCatalogue(client: PoolClient, request: ListRequest, summary = false) {
  if (
    !request.visibility ||
    (request.filter !== undefined &&
      (request.filter.field !== 'abiDigest' ||
        request.filter.operator !== 'eq' ||
        !/^sha256:[0-9a-f]{64}$/u.test(request.filter.value)))
  )
    throw new ConfigurationRepositoryError(configurationErrorCodes.invalidInput);
  return selectPage<AbiRow, AbiArtifactRecord | AbiArtifactSummary>(client, request, {
    table: `(select artifact.*,artifact.created_at as updated_at from control.abi_artifact artifact
        where ${availableRecipientAllocation('artifact', 'abi_artifact_id')}) abi_artifact`,
    visibilityAlias: 'abi_artifact',
    idColumn: 'abi_artifact_id',
    projection: `${abiProjection},updated_at::text as "updatedAt"`,
    filterColumns: { abiDigest: 'abi_digest' },
    rowId: (row) => row.abiArtifactId,
    rowUpdatedAt: (row) => row.updatedAt,
    map: (row) => {
      if (sha256(canonicalAbiBytes(row.canonicalAbi)) !== row.abiDigest)
        throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
      const full = abiRecord(row);
      if (!summary) return full;
      const { canonicalAbi: _canonicalAbi, ...result } = full;
      return result;
    },
  });
}
