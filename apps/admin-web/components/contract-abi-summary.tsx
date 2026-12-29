'use client';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
export function AbiCandidateSummary({ candidate }: { candidate: Record<string, unknown> }) {
  const provenance = candidate.provenance;
  const source =
    provenance && typeof provenance === 'object' && !Array.isArray(provenance)
      ? (provenance as Record<string, unknown>)
      : undefined;
  return (
    <>
      {(['source', 'locator', 'retrievedAt', 'sourceDigest'] as const).map((field) => {
        const value = source?.[field];
        if (typeof value !== 'string' || !value) return null;
        const label = {
          source: 'Source type',
          locator: 'Source location',
          retrievedAt: 'Retrieved at',
          sourceDigest: 'Original source digest',
        }[field];
        return (
          <DetailRow key={field} label={label} help="Included in the verified ABI request.">
            {field === 'sourceDigest' ? <CopyValue value={value} label={label} /> : value}
          </DetailRow>
        );
      })}
      {Array.isArray(candidate.abi) && (
        <DetailRow label="ABI entries" help="The ABI submitted for import.">
          {candidate.abi.length}
        </DetailRow>
      )}
    </>
  );
}
