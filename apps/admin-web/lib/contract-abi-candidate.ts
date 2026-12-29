import { z } from 'zod';
import {
  abiProvenanceSources,
  MAX_ABI_SOURCE_BYTES,
} from '../../../services/control-api/src/configuration/contract-abi/provenance';
import { MAX_ABI_ITEMS } from '../../../services/control-api/src/configuration/contract-abi/limits';
import { digestJson } from './deployment-transaction';

const sourceFields = z.strictObject({
  resourceId: z.uuidv7().optional(),
  abiSource: z.string().min(1),
  source: z.enum(abiProvenanceSources),
  locator: z.string().min(1).max(2048),
  retrievedAt: z.iso.datetime({ offset: true }),
});

async function digestBytes(bytes: Uint8Array<ArrayBuffer>) {
  const value = await crypto.subtle.digest('SHA-256', bytes);
  return `sha256:${Array.from(new Uint8Array(value), (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

/** Reconstruct the existing BFF's transformed candidate from the original UTF-8 source. */
export async function abiCandidate(
  fields: Record<string, unknown>,
  reason: string,
  actionIntentId: string,
  actionIntentDigest: string,
) {
  const input = sourceFields.parse(fields);
  const bytes = new TextEncoder().encode(input.abiSource);
  if (bytes.length > MAX_ABI_SOURCE_BYTES) throw Error('ABI source is too large');
  const parsed: unknown = JSON.parse(input.abiSource);
  if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > MAX_ABI_ITEMS)
    throw Error('Choose a bounded ABI JSON array');
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 8192)
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 8192));
  return {
    ...(input.resourceId ? { resourceId: input.resourceId } : {}),
    abi: parsed,
    sourceDocument: btoa(binary),
    abiDigest: await digestJson(parsed),
    provenance: {
      source: input.source,
      locator: input.locator,
      retrievedAt: input.retrievedAt,
      sourceDigest: await digestBytes(bytes),
    },
    reason,
    actionIntentId,
    actionIntentDigest,
  };
}

/** The sealed review retains the full body; do not duplicate its large source in localStorage. */
export function compactAbiCandidate(candidate: Record<string, unknown>) {
  const { abi: _abi, sourceDocument: _sourceDocument, ...summary } = candidate;
  return summary;
}

/** The owner returns UTC timestamps with normalized fractional precision. */
export function sameAbiTimestamp(left: string, right: string) {
  const extraPrecision = (value: string) =>
    (value.match(/\.(\d+)(?=Z|[+-]\d{2}:\d{2}$)/u)?.[1] ?? '')
      .padEnd(3, '0')
      .slice(3)
      .replace(/0+$/u, '');
  const a = Date.parse(left),
    b = Date.parse(right);
  return Number.isFinite(a) && a === b && extraPrecision(left) === extraPrecision(right);
}
