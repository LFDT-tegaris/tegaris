import { z } from 'zod';
import { canonicalAbiBytes, eventSignature, functionSignature } from '../contract-assets.js';
import { MAX_ABI_ITEMS } from '../contract-abi/limits.js';
import { MAX_ABI_SOURCE_BYTES } from '../contract-abi/provenance.js';
import { sha256 } from '../digest.js';
import { ConfigurationRepositoryError } from '../persistence/types.js';

const signature = z.string().min(3).max(4096);
const selection = z.discriminatedUnion('mode', [
  z.strictObject({ mode: z.literal('ALL_IN_VERSION') }),
  z.strictObject({
    mode: z.literal('SELECTED'),
    signatures: z
      .array(signature)
      .max(MAX_ABI_ITEMS)
      .refine(
        (values) => new Set(values).size === values.length,
        'Select each signature only once',
      ),
  }),
]);

export const allocationSelectionSchema = z.strictObject({
  versionId: z.uuidv7(),
  recipientParticipantId: z.uuidv7(),
  recipientPrivacyDomainId: z.uuidv7(),
  methods: selection,
  events: selection,
});

/** Loaded by the catalogue owner, never accepted as client authority. ABI
 * creation retains the existing complete ABI/provenance validation. */
export interface CatalogueVersionSelectionSource {
  readonly versionId: string;
  readonly state: 'ACTIVE' | 'QUARANTINED' | 'RETIRED';
  readonly abiDigest: string;
  readonly canonicalAbi: readonly unknown[];
}

export interface ExplicitAllocationSelection {
  readonly versionId: string;
  readonly recipientParticipantId: string;
  readonly recipientPrivacyDomainId: string;
  readonly methodSignatures: readonly string[];
  readonly eventSignatures: readonly string[];
}

function invalid(): never {
  throw new ConfigurationRepositoryError('PC-FACT-4001');
}

/** Resolve All against one immutable server-owned version. The persisted
 * selection is always explicit; it cannot expand when another version arrives.
 * This is a resource ceiling, not a user/workload grant or a policy decision. */
export function resolveAllocationSelection(
  source: CatalogueVersionSelectionSource,
  input: unknown,
): ExplicitAllocationSelection {
  const request = allocationSelectionSchema.parse(input);
  if (
    source.state !== 'ACTIVE' ||
    request.versionId !== source.versionId ||
    source.canonicalAbi.length > MAX_ABI_ITEMS
  )
    invalid();
  const bytes = canonicalAbiBytes(source.canonicalAbi);
  if (bytes.length > MAX_ABI_SOURCE_BYTES || sha256(bytes) !== source.abiDigest) invalid();
  const methods = new Set<string>(),
    events = new Set<string>();
  for (const item of source.canonicalAbi) {
    if (!item || typeof item !== 'object') invalid();
    const kind = (item as { type?: unknown }).type;
    if (kind !== 'function' && kind !== 'event') continue;
    const value = kind === 'function' ? functionSignature(item) : eventSignature(item);
    if (value === undefined) invalid();
    const entries = kind === 'function' ? methods : events;
    if (entries.has(value)) invalid();
    entries.add(value);
  }
  const resolve = (selected: z.infer<typeof selection>, available: ReadonlySet<string>) => {
    const values = selected.mode === 'ALL_IN_VERSION' ? [...available] : [...selected.signatures];
    if (values.some((value) => !available.has(value))) invalid();
    return values.sort();
  };
  return {
    versionId: source.versionId,
    recipientParticipantId: request.recipientParticipantId,
    recipientPrivacyDomainId: request.recipientPrivacyDomainId,
    methodSignatures: resolve(request.methods, methods),
    eventSignatures: resolve(request.events, events),
  };
}
