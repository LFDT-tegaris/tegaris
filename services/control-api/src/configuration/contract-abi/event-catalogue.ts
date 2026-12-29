import { keccak_256 } from '@noble/hashes/sha3.js';
import { canonicalParameterType, eventAbiItemSchema, eventSignature } from '../contract-assets.js';
import { ConfigurationRepositoryError, configurationErrorCodes } from '../persistence/types.js';
import {
  EVM_LOG_TOPIC_COUNT,
  MAX_EVENT_VISIBILITY_INPUTS,
  MAX_EVENT_VISIBILITY_SIGNATURE_LENGTH,
} from './limits.js';
import { unsupportedEventReasons } from './event-contracts.js';

export { eventDescriptorSchema, type EventDescriptor } from './event-contracts.js';
import type { EventDescriptor } from './event-contracts.js';

/** A bounded projection of one admitted ABI; no independent catalogue storage.
 * Topic positions follow the ABI, rather than the argument's overall index. */
export function describeAbiEvents(abi: readonly unknown[]): readonly EventDescriptor[] {
  const result: EventDescriptor[] = [];
  const signatures = new Set<string>();
  for (const item of abi) {
    if (typeof item !== 'object' || item === null || !('type' in item) || item.type !== 'event')
      continue;
    const event = eventAbiItemSchema.parse(item);
    const signature = eventSignature(event);
    let topicIndex = event.anonymous ? 0 : 1;
    if (!signature || signatures.has(signature))
      throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
    signatures.add(signature);
    const inputs = event.inputs.map((input, inputIndex) => ({
      name: input.name ?? '',
      type: canonicalParameterType(input),
      inputIndex,
      indexed: input.indexed === true,
      topicIndex: input.indexed === true ? topicIndex++ : null,
      hashed:
        input.indexed === true &&
        (input.type === 'string' ||
          input.type === 'bytes' ||
          input.type.includes('[') ||
          input.type.startsWith('tuple')),
      encodings: !input.indexed
        ? []
        : input.type.includes('[') || input.type.startsWith('tuple')
          ? ['PREHASHED' as const]
          : input.type === 'string' || input.type === 'bytes'
            ? ['SCALAR' as const, 'PREHASHED' as const]
            : ['SCALAR' as const, 'WORD' as const],
    }));
    if (topicIndex > EVM_LOG_TOPIC_COUNT)
      throw new ConfigurationRepositoryError(configurationErrorCodes.invalidContract);
    result.push({
      signature,
      anonymous: event.anonymous,
      unsupportedReason: event.anonymous
        ? unsupportedEventReasons.anonymous
        : event.inputs.length > MAX_EVENT_VISIBILITY_INPUTS
          ? unsupportedEventReasons.inputCount
          : signature.length > MAX_EVENT_VISIBILITY_SIGNATURE_LENGTH
            ? unsupportedEventReasons.signatureLength
            : null,
      topic0: event.anonymous
        ? null
        : `0x${Buffer.from(keccak_256(new TextEncoder().encode(signature))).toString('hex')}`,
      inputs,
    });
  }
  return result;
}
