import type { EventDescriptor } from '../../../../../../services/control-api/src/configuration/contract-abi/event-contracts';
import { eventPolicyLimits } from '../../../../../../services/module-registry/src/event-policy-contract';
import type { EventDefinitionDraft } from './editor-draft';

type Input = EventDescriptor['inputs'][number];
type Value = EventDefinitionDraft['rules'][number]['predicates'][number]['values'][number];
const topicWord = /^0x[0-9a-f]{64}$/u;
const hexBytes = /^0x(?:[0-9a-fA-F]{2})*$/u;

/** Form feedback only. The native owner still encodes and validates canonical ABI words. */
function validInput(input: Input, choice: Value): boolean {
  const { value, encoding } = choice;
  if (
    !input.encodings.includes(encoding) ||
    new TextEncoder().encode(value).length > eventPolicyLimits.inputBytes
  )
    return false;
  if (encoding !== 'SCALAR') return topicWord.test(value);
  if (input.type === 'string') return true; // The empty string is a legitimate indexed value.
  if (input.type === 'bytes') return hexBytes.test(value);
  if (input.type === 'address') return /^0x[0-9a-fA-F]{40}$/u.test(value);
  if (input.type === 'bool') return value === 'true' || value === 'false';
  const fixedBytes = /^bytes([0-9]+)$/u.exec(input.type);
  if (fixedBytes) return hexBytes.test(value) && value.length === 2 + Number(fixedBytes[1]) * 2;
  const integer = /^(u?int)([0-9]+)$/u.exec(input.type);
  if (!integer || !/^(?:0|-?[1-9][0-9]*)$/u.test(value)) return false;
  const width = Number(integer[2]);
  if (width < 8 || width > 256 || width % 8 !== 0) return false;
  const number = BigInt(value);
  const signed = integer[1] === 'int';
  const bound = 1n << BigInt(signed ? width - 1 : width);
  return number >= (signed ? -bound : 0n) && number < bound;
}

export function eventRestrictionIssue(
  rules: EventDefinitionDraft['rules'],
  descriptors: readonly EventDescriptor[],
): string | undefined {
  for (const rule of rules) {
    const event = descriptors.find((descriptor) => descriptor.signature === rule.signature);
    if (!event || event.unsupportedReason !== null) return 'Reselect a supported ABI event.';
    for (const predicate of rule.predicates) {
      const input = event.inputs.find((input) => input.inputIndex === predicate.inputIndex);
      if (!input?.indexed || !predicate.values.every((value) => validInput(input, value)))
        return `Check ${input?.name || `input ${predicate.inputIndex + 1}`} in ${event.signature}: enter values in the selected ABI format.`;
    }
  }
  return undefined;
}
