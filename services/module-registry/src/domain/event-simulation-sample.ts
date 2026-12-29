import type { WithdrawalSimulationSource } from './event-withdrawal-simulation.js';
import { describeAbiEvents } from '../../../control-api/src/configuration/contract-abi/event-catalogue.js';
import { ContractError, policyErrors } from './errors.js';
import { encodeEventPredicates } from './event-predicate-codec.js';
import type { PolicySemanticDocument, VisibilitySimulationRequest } from './policy-semantics.js';
import type { AdmittedVisibilityResource } from './visibility-policy.js';

/** Samples remain predictions. This codec resolves ABI words without a chain
 * request, lease, transaction, historical fetch or admitted event Fact. */
export function resolveEventSimulationSample(
  document: PolicySemanticDocument,
  request: VisibilitySimulationRequest,
  resources: readonly AdmittedVisibilityResource[],
  withdrawalSource?: WithdrawalSimulationSource,
): VisibilitySimulationRequest {
  const selected = (withdrawalSource?.document ?? document).visibilityPolicies?.find(
    (policy) => policy.policyId === request.visibilityPolicyId,
  );
  if (selected?.subject.kind !== 'ROLE') return request;
  if (selected.selector.kind !== 'EVENT' || !request.eventSample)
    throw new ContractError(policyErrors.invalidSemantics, 'Exact event sample required');
  const selector = selected.selector;
  const binding = resources.find(
    (resource) =>
      resource.selector.kind === 'EVENT' &&
      resource.selector.runtimeBindingId === selector.runtimeBindingId &&
      resource.selector.bindingRevision === selector.bindingRevision &&
      resource.selector.abiDigest === selector.abiDigest &&
      resource.selector.eventSignature === selector.eventSignature,
  )?.contractBinding;
  const historicalAbi: unknown = withdrawalSource
    ? JSON.parse(Buffer.from(withdrawalSource.canonicalAbiBytes).toString('utf8'))
    : undefined;
  const canonicalAbi = withdrawalSource
    ? Array.isArray(historicalAbi)
      ? historicalAbi
      : undefined
    : binding?.canonicalAbi;
  if (!canonicalAbi)
    throw new ContractError(policyErrors.invalidSemantics, 'Event sample source unavailable');
  const descriptor = describeAbiEvents(canonicalAbi).find(
    (event) => event.signature === selector.eventSignature,
  );
  if (!descriptor || descriptor.unsupportedReason !== null || !descriptor.topic0)
    throw new ContractError(policyErrors.invalidSemantics, 'Event sample layout unsupported');
  const indexed = descriptor.inputs
    .filter((input) => input.indexed)
    .map((input) => {
      if (input.topicIndex === null)
        throw new ContractError(
          policyErrors.invalidSemantics,
          'Indexed topic position unavailable',
        );
      return { ...input, topicIndex: input.topicIndex };
    });
  const sample = request.eventSample;
  const values =
    'values' in sample
      ? sample.values
      : indexed.map((input) => ({
          inputIndex: input.inputIndex,
          encoding: input.hashed ? ('PREHASHED' as const) : ('WORD' as const),
          value: sample.topics[input.topicIndex],
        }));
  if (
    ('topics' in sample &&
      (sample.topics.length !== indexed.length + 1 || sample.topics[0] !== descriptor.topic0)) ||
    values.length !== indexed.length ||
    new Set(values.map((value) => value.inputIndex)).size !== values.length ||
    values.some(
      (value) =>
        !indexed.some((input) => input.inputIndex === value.inputIndex) ||
        value.value === undefined,
    )
  )
    throw new ContractError(
      policyErrors.invalidSemantics,
      'One sample value per indexed input required',
    );
  const filter = encodeEventPredicates({
    canonicalAbi,
    eventSignature: descriptor.signature,
    predicates: values.map(({ inputIndex, encoding, value }) => {
      if (value === undefined)
        throw new ContractError(policyErrors.invalidSemantics, 'Event sample value missing');
      return { inputIndex, values: [{ encoding, value }] };
    }),
  });
  return {
    ...request,
    eventSample: {
      blockNumber: sample.blockNumber,
      topics: [
        descriptor.topic0,
        ...indexed.map((input) => {
          const words = filter.indexedTopics[String(input.topicIndex)];
          const value = words?.[0];
          if (words?.length !== 1 || value === undefined)
            throw new ContractError(
              policyErrors.invalidSemantics,
              'Event sample encoding rejected',
            );
          return value;
        }),
      ],
    },
  };
}
