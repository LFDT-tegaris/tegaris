import type { EventLifecycleRecord } from './use-lifecycle-record';
import type { EventRuleDraft } from './event-rules';

export interface EventAuthoringSeed {
  mode: 'EDIT' | 'CLONE';
  source: EventLifecycleRecord;
  rules: EventRuleDraft[];
}

/** Copy canonical topic words without decoding or silently dropping a restriction. */
export function eventAuthoringSeed(
  source: EventLifecycleRecord,
  mode: EventAuthoringSeed['mode'],
): EventAuthoringSeed | undefined {
  if (source.kind !== 'UPSERT' || !source.events.length) return;
  const rules: EventRuleDraft[] = [];
  for (const event of source.events) {
    const descriptor = event.descriptor;
    if (!descriptor || descriptor.unsupportedReason || descriptor.anonymous) return;
    const predicates: EventRuleDraft['predicates'] = [];
    for (const [topic, values] of Object.entries(event.filter.indexedTopics)) {
      const input = descriptor.inputs.find(
        (input) => input.indexed && String(input.topicIndex) === topic,
      );
      if (!input || !values.length) return;
      const encoding = input.hashed ? 'PREHASHED' : 'WORD';
      if (!input.encodings.includes(encoding)) return;
      predicates.push({
        inputIndex: input.inputIndex,
        values: values.map((value) => ({ encoding, value })),
      });
    }
    rules.push({
      signature: event.signature,
      predicates: predicates.sort((a, b) => a.inputIndex - b.inputIndex),
      ...(event.filter.fromBlock === undefined ? {} : { fromBlock: event.filter.fromBlock }),
      ...(event.filter.toBlock === undefined ? {} : { toBlock: event.filter.toBlock }),
    });
  }
  return { mode, source, rules };
}

export function nextEventVersion(value: string) {
  const match = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u.exec(value);
  if (!match || match[1] === undefined || match[2] === undefined || match[3] === undefined)
    return '';
  return `${match[1]}.${match[2]}.${BigInt(match[3]) + 1n}`;
}
