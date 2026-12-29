'use client';
import { useState } from 'react';
import type { EventDescriptor } from '../../../../../../services/control-api/src/configuration/contract-abi/event-contracts';
import type { EventPolicyAuthoring } from '../../../../../../services/module-registry/src/event-policy-contract';
import { eventPolicyLimits } from '../../../../../../services/module-registry/src/event-policy-contract';
import { FloatingInput, FloatingTextarea, FloatingSelect } from '../floating-field';

export type EventRuleDraft = EventPolicyAuthoring['events'][number];
type Predicate = EventRuleDraft['predicates'][number];
const predicateModes = ['ANY', 'EQUALS', 'ONE_OF'] as const;
type PredicateMode = (typeof predicateModes)[number];

export function EventRuleFields({
  descriptor,
  value,
  onChange,
  disabled,
}: {
  descriptor: EventDescriptor;
  value: EventRuleDraft;
  onChange(value: EventRuleDraft): void;
  disabled?: boolean;
}) {
  const [modes, setModes] = useState<Record<number, PredicateMode>>({});
  function predicate(inputIndex: number, update?: Predicate) {
    onChange({
      ...value,
      predicates: [
        ...value.predicates.filter((predicate) => predicate.inputIndex !== inputIndex),
        ...(update ? [update] : []),
      ].sort((a, b) => a.inputIndex - b.inputIndex),
    });
  }
  return (
    <fieldset
      disabled={disabled}
      className="grid min-w-0 gap-4 rounded-lg border border-[color:var(--border)] p-4"
    >
      <legend className="break-all px-1 font-mono text-xs font-medium">
        {descriptor.signature}
      </legend>
      <div className="grid min-w-0 items-start gap-3 lg:grid-cols-2">
        {descriptor.inputs
          .filter((input) => input.indexed)
          .map((input) => {
            const selected = value.predicates.find(
              (predicate) => predicate.inputIndex === input.inputIndex,
            );
            const encoding = selected?.values[0]?.encoding ?? input.encodings[0] ?? 'SCALAR';
            const mode = !selected
              ? 'ANY'
              : (modes[input.inputIndex] ?? (selected.values.length > 1 ? 'ONE_OF' : 'EQUALS'));
            const multiple = mode === 'ONE_OF';
            return (
              <div
                key={input.inputIndex}
                className="grid min-w-0 items-start gap-3 rounded-md bg-[color:var(--canvas)] p-3 sm:grid-cols-2"
              >
                <span className="text-sm font-semibold sm:col-span-2">
                  {input.name || `Input ${input.inputIndex + 1}`}{' '}
                  <span className="font-normal text-[color:var(--muted)]">
                    {input.type} · {input.indexed ? 'indexed' : 'event data'}
                  </span>
                </span>
                <>
                  <FloatingSelect
                    label="Allowed values"
                    wrapperClassName={selected ? undefined : 'sm:col-span-2'}
                    value={mode}
                    onChange={(event) => {
                      const nextMode = predicateModes.find((mode) => mode === event.target.value);
                      if (!nextMode) return;
                      setModes((modes) => ({ ...modes, [input.inputIndex]: nextMode }));
                      if (nextMode === 'ANY') predicate(input.inputIndex);
                      else {
                        const values = selected?.values.length
                          ? selected.values
                          : [{ encoding, value: '' }];
                        predicate(input.inputIndex, {
                          inputIndex: input.inputIndex,
                          values: nextMode === 'EQUALS' ? values.slice(0, 1) : values,
                        });
                      }
                    }}
                  >
                    <option value="ANY">Any value</option>
                    <option value="EQUALS">Equals</option>
                    <option value="ONE_OF">Any of these values</option>
                  </FloatingSelect>
                  {selected ? (
                    <>
                      <FloatingSelect
                        label="Value format"
                        required
                        value={encoding}
                        onChange={(event) => {
                          const next = input.encodings.find(
                            (encoding) => encoding === event.target.value,
                          );
                          if (!next) return;
                          predicate(input.inputIndex, {
                            ...selected,
                            values: selected.values.map((value) => ({
                              encoding: next,
                              value: value.value,
                            })),
                          });
                        }}
                      >
                        {input.encodings.includes('SCALAR') ? (
                          <option value="SCALAR">
                            {input.hashed ? 'Original value (hashed by ABI rules)' : 'ABI value'}
                          </option>
                        ) : null}
                        {input.hashed ? (
                          <option value="PREHASHED">Prehashed indexed value (32 bytes)</option>
                        ) : (
                          <option value="WORD">Encoded ABI topic word (32 bytes)</option>
                        )}
                      </FloatingSelect>
                      <div className="min-w-0 sm:col-span-2">
                        {multiple ? (
                          <FloatingTextarea
                            label="One value per line"
                            required
                            rows={3}
                            maxLength={
                              eventPolicyLimits.alternatives * (eventPolicyLimits.inputBytes + 1)
                            }
                            value={selected.values.map((value) => value.value).join('\n')}
                            onChange={(event) =>
                              predicate(input.inputIndex, {
                                ...selected,
                                values: event.target.value
                                  .split('\n')
                                  .map((value) => ({ encoding, value })),
                              })
                            }
                          />
                        ) : (
                          <FloatingInput
                            label="Value"
                            required
                            value={selected.values[0]?.value ?? ''}
                            maxLength={eventPolicyLimits.inputBytes}
                            spellCheck={false}
                            onChange={(event) =>
                              predicate(input.inputIndex, {
                                ...selected,
                                values: [{ encoding, value: event.target.value }],
                              })
                            }
                          />
                        )}
                      </div>
                      <p className="text-xs leading-relaxed text-[color:var(--muted)] sm:col-span-2">
                        {encoding === 'PREHASHED'
                          ? 'Use the indexed value’s hash, not its original text. Complex arrays and tuples require a precomputed hash.'
                          : encoding === 'WORD'
                            ? 'Enter exactly one canonical 0x-prefixed 32-byte ABI word.'
                            : input.type === 'bool'
                              ? 'Use true or false.'
                              : input.type.startsWith('int') || input.type.startsWith('uint')
                                ? 'Use an exact decimal integer; widths are checked by the owner.'
                                : input.type === 'address'
                                  ? 'Use a 0x-prefixed 20-byte address.'
                                  : input.type.startsWith('bytes')
                                    ? 'Use 0x-prefixed bytes with the declared width.'
                                    : 'The original string is hashed using Ethereum Keccak-256.'}
                      </p>
                    </>
                  ) : null}
                </>
              </div>
            );
          })}
      </div>
      {descriptor.inputs.some((input) => !input.indexed) ? (
        <details className="rounded-md border border-[color:var(--border)] p-3">
          <summary className="cursor-pointer text-sm font-medium">Included event data</summary>
          <p className="mt-2 text-xs leading-relaxed text-[color:var(--muted)]">
            These fields are released with each permitted log. Only indexed inputs can narrow
            selection.
          </p>
          <dl className="mt-3 space-y-2 text-sm">
            {descriptor.inputs
              .filter((input) => !input.indexed)
              .map((input) => (
                <div key={input.inputIndex} className="flex flex-wrap justify-between gap-2">
                  <dt>{input.name || `Input ${input.inputIndex + 1}`}</dt>
                  <dd className="font-mono text-xs text-[color:var(--muted)]">{input.type}</dd>
                </div>
              ))}
          </dl>
        </details>
      ) : null}
      <details
        className="min-w-0 rounded border border-[color:var(--border)] p-3"
        open={value.fromBlock !== undefined || value.toBlock !== undefined}
      >
        <summary className="cursor-pointer text-sm font-medium">Block bounds (optional)</summary>
        <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
          <FloatingInput
            label="From block (inclusive)"
            inputMode="numeric"
            maxLength={eventPolicyLimits.blockDigits}
            pattern="0|[1-9][0-9]*"
            value={value.fromBlock ?? ''}
            placeholder="Unbounded"
            onChange={(event) => onChange({ ...value, fromBlock: event.target.value || undefined })}
          />
          <FloatingInput
            label="To block (inclusive)"
            inputMode="numeric"
            maxLength={eventPolicyLimits.blockDigits}
            pattern="0|[1-9][0-9]*"
            value={value.toBlock ?? ''}
            placeholder="Unbounded"
            onChange={(event) => onChange({ ...value, toBlock: event.target.value || undefined })}
          />
        </div>
      </details>
    </fieldset>
  );
}
