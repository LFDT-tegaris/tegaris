'use client';

import { Badge, Box, Button, Flex, Text } from '@chakra-ui/react';
import { Plus, Trash2 } from 'lucide-react';
import { useState } from 'react';
import type { EventDescriptor } from '../../../services/control-api/src/configuration/contract-abi/event-contracts';
import type { EventDefinitionDraft } from '../lib/workbench-shared/components/event-policy/editor-draft';
import { eventPolicyLimits } from '../../../services/module-registry/src/event-policy-contract';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';

type Rule = EventDefinitionDraft['rules'][number];
type Predicate = Rule['predicates'][number];
type Mode = 'ANY' | 'EQUALS' | 'ONE_OF';

/** Descriptor-indexed choices remain draft inputs; the owner encodes the ABI topics. */
export function EventRuleEditor({
  descriptor,
  value,
  disabled,
  onChange,
}: {
  descriptor: EventDescriptor;
  value: Rule;
  disabled?: boolean;
  onChange(value: Rule): void;
}) {
  const [modes, setModes] = useState<Record<number, Mode>>({});
  const update = (index: number, next?: Predicate) =>
    onChange({
      ...value,
      predicates: [
        ...value.predicates.filter((item) => item.inputIndex !== index),
        ...(next ? [next] : []),
      ].sort((a, b) => a.inputIndex - b.inputIndex),
    });
  return (
    <Box className="min-w-0 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5">
      <Flex className="flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <Text className="break-all text-sm font-semibold text-[var(--ui-text)]">
            {descriptor.signature}
          </Text>
          <Text className="mt-1 text-xs font-semibold text-[var(--ui-muted)]">
            Indexed restrictions
          </Text>
          <Text className="mt-1 text-xs text-[var(--ui-muted)]">
            Optional filters apply to this event’s indexed inputs.
          </Text>
        </div>
        <Badge variant="subtle" colorPalette="blue">
          {descriptor.inputs.filter((input) => input.indexed).length} indexed
        </Badge>
      </Flex>
      {descriptor.inputs.filter((input) => input.indexed).length === 0 ? (
        <Text className="mt-4 text-sm text-[var(--ui-muted)]">
          This event has no indexed inputs to restrict.
        </Text>
      ) : (
        descriptor.inputs
          .filter((input) => input.indexed)
          .map((input) => {
            const selected = value.predicates.find((item) => item.inputIndex === input.inputIndex);
            const mode = !selected
              ? 'ANY'
              : (modes[input.inputIndex] ?? (selected.values.length > 1 ? 'ONE_OF' : 'EQUALS'));
            const encoding = selected?.values[0]?.encoding ?? input.encodings[0];
            const label = input.name || `Input ${input.inputIndex + 1}`;
            return (
              <Box
                key={input.inputIndex}
                className="mt-4 min-w-0 rounded-md bg-[var(--ui-subtle)] p-4"
              >
                <Flex className="min-w-0 flex-wrap items-center gap-2">
                  <Text
                    className="min-w-0 truncate text-sm font-semibold"
                    title={`${label} (${input.type})`}
                  >
                    {label}
                  </Text>
                  <Text className="text-xs text-[var(--ui-muted)]">{input.type}</Text>
                  <Badge variant="subtle" colorPalette="blue">
                    Indexed
                  </Badge>
                </Flex>
                {input.encodings.length === 0 ? (
                  <Text className="mt-2 text-xs text-[var(--ui-warning)]">
                    No supported value format is available for this input.
                  </Text>
                ) : null}
                <div className="grid min-w-0 gap-x-4 md:grid-cols-2">
                  <FloatingChakraSelect
                    label={`Restriction for ${label}`}
                    value={mode}
                    placeholder="Choose restriction"
                    disabled={disabled || input.encodings.length === 0}
                    options={[
                      { value: 'ANY', label: 'Any value' },
                      { value: 'EQUALS', label: 'Equals' },
                      { value: 'ONE_OF', label: 'Any of these values' },
                    ]}
                    onChange={(next) => {
                      if (next !== 'ANY' && next !== 'EQUALS' && next !== 'ONE_OF') return;
                      setModes((old) => ({ ...old, [input.inputIndex]: next }));
                      if (next === 'ANY') return update(input.inputIndex);
                      if (!encoding) return;
                      const values = selected?.values.length
                        ? selected.values
                        : [{ encoding, value: '' }];
                      update(input.inputIndex, {
                        inputIndex: input.inputIndex,
                        values: next === 'EQUALS' ? values.slice(0, 1) : values,
                      });
                    }}
                  />
                  {selected && encoding ? (
                    <FloatingChakraSelect
                      label={`Value format for ${label}`}
                      required
                      value={encoding}
                      placeholder="Choose format"
                      disabled={disabled}
                      options={input.encodings.map((item) => ({
                        value: item,
                        label:
                          item === 'SCALAR'
                            ? input.hashed
                              ? 'Original value (hashed by ABI rules)'
                              : 'ABI value'
                            : item === 'PREHASHED'
                              ? 'Prehashed indexed value'
                              : 'Encoded topic word',
                      }))}
                      onChange={(next) => {
                        const format = input.encodings.find((item) => item === next);
                        if (!format) return;
                        update(input.inputIndex, {
                          ...selected,
                          values: selected.values.map((item) => ({
                            ...item,
                            encoding: format,
                          })),
                        });
                      }}
                    />
                  ) : null}
                </div>
                {selected?.values.map((item, index) => (
                  <Flex key={index} className="min-w-0 items-center gap-2">
                    <Box className="min-w-0 flex-1">
                      <FloatingInput
                        label={`${label} value ${index + 1}`}
                        required
                        value={item.value}
                        disabled={disabled}
                        maxLength={eventPolicyLimits.inputBytes}
                        onChange={(event) =>
                          update(input.inputIndex, {
                            ...selected,
                            values: selected.values.map((old, position) =>
                              position === index ? { ...old, value: event.target.value } : old,
                            ),
                          })
                        }
                      />
                    </Box>
                    {mode === 'ONE_OF' && selected.values.length > 1 ? (
                      <Button
                        aria-label={`Remove ${label} value ${index + 1}`}
                        variant="ghost"
                        disabled={disabled}
                        onClick={() =>
                          update(input.inputIndex, {
                            ...selected,
                            values: selected.values.filter((_, position) => position !== index),
                          })
                        }
                      >
                        <Trash2 size={16} />
                      </Button>
                    ) : null}
                  </Flex>
                ))}
                {selected && encoding && mode === 'ONE_OF' ? (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={disabled || selected.values.length >= eventPolicyLimits.alternatives}
                    onClick={() =>
                      update(input.inputIndex, {
                        ...selected,
                        values: [...selected.values, { encoding, value: '' }],
                      })
                    }
                  >
                    <Plus size={15} /> Add value
                  </Button>
                ) : null}
              </Box>
            );
          })
      )}
      <div className="mt-3 grid min-w-0 gap-x-4 md:grid-cols-2">
        <FloatingInput
          label="From block (optional)"
          inputMode="numeric"
          value={value.fromBlock ?? ''}
          disabled={disabled}
          maxLength={eventPolicyLimits.blockDigits}
          onChange={(event) => onChange({ ...value, fromBlock: event.target.value || undefined })}
        />
        <FloatingInput
          label="To block (optional)"
          inputMode="numeric"
          value={value.toBlock ?? ''}
          disabled={disabled}
          maxLength={eventPolicyLimits.blockDigits}
          onChange={(event) => onChange({ ...value, toBlock: event.target.value || undefined })}
        />
      </div>
    </Box>
  );
}
