'use client';
import { Portal, Select, createListCollection } from '@chakra-ui/react';
import { ArrowUpDown, Check, ChevronDown, ListFilter } from 'lucide-react';
export type SelectOption = { value: string; label: string; disabled?: boolean };
export function FloatingChakraSelect({
  label,
  placeholder,
  required,
  disabled,
  value,
  options,
  onChange,
}: {
  label: string;
  placeholder: string;
  required?: boolean;
  disabled?: boolean;
  value: string;
  options: SelectOption[];
  onChange: (value: string) => void;
}) {
  const collection = createListCollection({ items: options });
  const chosen = options.find((item) => item.value === value);
  return (
    <Select.Root
      collection={collection}
      value={value ? [value] : []}
      disabled={disabled}
      required={required}
      onValueChange={({ value }) => onChange(value[0] ?? '')}
    >
      <Select.HiddenSelect />
      <Select.Control>
        <Select.Trigger
          aria-label={label}
          title={chosen?.label}
          className="relative flex min-h-[56px] w-full min-w-0 cursor-pointer items-end justify-between gap-3 rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] px-3 pt-5 pb-2 pr-10 text-left text-sm text-[var(--ui-text)] focus-visible:outline-3 focus-visible:outline-[var(--ui-link)] disabled:cursor-not-allowed disabled:opacity-60 [&_svg]:self-center [&_svg]:shrink-0 [&_svg]:text-[var(--ui-muted)] [&_[data-part=value-text]]:min-w-0 [&_[data-part=value-text]]:truncate"
        >
          <span className="pointer-events-none absolute top-1.5 left-3 text-xs leading-4 text-[var(--ui-muted)]">
            {label}
            {required && <span className="text-[var(--ui-error)]"> *</span>}
          </span>
          <Select.ValueText placeholder={placeholder} />
          <ChevronDown
            size={17}
            aria-hidden="true"
            className="absolute top-1/2 right-[14px] -translate-y-1/2"
          />
        </Select.Trigger>
      </Select.Control>
      <Portal>
        <Select.Positioner className="z-[1100]">
          <Select.Content className="z-[1000] max-h-[300px] overflow-auto rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-1.5 shadow-lg">
            {collection.items.map((item) => (
              <Select.Item
                key={item.value}
                item={item}
                className="flex cursor-pointer items-center justify-between gap-3 rounded px-2.5 py-2.5 text-sm outline-none data-[highlighted]:bg-[var(--ui-subtle)] data-[disabled]:cursor-not-allowed data-[disabled]:opacity-45 [&_[data-part=item-text]]:truncate"
              >
                <Select.ItemText title={item.label}>{item.label}</Select.ItemText>
                <Select.ItemIndicator>
                  <Check size={16} />
                </Select.ItemIndicator>
              </Select.Item>
            ))}
          </Select.Content>
        </Select.Positioner>
      </Portal>
    </Select.Root>
  );
}

export function ToolbarChakraFilter({
  label,
  value,
  defaultValue,
  options,
  onChange,
  buttonLabel = 'Filter',
  icon = 'filter',
  showActiveCount = true,
}: {
  label: string;
  value: string;
  defaultValue: string;
  options: SelectOption[];
  onChange: (value: string) => void;
  buttonLabel?: string;
  icon?: 'filter' | 'sort';
  showActiveCount?: boolean;
}) {
  const collection = createListCollection({ items: options });
  const active = value !== defaultValue;
  return (
    <Select.Root
      collection={collection}
      value={value ? [value] : []}
      onValueChange={({ value }) => onChange(value[0] ?? defaultValue)}
      positioning={{ placement: 'bottom-start' }}
      className="w-fit shrink-0"
    >
      <Select.HiddenSelect />
      <Select.Control>
        <Select.Trigger
          aria-label={label}
          className="flex h-[38px] min-h-0 w-fit cursor-pointer items-center justify-center gap-1.5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] px-3 text-sm font-medium text-[var(--ui-text)] hover:border-[var(--ui-hover-border)] hover:text-[var(--ui-link)] focus-visible:outline-3 focus-visible:outline-[var(--ui-link)] data-[state=open]:border-[var(--ui-hover-border)]"
        >
          {icon === 'sort' ? (
            <ArrowUpDown size={17} aria-hidden="true" />
          ) : (
            <ListFilter size={17} aria-hidden="true" />
          )}
          <span>{buttonLabel}</span>
          {active && showActiveCount && (
            <span
              aria-label="1 active filter"
              className="grid h-5 min-w-5 place-items-center rounded-full bg-[var(--ui-button-bg)] px-1 text-[11px] leading-5 text-white"
            >
              1
            </span>
          )}
        </Select.Trigger>
      </Select.Control>
      <Portal>
        <Select.Positioner className="z-[1100]">
          <Select.Content className="z-[1000] min-w-[180px] max-h-[300px] overflow-auto rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-1.5 shadow-lg">
            {collection.items.map((item) => (
              <Select.Item
                key={item.value}
                item={item}
                className="flex cursor-pointer items-center justify-between gap-3 rounded px-2.5 py-2.5 text-sm outline-none data-[highlighted]:bg-[var(--ui-subtle)] data-[disabled]:cursor-not-allowed data-[disabled]:opacity-45 [&_[data-part=item-text]]:truncate"
              >
                <Select.ItemText>{item.label}</Select.ItemText>
                <Select.ItemIndicator>
                  <Check size={16} aria-hidden="true" />
                </Select.ItemIndicator>
              </Select.Item>
            ))}
          </Select.Content>
        </Select.Positioner>
      </Portal>
    </Select.Root>
  );
}
