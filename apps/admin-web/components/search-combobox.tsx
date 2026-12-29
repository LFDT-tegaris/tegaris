'use client';
import { Combobox, Portal, createListCollection } from '@chakra-ui/react';
import { Check, ChevronDown } from 'lucide-react';
import { useId, useState } from 'react';
export function SearchCombobox({
  label,
  placeholder,
  items,
  value,
  disabled,
  required = true,
  loading = false,
  onSearch,
  onSelect,
}: {
  label: string;
  placeholder: string;
  items: { value: string; label: string; disabled?: boolean }[];
  value: string;
  disabled?: boolean;
  required?: boolean;
  loading?: boolean;
  onSearch: (value: string) => void;
  onSelect: (value: string) => void;
}) {
  const id = useId(),
    [input, setInput] = useState(''),
    [editing, setEditing] = useState(false),
    [open, setOpen] = useState(false),
    collection = createListCollection({ items });
  const displayed = editing
    ? input
    : value
      ? (items.find((item) => item.value === value)?.label ?? input)
      : input;
  return (
    <Combobox.Root
      collection={collection}
      value={value ? [value] : []}
      inputValue={displayed}
      open={open}
      onOpenChange={({ open }) => setOpen(open)}
      disabled={disabled}
      openOnClick
      positioning={{ sameWidth: true }}
      onInputValueChange={({ inputValue }) => setInput(inputValue)}
      onValueChange={({ items }) => {
        const selected = items[0];
        if (!selected) return;
        setInput(selected.label);
        setEditing(false);
        setOpen(false);
        onSelect(selected.value);
      }}
    >
      <Combobox.Control className="relative my-4 flex h-[56px] w-full min-w-0 items-end rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] px-3 pt-5 pb-2 text-sm text-[var(--ui-text)] focus-within:outline-3 focus-within:outline-[var(--ui-link)] data-[disabled]:opacity-60">
        <label
          htmlFor={id}
          className="pointer-events-none absolute top-1.5 left-3 text-xs leading-4 text-[var(--ui-muted)]"
        >
          {label} {required && <span className="text-[var(--ui-error)]">*</span>}
        </label>
        <Combobox.Input
          id={id}
          aria-label={label}
          value={displayed}
          aria-required={required || undefined}
          placeholder={placeholder}
          maxLength={160}
          onChange={(e) => {
            setEditing(true);
            setInput(e.currentTarget.value);
            onSearch(e.currentTarget.value);
            setOpen(true);
          }}
          onBlur={() => setEditing(false)}
          className="min-w-0 flex-1 border-0 bg-transparent p-0 pr-8 text-sm outline-none disabled:cursor-not-allowed"
        />
        <Combobox.Trigger
          aria-label={`Show ${label.toLowerCase()} options`}
          className="absolute top-1/2 right-2 flex h-8 min-h-0 w-8 -translate-y-1/2 cursor-pointer items-center justify-center border-0 bg-transparent p-0 text-[var(--ui-muted)] disabled:cursor-not-allowed"
        >
          <ChevronDown size={17} />
        </Combobox.Trigger>
      </Combobox.Control>
      <Portal>
        <Combobox.Positioner>
          <Combobox.Content className="z-[1000] max-h-[300px] overflow-auto rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-1.5 shadow-lg">
            {items.map((item) => (
              <Combobox.Item
                key={item.value}
                item={item}
                className="flex cursor-pointer items-center justify-between gap-3 rounded px-2.5 py-2.5 text-sm outline-none data-[highlighted]:bg-[var(--ui-subtle)] data-[disabled]:cursor-not-allowed data-[disabled]:opacity-45"
              >
                <Combobox.ItemText className="truncate" title={item.label}>
                  {item.label}
                </Combobox.ItemText>
                <Combobox.ItemIndicator>
                  <Check size={16} />
                </Combobox.ItemIndicator>
              </Combobox.Item>
            ))}
            <Combobox.Empty className="px-3 py-3 text-sm text-[var(--ui-muted)]">
              {loading ? 'Loading options…' : 'No matching options'}
            </Combobox.Empty>
          </Combobox.Content>
        </Combobox.Positioner>
      </Portal>
    </Combobox.Root>
  );
}
