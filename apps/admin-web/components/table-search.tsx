'use client';
import { Input, IconButton } from '@chakra-ui/react';
import { Search, X } from 'lucide-react';
import { useRef } from 'react';
export function TableSearch({
  label,
  placeholder,
  value,
  onChange,
  maxLength = 160,
}: {
  label: string;
  placeholder: string;
  value: string;
  onChange: (value: string) => void;
  maxLength?: number;
}) {
  const ref = useRef<HTMLInputElement>(null);
  return (
    <div className="search">
      <Search size={17} aria-hidden="true" />
      <Input
        ref={ref}
        aria-label={label}
        placeholder={placeholder}
        value={value}
        maxLength={maxLength}
        onChange={(e) => onChange(e.target.value)}
        className="h-auto min-w-0 border-0 bg-transparent p-0 text-sm outline-none"
      />
      {value && (
        <IconButton
          aria-label={`Clear ${label.toLowerCase()}`}
          variant="ghost"
          size="xs"
          onClick={() => {
            onChange('');
            ref.current?.focus();
          }}
        >
          <X size={15} />
        </IconButton>
      )}
    </div>
  );
}
