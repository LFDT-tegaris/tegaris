'use client';
import { TableSearch } from './table-search';
import { Input, Text } from '@chakra-ui/react';
import { useState } from 'react';
import { CopyValue } from './copy-value';
export function BoundedReferences({ values, label }: { values: string[]; label: string }) {
  const [search, setSearch] = useState('');
  const matched = values.filter((value) =>
    value.toLowerCase().includes(search.trim().toLowerCase()),
  );
  return (
    <div className="min-w-0 max-w-[680px]">
      {values.length > 10 && (
        <TableSearch
          label={`Search ${label}`}
          placeholder="Search this list"
          value={search}
          onChange={setSearch}
        />
      )}
      <ul className="m-0 list-none p-0">
        {matched.slice(0, 10).map((value, index) => (
          <li key={`${value}:${index}`} className="flex min-w-0 items-center gap-1 py-1">
            <span title={value} className="min-w-0 truncate">
              {value}
            </span>
            <CopyValue value={value} label={label} showValue={false} />
          </li>
        ))}
      </ul>
      {matched.length === 0 ? (
        <Text className="text-sm text-[var(--ui-muted)]">No matches in this list.</Text>
      ) : matched.length > 10 ? (
        <Text className="mt-2 text-xs text-[var(--ui-muted)]">
          Showing the first 10 matches. Refine your search to find others.
        </Text>
      ) : null}
    </div>
  );
}
