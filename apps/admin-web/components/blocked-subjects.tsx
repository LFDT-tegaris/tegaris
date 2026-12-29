'use client';
import { TableSearch } from './table-search';
import { Input, Text } from '@chakra-ui/react';
import { useState } from 'react';
import { CopyValue } from './copy-value';
type Subject =
  { kind: 'HUMAN'; identitySubjectId: string } | { kind: 'WORKLOAD'; workloadId: string };
export function BlockedSubjects({ subjects }: { subjects: Subject[] }) {
  const [search, setSearch] = useState('');
  const matches = subjects.filter((subject) =>
    (subject.kind === 'HUMAN' ? subject.identitySubjectId : subject.workloadId).includes(
      search.trim().toLowerCase(),
    ),
  );
  return (
    <section className="mt-5 max-w-[720px]">
      <h3 className="mb-2 text-sm font-semibold">Blocked subjects</h3>
      <Text className="mb-3 text-sm text-[var(--ui-muted)]">
        Search the subjects recorded in this policy. The list does not establish who has access to a
        transaction.
      </Text>
      <TableSearch
        label={'Search blocked subjects'}
        placeholder="Search this list"
        value={search}
        onChange={setSearch}
      />
      <ul className="mt-3 list-none p-0">
        {matches.slice(0, 10).map((subject) => {
          const id = subject.kind === 'HUMAN' ? subject.identitySubjectId : subject.workloadId;
          return (
            <li
              key={`${subject.kind}:${id}`}
              className="flex flex-wrap items-center gap-3 border-b border-[var(--ui-border)] py-2 text-sm"
            >
              <span className="w-24 text-[var(--ui-muted)]">
                {subject.kind === 'HUMAN' ? 'Human' : 'Workload'}
              </span>
              <CopyValue value={id} label="blocked subject ID" />
            </li>
          );
        })}
      </ul>
      {matches.length === 0 ? (
        <Text className="mt-3 text-sm text-[var(--ui-muted)]">No matching blocked subjects.</Text>
      ) : matches.length > 10 ? (
        <Text className="mt-3 text-xs text-[var(--ui-muted)]">
          Showing the first 10 matches. Refine your search to find others.
        </Text>
      ) : null}
    </section>
  );
}
