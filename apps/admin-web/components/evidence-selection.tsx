'use client';
import { Box, Flex, Text } from '@chakra-ui/react';
import { useState } from 'react';
import { z } from 'zod';
import { evidenceExportSelectionView } from '../lib/evidence-export';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
type Selection = z.infer<typeof evidenceExportSelectionView>;
export function EvidenceSelection({ selection }: { selection: Selection }) {
  const [page, setPage] = useState(0);
  return (
    <Box>
      <Text className="mb-4 text-sm text-[var(--ui-muted)]">
        {selection.range.streamId} · sequences {selection.range.fromSequence}–
        {selection.range.throughSequence}. The owner binds these records to the request digest.
      </Text>
      <Flex className="mb-4 items-center gap-4">
        <h2 className="text-base font-semibold">Selected records ({selection.records.length})</h2>
        <CursorPagination
          busy={false}
          canPrevious={page > 0}
          canNext={(page + 1) * 10 < selection.records.length}
          onPrevious={() => setPage((value) => value - 1)}
          onNext={() => setPage((value) => value + 1)}
        />
      </Flex>
      <DataTable>
        <thead>
          <tr>
            <th>Sequence</th>
            <th>Class</th>
            <th>Record digest</th>
            <th>Recorded</th>
          </tr>
        </thead>
        <tbody>
          {selection.records.slice(page * 10, page * 10 + 10).map((item) => (
            <tr key={item.evidenceId}>
              <td>{item.sequence}</td>
              <td>{item.evidenceClass}</td>
              <td>
                <CopyValue value={item.recordDigest} label="record digest" />
              </td>
              <td>{new Date(item.occurredAt).toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </DataTable>
    </Box>
  );
}
