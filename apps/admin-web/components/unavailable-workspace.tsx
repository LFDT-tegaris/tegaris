import { Box, Text } from '@chakra-ui/react';
import { CircleAlert } from 'lucide-react';
import Link from 'next/link';

const details = {
  search: {
    title: 'Search and saved views',
    description: 'Search and saved views are not available in Tegaris yet.',
  },
  incidents: {
    title: 'Incidents',
    description: 'The incidents workspace is not available in Tegaris yet.',
  },
  capacity: {
    title: 'Capacity',
    description: 'The capacity workspace is not available in Tegaris yet.',
  },
  recovery: {
    title: 'Operational recovery',
    description: 'The operational recovery workspace is not available in Tegaris yet.',
  },
  support: {
    title: 'Support diagnostics',
    description: 'Support diagnostics are not available in Tegaris yet.',
    link: '/work-items',
    linkLabel: 'View work items',
  },
  indexers: {
    title: 'Client and indexer compatibility',
    description: 'The client and indexer compatibility workspace is not available in Tegaris yet.',
  },
  conformance: {
    title: 'Conformance',
    description: 'The conformance workspace is not available in Tegaris yet.',
  },
  openexplorer: {
    title: 'OpenExplorer',
    description: 'OpenExplorer is a separate product and is not available inside this workspace.',
  },
} as const;
export type UnavailableWorkspaceKind = keyof typeof details;
export function UnavailableWorkspace({ kind }: { kind: UnavailableWorkspaceKind }) {
  const detail = details[kind];
  return (
    <Box className="max-w-[1100px]">
      <h1>{detail.title}</h1>
      <Box
        role="status"
        className="mt-6 flex items-start gap-4 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-6"
      >
        <CircleAlert
          aria-hidden="true"
          size={22}
          className="mt-0.5 shrink-0 text-[var(--ui-muted)]"
        />
        <div>
          <h2 className="text-base font-semibold">Not available</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">{detail.description}</Text>
          {'link' in detail && (
            <Link
              className="mt-3 inline-flex cursor-pointer text-sm text-[var(--ui-link)]"
              href={detail.link}
            >
              {detail.linkLabel}
            </Link>
          )}
        </div>
      </Box>
    </Box>
  );
}
