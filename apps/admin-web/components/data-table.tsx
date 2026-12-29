'use client';
import { Box, Flex, IconButton, Table } from '@chakra-ui/react';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import type { ReactNode } from 'react';

export function DataTable({
  children,
  className = '',
  busy = false,
}: {
  children: ReactNode;
  className?: string;
  busy?: boolean;
}) {
  return (
    <Box className="overflow-auto">
      <Table.Root
        unstyled
        native
        aria-busy={busy || undefined}
        className={`w-full border-collapse text-left text-[14px] [&_:where(th)]:bg-[var(--ui-subtle)] [&_:where(th)]:p-[12px] [&_:where(th)]:text-[13px] [&_:where(th)]:font-medium [&_:where(th)]:text-[var(--ui-muted)] [&_:where(th:first-child)]:rounded-tl-[7px] [&_:where(th:last-child)]:rounded-tr-[7px] [&_:where(td)]:border-b [&_:where(td)]:border-[var(--ui-border)] [&_:where(td)]:px-[12px] [&_:where(td)]:py-[16px] [&_:where(td_small)]:mt-[4px] [&_:where(td_small)]:block [&_:where(td_small)]:text-[11px] [&_:where(td_small)]:text-[var(--ui-muted)] ${className}`}
      >
        {children}
      </Table.Root>
    </Box>
  );
}

export function CursorPagination({
  canPrevious,
  canNext,
  busy,
  onPrevious,
  onNext,
}: {
  canPrevious: boolean;
  canNext: boolean;
  busy?: boolean;
  onPrevious: () => void;
  onNext: () => void;
}) {
  return (
    <Flex as="nav" aria-label="Table pagination" className="ml-auto items-center gap-2">
      <IconButton
        aria-label="Previous page"
        title="Previous page"
        disabled={!canPrevious || busy}
        onClick={onPrevious}
        className="h-8 w-8 min-w-0 cursor-pointer rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-0 text-[var(--ui-text)] disabled:cursor-not-allowed disabled:opacity-45"
      >
        <ChevronLeft size={18} aria-hidden="true" />
      </IconButton>
      <IconButton
        aria-label="Next page"
        title="Next page"
        disabled={!canNext || busy}
        onClick={onNext}
        className="h-8 w-8 min-w-0 cursor-pointer rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-0 text-[var(--ui-text)] disabled:cursor-not-allowed disabled:opacity-45"
      >
        <ChevronRight size={18} aria-hidden="true" />
      </IconButton>
    </Flex>
  );
}
