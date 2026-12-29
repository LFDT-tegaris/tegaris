'use client';
import { Box, Button, Drawer, Flex, Portal, Text } from '@chakra-ui/react';
import { useRef, useState } from 'react';
import { DataTable, CursorPagination } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import {
  PlatformEnvelopeDecision,
  platformEnvelopeApprovalSchema,
  type PlatformEnvelopeActor,
} from './platform-envelope-decision';
import { z } from 'zod';
const row = platformEnvelopeApprovalSchema.extend({ updatedAt: z.string() });
type Row = z.infer<typeof row>;
export function PlatformEnvelopeReviews({
  rows,
  actor,
  nextCursor,
  cursor,
  history,
  busy,
  onPage,
  refresh,
  ownerPrivacyDomainId,
}: {
  rows?: Row[];
  actor: PlatformEnvelopeActor;
  nextCursor: string | null;
  cursor: string | null;
  history: (string | null)[];
  busy: boolean;
  onPage: (cursor: string | null, history: (string | null)[]) => void;
  refresh: () => void;
  ownerPrivacyDomainId: string;
}) {
  const [selected, setSelected] = useState<Row>();
  const closeRef = useRef<HTMLButtonElement>(null);
  return (
    <Box>
      <Text className="mb-4 text-sm text-[var(--ui-muted)]">
        Approvals may include requests for other Participants.
      </Text>
      <Flex className="mb-3 items-center">
        <CursorPagination
          busy={busy}
          canPrevious={history.length > 0}
          canNext={!!nextCursor}
          onPrevious={() => {
            setSelected(undefined);
            onPage(history.at(-1) ?? null, history.slice(0, -1));
          }}
          onNext={() => {
            if (nextCursor) {
              setSelected(undefined);
              onPage(nextCursor, [...history, cursor]);
            }
          }}
        />
      </Flex>
      <DataTable busy={busy}>
        <thead>
          <tr>
            <th>Request</th>
            <th>Status</th>
            <th>Role</th>
            <th>
              <span className="sr-only">Details</span>
            </th>
          </tr>
        </thead>
        {busy && !rows ? (
          <TableSkeleton columns={4} />
        ) : (
          <tbody>
            {rows?.map((item) => (
              <tr key={item.approvalRequestId}>
                <td className="max-w-[360px] truncate" title={item.actionIntentId}>
                  {item.actionIntentId}
                </td>
                <td>
                  <StatusBadge label={item.state} />
                </td>
                <td>
                  {item.makerSubjectRef === `urn:openpc:resource:${actor.principalId}`
                    ? 'Maker'
                    : item.checkerSubjectRef === `urn:openpc:resource:${actor.principalId}`
                      ? 'Checker'
                      : 'Authorized observer'}
                </td>
                <td>
                  <Button
                    type="button"
                    className="secondary cursor-pointer"
                    onClick={() => setSelected(item)}
                  >
                    View details
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        )}
      </DataTable>
      {rows?.length === 0 && (
        <Text className="mt-4 text-sm text-[var(--ui-muted)]">
          No approvals were returned on this page.
        </Text>
      )}
      {!selected && (
        <PlatformEnvelopeDecision
          actor={actor}
          ownerPrivacyDomainId={ownerPrivacyDomainId}
          refresh={refresh}
        />
      )}
      <Drawer.Root
        open={!!selected}
        initialFocusEl={() => closeRef.current}
        onOpenChange={({ open }) => {
          if (!open) setSelected(undefined);
        }}
      >
        <Portal>
          <Drawer.Backdrop className="fixed inset-0 bg-black/30" />
          <Drawer.Positioner className="fixed inset-0 flex justify-end">
            <Drawer.Content className="h-full w-full max-w-[560px] bg-[var(--ui-surface)] p-6 shadow-xl">
              <Drawer.Header>
                <Drawer.Title className="text-lg font-semibold">Envelope approval</Drawer.Title>
              </Drawer.Header>
              <Drawer.Body className="mt-4 overflow-auto">
                {selected && (
                  <>
                    <dl>
                      <DetailRow label="Status" help="The approval owner’s recorded status.">
                        <StatusBadge label={selected.state} />
                      </DetailRow>
                      <DetailRow label="Action" help="The requested owner action.">
                        {selected.actionIntentId}
                      </DetailRow>
                      <DetailRow label="Approval ID" help="The exact original approval reference.">
                        <CopyValue label="approval ID" value={selected.approvalRequestId} />
                      </DetailRow>
                      <DetailRow label="Candidate digest" help="The digest bound to this approval.">
                        <CopyValue label="candidate digest" value={selected.candidateDigest} />
                      </DetailRow>
                      <DetailRow label="Revision" help="The owner-recorded approval revision.">
                        {selected.revision}
                      </DetailRow>
                    </dl>
                    <PlatformEnvelopeDecision
                      actor={actor}
                      ownerPrivacyDomainId={ownerPrivacyDomainId}
                      selected={selected}
                      refresh={() => {
                        setSelected(undefined);
                        refresh();
                      }}
                    />
                  </>
                )}
              </Drawer.Body>
              <Drawer.CloseTrigger asChild>
                <Button ref={closeRef} type="button" className="secondary mt-4 cursor-pointer">
                  Close
                </Button>
              </Drawer.CloseTrigger>
            </Drawer.Content>
          </Drawer.Positioner>
        </Portal>
      </Drawer.Root>
    </Box>
  );
}
