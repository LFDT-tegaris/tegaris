'use client';
import { BackLink } from './back-link';
import { TableSearch } from './table-search';
import { Box, Button, Flex, Input, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Inbox } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState, type ReactNode } from 'react';
import { z } from 'zod';
import { useSession, actorKey } from './session';
import { StatusBadge } from './status-badge';
import { DataTable, CursorPagination } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailsSkeleton, SessionSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import { usePathname } from 'next/navigation';
import { PlatformAuthorityProof } from './platform-authority-proof';
import { PlatformParticipantTabs } from './platform-participant-tabs';

const platformActor = z.object({
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  privacyDomainId: z.uuid().nullish(),
  contextEpoch: z.string(),
  role: z.enum(['operator', 'viewer']),
});
const proofRequired = z.object({
  requiresStepUp: z.object({
    actionIntentId: z.literal('ACT-IDENTITY_UPDATE_STEP_UP-V1'),
    actionIntentDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    resourceId: z.uuid(),
    resourceDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  }),
});

const participant = z.object({
  participantId: z.uuid(),
  displayName: z.string(),
  state: z.string(),
  authorityEpoch: z.string(),
  rowVersion: z.string(),
});
const page = z.object({
  items: z.array(participant).max(25),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
  observedAt: z.string(),
});
async function read(query: URLSearchParams, signal: AbortSignal) {
  const response = await fetch(`/api/v1/ui/platform-participants?${query}`, {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw new Error('Platform participant owner unavailable');
  return response.json();
}
export function PlatformParticipants({ id, children }: { id?: string; children?: ReactNode }) {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  if (session.isError)
    return (
      <Box className="state">
        <h2>Session unavailable</h2>
        <p>Your existing session has been preserved.</p>
        <Button onClick={() => void session.refetch()}>Try again</Button>
      </Box>
    );
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM')
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <p>Select an authorized Platform context to view these records.</p>
        <Link href="/session">Open session settings</Link>
      </Box>
    );
  const proofActor = platformActor.safeParse(session.data);
  if (!proofActor.success) return <Box className="state">Platform session unavailable.</Box>;
  return (
    <Scoped
      key={actorKey(session.data).join(':')}
      actor={actorKey(session.data)}
      proofActor={proofActor.data}
      id={id}
      children={children}
    />
  );
}
function Scoped({
  actor,
  proofActor,
  id,
  children,
}: {
  actor: (string | null | undefined)[];
  proofActor: z.infer<typeof platformActor>;
  id?: string;
  children?: ReactNode;
}) {
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [searchInput, setSearchInput] = useState('');
  const [search, setSearch] = useState('');
  const pathname = usePathname();
  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(searchInput.trim());
      setCursor(null);
      setHistory([]);
    }, 250);
    return () => clearTimeout(timer);
  }, [searchInput]);
  const query = useQuery({
    queryKey: ['platform-participants', ...actor, id, cursor, search],
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams(
        id
          ? { participantId: id }
          : {
              kind: 'participants',
              limit: '25',
              ...(search ? { search } : {}),
              ...(cursor ? { cursor } : {}),
            },
      );
      const result = await read(params, signal);
      await verifyPlatformSession(actor, signal);
      const proof = proofRequired.safeParse(result);
      if (proof.success) return { proof: proof.data.requiresStepUp };
      if (id) {
        const item = z.object({ item: participant }).parse(result).item;
        if (item.participantId !== id) throw Error('Participant changed');
        return { item };
      }
      return { page: page.parse(result) };
    },
    refetchOnWindowFocus: false,
    staleTime: id ? Infinity : 0,
    gcTime: id ? Infinity : 300000,
  });
  const result = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      {id && <BackLink href="/platform/participants">Participants</BackLink>}
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>{id ? (result?.item?.displayName ?? 'Participant') : 'Participants'}</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {id ? 'Platform owner record' : 'Participants in the Platform workspace'}
          </Text>
        </div>
        {!id && (
          <Link href="/platform/participants/create" className="primary">
            Create Participant
          </Link>
        )}
      </Flex>
      {result && (
        <PlatformAuthorityProof
          actor={proofActor}
          step={result.proof}
          description="Verify your Platform authenticator to read Participant records."
          onConfirmed={() => void query.refetch()}
          readOwner={async () => {
            const params = new URLSearchParams(
              id ? { participantId: id } : { kind: 'participants', limit: '25' },
            );
            const data = await read(params, new AbortController().signal);
            await verifyPlatformSession(actor, new AbortController().signal);
            const proof = proofRequired.safeParse(data);
            if (proof.success) return proof.data;
            if (id) {
              const value = z.object({ item: participant }).parse(data);
              if (value.item.participantId !== id) throw Error('Participant changed');
            } else page.parse(data);
            return {};
          }}
        />
      )}
      {result?.proof ? null : query.isError ? (
        <Box className="state">
          <h2>Participants unavailable</h2>
          <p>
            The owner could not provide these records. Verify your Platform session and authority,
            then try again.
          </p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : id ? (
        query.isLoading ? (
          <DetailsSkeleton
            labels={['State', 'Participant ID', 'Authority epoch']}
            status="Loading Participant…"
          />
        ) : result?.item ? (
          <>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="State" help="The state recorded by the Platform owner.">
                <StatusBadge label={result.item.state} />
              </DetailRow>
              <DetailRow label="Participant ID" help="The exact Participant identifier.">
                <CopyValue value={result.item.participantId} label="Participant ID" />
              </DetailRow>
              <DetailRow label="Authority epoch" help="The owner-recorded authority epoch.">
                {result.item.authorityEpoch}
              </DetailRow>
            </dl>
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              A Participant record does not establish its active ceilings or runtime installation.
            </Text>
            {id && (
              <PlatformParticipantTabs
                id={id}
                selected={
                  pathname.endsWith('/invitation')
                    ? 'invitation'
                    : pathname.endsWith('/reviews')
                      ? 'approvals'
                      : 'envelopes'
                }
              />
            )}
            {children}
          </>
        ) : null
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <TableSearch
              label="Search Participants"
              placeholder="Search Participants"
              value={searchInput}
              onChange={setSearchInput}
            />
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(result?.page?.nextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setHistory([...history, cursor]);
                setCursor(result?.page?.nextCursor ?? null);
              }}
            />
          </Flex>
          {result?.page?.items.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>{search ? 'No matching Participants' : 'No Participants on this page'}</h2>
              <p>
                {search ? 'Try another search.' : 'The owner returned no records for this page.'}
              </p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Participant</th>
                  <th>State</th>
                  <th>Authority epoch</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={3} />
              ) : (
                <tbody>
                  {result?.page?.items.map((item) => (
                    <tr key={item.participantId}>
                      <td>
                        <Link
                          className="font-semibold text-[var(--blue)] block truncate"
                          href={`/platform/participants/${item.participantId}`}
                        >
                          {item.displayName}
                        </Link>
                      </td>
                      <td>
                        <StatusBadge label={item.state} />
                      </td>
                      <td>{item.authorityEpoch}</td>
                    </tr>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
          {result?.page?.observedAt && (
            <Text className="mt-4 text-xs text-[var(--ui-muted)]">
              Observed {new Date(result.page.observedAt).toLocaleString()}
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
