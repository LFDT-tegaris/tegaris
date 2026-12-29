'use client';
import { BackLink } from './back-link';
import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { readReaderAdmissionSnapshot } from '../lib/reader-admission';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { ReaderAdmissionDecisionView } from './reader-admission-decision';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';

export function ReaderAdmissionReview({ id }: { id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['reader-admission-review', ...actorKey(session.data), id],
    enabled: actor.success,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!actor.success) throw Error('Workspace unavailable');
      return readReaderAdmissionSnapshot(actor.data, id, signal);
    },
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this request.</p>
      </Box>
    );
  const value = query.isError ? undefined : query.data;
  const candidate = value?.candidate.candidate;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/facts/admissions">Reader admission lookup</BackLink>
      <div className="mb-7 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Chain reader admission</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Exact approval and candidate owner records
          </Text>
        </div>
      </div>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Approval', 'Candidate', 'Reader', 'Revision']}
          status="Loading reader admission…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Reader admission request unavailable</h2>
          <p>The owner could not provide this exact request for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        value &&
        candidate && (
          <>
            <h2 className="mb-3 text-base font-semibold">Request details</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Approval" help="The approval owner's state.">
                <StatusBadge label={value.approval.state} />
              </DetailRow>
              <DetailRow label="Candidate" help="The candidate owner's state.">
                <StatusBadge label={value.candidate.state} />
              </DetailRow>
              <DetailRow label="Reader" help="The exact reader targeted by this request.">
                <span className="inline-flex items-center gap-1">
                  <Link href={`/facts/sources/source/${value.candidate.resourceRef.slice(-36)}`}>
                    View reader record
                  </Link>
                  <CopyValue
                    value={value.candidate.resourceRef}
                    label="reader reference"
                    showValue={false}
                  />
                </span>
              </DetailRow>
              <DetailRow label="Expected revision" help="The reader revision bound to the request.">
                {value.candidate.expectedRevision}
              </DetailRow>
              <DetailRow
                label="Artifact digest"
                help="The exact reader profile artifact bound to the request."
              >
                <CopyValue value={String(candidate.inputDigest)} label="reader profile digest" />
              </DetailRow>
              <DetailRow label="Reason" help="The reason included in the exact candidate.">
                <span className="whitespace-pre-wrap break-words">{String(candidate.reason)}</span>
              </DetailRow>
              <DetailRow label="Expires" help="The candidate expiry recorded by the owner.">
                {new Date(value.candidate.expiresAt).toLocaleString()}
                {Date.parse(value.candidate.expiresAt) <= Date.now() && (
                  <span className="ml-2 text-xs text-[var(--ui-warning)]">
                    Past on device clock
                  </span>
                )}
              </DetailRow>
              <DetailRow label="Maker" help="The principal that prepared the request.">
                <CopyValue value={value.approval.makerSubjectRef} label="maker reference" />
              </DetailRow>
              <DetailRow label="Checker" help="The assigned independent checker.">
                {value.approval.checkerSubjectRef ? (
                  <CopyValue value={value.approval.checkerSubjectRef} label="checker reference" />
                ) : (
                  'Not specified'
                )}
              </DetailRow>
              <DetailRow
                label="Operation"
                help="The recorded operation, when returned by its owner."
              >
                {value.operation ? (
                  <StatusBadge label={value.operation.state} />
                ) : value.operationUnavailable ? (
                  'Owner read unavailable'
                ) : (
                  'Not returned in this read'
                )}
              </DetailRow>
            </dl>
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              Approval does not submit the admission. An admitted operation does not by itself
              establish current reader qualification.
            </Text>
            {sameSimulationActor(actor.data, value.actor) && (
              <ReaderAdmissionDecisionView
                actor={actor.data}
                value={value}
                refresh={() => query.refetch()}
              />
            )}
          </>
        )
      )}
    </Box>
  );
}
