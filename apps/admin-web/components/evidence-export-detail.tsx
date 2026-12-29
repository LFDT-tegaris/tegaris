'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { readEvidenceExport, evidenceExportDigest } from '../lib/evidence-export';
import { verifySessionActor } from '../lib/verify-session-actor';
import { digestJson } from '../lib/deployment-transaction';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { CopyValue } from './copy-value';
import { EvidenceSelection } from './evidence-selection';
import { DetailRow } from './info';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
export function EvidenceExportDetail({ id }: { id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Export', 'Selection']} status="Loading export…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to inspect this export.</p>
      </Box>
    );
  return <Scoped key={`${actorKey(session.data).join(':')}:${id}`} actor={actor.data} id={id} />;
}
function Scoped({ actor, id }: { actor: SimulationActor; id: string }) {
  const client = useQueryClient(),
    [visible, setVisible] = useState(true),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    visibleRef = useRef(true),
    active = useRef(true),
    running = useRef(false),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    const hide = () => {
        visibleRef.current = false;
        setVisible(false);
        void client.cancelQueries({ queryKey: ['evidence-export-detail'] });
        client.removeQueries({ queryKey: ['evidence-export-detail'] });
      },
      focus = () => {
        visibleRef.current = true;
        setVisible(true);
      },
      visibility = () => {
        if (document.visibilityState !== 'visible') hide();
      };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      active.current = false;
      controller.current?.abort();
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
      void client.cancelQueries({ queryKey: ['evidence-export-detail'] });
      client.removeQueries({ queryKey: ['evidence-export-detail'] });
    };
  }, [client]);
  const query = useQuery({
      queryKey: ['evidence-export-detail', ...Object.values(actor), id],
      enabled: visible && z.uuidv7().safeParse(id).success,
      retry: false,
      gcTime: 0,
      refetchOnWindowFocus: false,
      queryFn: ({ signal }) => readEvidenceExport(actor, id, signal),
    }),
    value = visible && !query.isError ? query.data : undefined;
  async function download() {
    if (
      running.current ||
      !value ||
      value.selected.state !== 'SUCCEEDED' ||
      !value.selected.outputDigest ||
      !visibleRef.current
    )
      return;
    running.current = true;
    setBusy(true);
    const run = new AbortController();
    controller.current = run;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const response = await fetch(
        `/api/v1/ui/evidence-workbench?${new URLSearchParams({ exportId: id, artifact: '1' })}`,
        { cache: 'no-store', signal: run.signal },
      );
      const result = z
        .object({
          actorKey: evidenceExportDigest,
          download: z.object({
            outputDigest: evidenceExportDigest,
            artifact: z
              .object({
                evidenceExportId: z.string(),
                participantId: z.string(),
                privacyDomainId: z.string(),
              })
              .passthrough(),
          }),
        })
        .parse(response.ok ? await response.json() : undefined);
      if (
        result.actorKey !== value.actorKey ||
        result.download.outputDigest !== value.selected.outputDigest ||
        result.download.artifact.evidenceExportId !== value.selected.evidenceExportId ||
        result.download.artifact.participantId !==
          `urn:openpc:participant:${actor.participantId}` ||
        result.download.artifact.privacyDomainId !==
          `urn:openpc:privacy-domain:${actor.privacyDomainId}` ||
        (await digestJson(result.download.artifact)) !== result.download.outputDigest
      )
        throw Error('Artifact changed');
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!active.current || !visibleRef.current) throw Error('Context changed');
      const url = URL.createObjectURL(
          new Blob([JSON.stringify(result.download.artifact, null, 2)], {
            type: 'application/json',
          }),
        ),
        link = document.createElement('a');
      link.href = url;
      link.download = `evidence-${id}.json`;
      link.click();
      URL.revokeObjectURL(url);
      setStatus('The verified redacted artifact was downloaded.');
    } catch {
      if (active.current) setStatus('The exact export artifact could not be confirmed.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/evidence/exports">Evidence exports</BackLink>
      <Flex className="flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Evidence export</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Inspect the exact owner selection, approval and artifact separately.
          </Text>
        </div>
        {value?.selected.state === 'SUCCEEDED' && (
          <Button
            className="primary cursor-pointer"
            disabled={busy}
            onClick={() => void download()}
          >
            Download artifact
          </Button>
        )}
      </Flex>
      {!visible ? (
        <Text className="mt-6 text-sm text-[var(--ui-muted)]">
          Evidence is hidden while this window is inactive.
        </Text>
      ) : query.isLoading ? (
        <DetailsSkeleton labels={['Export', 'Selection']} status="Loading export…" />
      ) : query.isError || !value ? (
        <Box className="state mt-6">
          <h2>Export unavailable</h2>
          <p>The exact request could not be read in this workspace.</p>
          <Button className="secondary cursor-pointer" onClick={() => void query.refetch()}>
            Try again
          </Button>
        </Box>
      ) : (
        <>
          <dl className="mt-6 max-w-[1000px]">
            <DetailRow label="Export" help="The exact owner request.">
              <CopyValue value={value.selected.evidenceExportId} label="export ID" />
            </DetailRow>
            <DetailRow label="State" help="The owner-recorded export state.">
              <StatusBadge label={value.selected.state} />
            </DetailRow>
            <DetailRow label="Request digest" help="The owner-bound selection digest.">
              <CopyValue value={value.selected.requestDigest} label="request digest" />
            </DetailRow>
            <DetailRow label="Stream" help="The selected bounded evidence stream.">
              {value.selection.range.streamId}
            </DetailRow>
            <DetailRow label="Sequence range" help="The first and last selected sequence.">
              {value.selection.range.fromSequence}–{value.selection.range.throughSequence}
            </DetailRow>
          </dl>
          <Box className="mt-7">
            <EvidenceSelection selection={value.selection} />
          </Box>
          {value.selected.state === 'REQUESTED' && (
            <Flex className="mt-6 justify-end">
              <Link
                href={`/evidence/manage?kind=evidence-export&exportId=${encodeURIComponent(id)}`}
                className="primary"
              >
                Prepare export approval
              </Link>
            </Flex>
          )}
        </>
      )}
      {status && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </Box>
  );
}
