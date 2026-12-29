'use client';
import { BackLink } from './back-link';
import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
const credential = z.object({
  credentialId: z.uuid(),
  participantId: z.uuid(),
  principalId: z.uuid(),
  workloadId: z.string(),
  state: z.enum(['PENDING', 'ISSUED', 'ACTIVE', 'ROTATING', 'REVOKED', 'EXPIRED']),
  workloadEpoch: z.string(),
  revision: z.string(),
  certificateFingerprint: z.string(),
  issuer: z.string(),
  notBefore: z.string().datetime(),
  notAfter: z.string().datetime(),
  rotateAt: z.string().datetime(),
});
export function WorkloadCredentialDetail({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['workload-credential', ...actorKey(session.data), id],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const response = await fetch(
        `/api/v1/ui/workload-workbench?${new URLSearchParams({ credentialId: id })}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw Error('Credential unavailable');
      const value = credential.parse(await response.json());
      if (value.credentialId !== id || value.participantId !== actor.data.participantId)
        throw Error('Credential scope changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Context unavailable');
      const checked = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(checked, actor.data)) throw Error('Context changed');
      return value;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this credential.</p>
      </Box>
    );
  const value = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/workload-credentials">Workload credentials</BackLink>
      <div className="mb-7 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Workload credential</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Identity owner record</Text>
        </div>
      </div>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Recorded state', 'Workload', 'Valid from', 'Valid until']}
          status="Loading workload credential…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Workload credential unavailable</h2>
          <p>The owner could not provide this credential in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : value ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow label="Recorded state" help="The Identity owner's credential state.">
              <StatusBadge label={value.state} />
            </DetailRow>
            <DetailRow label="Workload" help="The workload identity bound to this credential.">
              <CopyValue value={value.workloadId} label="workload ID" />
            </DetailRow>
            <DetailRow label="Principal" help="The principal bound to the workload credential.">
              <Link href={`/principals/${value.principalId}`} className="mr-2 font-semibold">
                View principal
              </Link>
              <CopyValue value={value.principalId} label="principal ID" showValue={false} />
            </DetailRow>
            <DetailRow
              label="Valid from"
              help="The beginning of the certificate validity interval."
            >
              {new Date(value.notBefore).toLocaleString()}
            </DetailRow>
            <DetailRow
              label="Valid until"
              help="The end of the certificate validity interval; actual adoption is a separate check."
            >
              {new Date(value.notAfter).toLocaleString()}
              {Date.parse(value.notAfter) < Date.now() && (
                <span className="ml-2 text-xs text-[var(--ui-warning)]">Past on device clock</span>
              )}
            </DetailRow>
            <DetailRow label="Rotate by" help="The owner-recorded rotation time.">
              {new Date(value.rotateAt).toLocaleString()}
            </DetailRow>
            <DetailRow label="Issuer" help="The issuer recorded by the Identity owner.">
              {value.issuer}
            </DetailRow>
          </dl>
          <details className="mt-6 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4 max-w-[1000px]">
              <DetailRow label="Credential ID" help="The exact workload credential identifier.">
                <CopyValue value={value.credentialId} label="credential ID" />
              </DetailRow>
              <DetailRow label="Workload epoch" help="The Identity owner’s workload epoch.">
                {value.workloadEpoch}
              </DetailRow>
              <DetailRow label="Revision" help="The owner-recorded revision.">
                {value.revision}
              </DetailRow>
              <DetailRow label="Fingerprint" help="The owner-verified certificate fingerprint.">
                <CopyValue value={value.certificateFingerprint} label="certificate fingerprint" />
              </DetailRow>
            </dl>
          </details>
          <Text className="mt-5 text-sm text-[var(--ui-muted)]">
            Issuance does not establish that a consumer has installed or adopted this credential.
          </Text>
        </>
      ) : null}
    </Box>
  );
}
