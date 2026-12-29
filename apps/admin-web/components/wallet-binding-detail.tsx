'use client';
import { ExplorerWalletInvitationAdmin } from '../features/explorer-login/wallet-admin-invitation';
import { BackLink } from './back-link';
import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
const binding = z.object({
  walletBindingId: z.uuidv7(),
  participantId: z.uuidv7(),
  privacyDomainId: z.uuidv7(),
  subjectId: z.uuidv7(),
  chainId: z.string(),
  walletAddress: z.string().regex(/^0x[0-9a-f]{40}$/),
  state: z.enum(['ACTIVE', 'REVOKED']),
  bindingEpoch: z.string(),
  revision: z.string(),
  permissionEffect: z.literal('NONE_WITHOUT_EFFECTIVE_AUTHORITY'),
});
export function WalletBindingDetail({
  id,
  explorerConfigured,
}: {
  id: string;
  explorerConfigured: boolean;
}) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const query = useQuery({
    queryKey: ['wallet-binding', ...actorKey(session.data), id],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams({
        kind: 'wallet-binding',
        resourceId: id,
      });
      const response = await fetch(`/api/v1/ui/transaction-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Wallet binding unavailable');
      const result = z
        .object({
          actor: simulationActor,
          kind: z.literal('wallet-binding'),
          result: binding,
        })
        .parse(await response.json());
      if (
        !sameSimulationActor(actor.data, result.actor) ||
        result.result.walletBindingId !== id ||
        result.result.participantId !== actor.data.participantId ||
        result.result.privacyDomainId !== actor.data.privacyDomainId
      )
        throw Error('Wallet binding scope changed');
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
      return result.result;
    },
    refetchOnWindowFocus: false,
  });
  if (session.isError || !actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this wallet binding.</p>
      </Box>
    );
  const value = query.isError ? undefined : query.data;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/readers">Simulation readers</BackLink>
      <div className="mb-7 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Wallet binding</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Identity owner record</Text>
        </div>
      </div>
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['State', 'Wallet address', 'Chain', 'Subject']}
          status="Loading wallet binding…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Wallet binding unavailable</h2>
          <p>The owner could not provide this binding for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : value ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="State"
              help="The Identity owner's recorded state for the wallet binding."
            >
              <StatusBadge label={value.state} />
            </DetailRow>
            <DetailRow label="Wallet address" help="The wallet address registered in this binding.">
              <CopyValue value={value.walletAddress} label="wallet address" />
            </DetailRow>
            <DetailRow label="Chain" help="The chain recorded for this wallet binding.">
              {value.chainId}
            </DetailRow>
            <DetailRow
              label="Subject"
              help="The subject reference recorded by the wallet binding owner."
            >
              <CopyValue value={value.subjectId} label="subject ID" />
            </DetailRow>
          </dl>
          <details className="mt-6 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4 max-w-[1000px]">
              <DetailRow label="Binding ID" help="The exact Identity wallet binding reference.">
                <CopyValue value={value.walletBindingId} label="wallet binding ID" />
              </DetailRow>
              <DetailRow label="Binding epoch" help="The Identity owner's wallet binding epoch.">
                {value.bindingEpoch}
              </DetailRow>
              <DetailRow label="Revision" help="The owner-recorded binding revision.">
                {value.revision}
              </DetailRow>
            </dl>
          </details>
          {explorerConfigured && value.state === binding.shape.state.enum.ACTIVE && (
            <ExplorerWalletInvitationAdmin
              key={[...actorKey(session.data), id, value.bindingEpoch].join(':')}
              bindingId={id}
            />
          )}
          <Text className="mt-5 text-sm text-[var(--ui-muted)]">
            A wallet binding does not grant permission by itself. Current assignment, lease, proof
            and target installation are checked separately.
          </Text>
        </>
      ) : null}
    </Box>
  );
}
