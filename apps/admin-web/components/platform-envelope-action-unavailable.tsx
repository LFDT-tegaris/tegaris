'use client';
import { BackLink } from './back-link';
import { Box, Text } from '@chakra-ui/react';
import { CircleAlert } from 'lucide-react';
import { useSession } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';

export function PlatformEnvelopeActionUnavailable({
  participantId,
  envelopeId,
  action,
}: {
  participantId: string;
  envelopeId: string;
  action: 'activation' | 'revocation';
}) {
  const session = useSession();
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Envelope']} status="Loading workspace…" />;
  if (!session.data?.authenticated || session.data.contextMode !== 'PLATFORM' || session.isError)
    return (
      <Box className="state">
        <h2>Platform context unavailable</h2>
        <p>Select an authorized Platform session.</p>
      </Box>
    );
  return (
    <Box className="max-w-[1000px]">
      <BackLink href={`/platform/participants/${participantId}/authority`}>
        Permission envelopes
      </BackLink>
      <h1>{action === 'activation' ? 'Activate envelope' : 'Revoke envelope'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        {action === 'activation'
          ? 'Activation is separate from approval and runtime adoption.'
          : 'Revocation changes the envelope’s authority bounds after approval.'}
      </Text>
      <dl className="mt-6">
        <DetailRow label="Envelope" help="The selected envelope identifier.">
          <CopyValue value={envelopeId} label="envelope ID" />
        </DetailRow>
      </dl>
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
          <h2 className="text-base font-semibold">
            {action === 'activation' ? 'Activation' : 'Revocation'} is not available yet
          </h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {action === 'activation'
              ? 'An earlier activation approval cannot currently be verified completely before it is reopened. No activation request has been sent from this screen.'
              : 'The selected Participant’s envelope cannot currently be targeted and verified for revocation here. No revocation request has been sent from this screen.'}
          </Text>
        </div>
      </Box>
    </Box>
  );
}
