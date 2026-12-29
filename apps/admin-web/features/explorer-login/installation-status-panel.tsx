'use client';

import { Button, Collapsible, Stack, Text } from '@chakra-ui/react';
import { useState } from 'react';
import type { actorKey } from '../../components/session';
import { CopyValue } from '../../components/copy-value';
import { ExplorerInstallationStatus as Status } from './installation-status-contract';
import { useInstallationStatus } from './use-installation-status';

const statusText = {
  [Status.Unknown]: 'The target has no current Explorer status available.',
  [Status.Inactive]: 'The Explorer module is awaiting installation or enablement.',
  [Status.Awaiting]: 'The target is still serving a different installation version.',
  [Status.Applied]: 'The target is serving the committed Explorer installation.',
} as const;

export function ExplorerInstallationStatusPanel({
  context,
}: {
  context: ReturnType<typeof actorKey>;
}) {
  const [open, setOpen] = useState(false);
  const { query, stale } = useInstallationStatus(context, open);
  const status = query.isError ? undefined : query.data;
  return (
    <Collapsible.Root open={open} onOpenChange={(event) => setOpen(event.open)}>
      <Collapsible.Trigger asChild>
        <Button variant="outline">Explorer installation status</Button>
      </Collapsible.Trigger>
      <Collapsible.Content>
        {open && (
          <Stack gap="2" mt="3">
            {query.isPending && <Text role="status">Loading Explorer installation status…</Text>}
            {query.isError && <Text role="alert">{query.error.message}</Text>}
            {status && (
              <>
                <Text role="status">
                  {stale ? 'The last target observation has expired.' : statusText[status.status]}
                </Text>
                {status.participant_id && <Text>Participant {status.participant_id}</Text>}
                {status.scope_id && (
                  <Text>
                    Network scope {status.scope_id} · chain {status.chain_id}
                  </Text>
                )}
                {status.target_id && <Text>Target {status.target_id}</Text>}
                {status.committed && (
                  <>
                    <Text>Committed {new Date(status.committed.at).toLocaleString()}</Text>
                    <CopyValue
                      value={status.committed.version}
                      label="committed installation version"
                    />
                  </>
                )}
                {status.identity && (
                  <>
                    <Text>
                      Permissions last published{' '}
                      {new Date(status.identity.published_at).toLocaleString()}
                    </Text>
                    <CopyValue
                      value={status.identity.published_version}
                      label="published permission version"
                    />
                    {!stale && status.identity.current_at_target === false && (
                      <Text role="status">
                        The target is still serving an earlier permission version.
                      </Text>
                    )}
                  </>
                )}
                {status.applied && (
                  <>
                    <Text>
                      Last applied {new Date(status.applied.at).toLocaleString()} · generation{' '}
                      {status.applied.generation}
                    </Text>
                    <CopyValue
                      value={status.applied.version}
                      label="applied installation version"
                    />
                    <CopyValue
                      value={status.applied.identity_snapshot_digest}
                      label="applied permission version"
                    />
                  </>
                )}
              </>
            )}
            <Button
              variant="outline"
              size="sm"
              alignSelf="start"
              disabled={query.isFetching}
              onClick={() => void query.refetch()}
            >
              Refresh status
            </Button>
          </Stack>
        )}
      </Collapsible.Content>
    </Collapsible.Root>
  );
}
