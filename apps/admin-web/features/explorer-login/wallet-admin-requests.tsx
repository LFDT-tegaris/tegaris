'use client';

import { millisecondsPerSecond } from './contract';
import { Box, Button, Flex, Heading, Table, Text } from '@chakra-ui/react';
import { CopyValue } from '../../components/copy-value';
import { actorKey, useSession } from '../../components/session';
import { ExplorerInstallationStatusPanel } from './installation-status-panel';
import { useWalletAdminRequests } from './use-wallet-admin-requests';

export function ExplorerWalletRequests() {
  const session = useSession();
  const context = actorKey(session.data);
  if (session.isError || !session.data?.principalId || session.data.contextMode !== 'PARTICIPANT') {
    return <Text>Select a participant to see wallet requests.</Text>;
  }
  return <ScopedExplorerWalletRequests key={context.join(':')} context={context} />;
}

function ScopedExplorerWalletRequests({ context }: { context: ReturnType<typeof actorKey> }) {
  const { data, page, dismiss, cursor, setCursor, blocked } = useWalletAdminRequests(context);
  const problem = blocked
    ? 'You no longer have access to Explorer wallet requests.'
    : (dismiss.error ?? page.error)?.message;

  return (
    <Box className="space-y-4">
      <Heading size="lg">Explorer wallet requests</Heading>
      {!blocked && <ExplorerInstallationStatusPanel context={context} />}
      {problem && <Text role="alert">{problem}</Text>}
      {!blocked && page.isPending && <Text role="status">Loading wallet requests…</Text>}
      {data?.items.length === 0 && <Text>No pending wallet requests.</Text>}
      {data && data.items.length > 0 && (
        <Table.ScrollArea className="w-full">
          <Table.Root size="sm">
            <Table.Header>
              <Table.Row>
                <Table.ColumnHeader>Principal</Table.ColumnHeader>
                <Table.ColumnHeader>Wallet address</Table.ColumnHeader>
                <Table.ColumnHeader>Chain</Table.ColumnHeader>
                <Table.ColumnHeader>Expires</Table.ColumnHeader>
                <Table.ColumnHeader>Actions</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {data.items.map((row) => (
                <Table.Row key={row.request_id}>
                  <Table.Cell>
                    <CopyValue value={row.principal_id} label="principal ID" />
                  </Table.Cell>
                  <Table.Cell>
                    <CopyValue value={row.address} label="wallet address" />
                  </Table.Cell>
                  <Table.Cell>{row.chain_id}</Table.Cell>
                  <Table.Cell>
                    {new Date(row.expires_at * millisecondsPerSecond).toLocaleString()}
                  </Table.Cell>
                  <Table.Cell>
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={dismiss.isPending}
                      onClick={() => dismiss.mutate(row.request_id)}
                    >
                      Dismiss
                    </Button>
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table.Root>
        </Table.ScrollArea>
      )}
      <Flex gap="2">
        {!blocked && cursor && (
          <Button variant="outline" onClick={() => setCursor(undefined)}>
            First page
          </Button>
        )}
        {data?.next_cursor && (
          <Button variant="outline" onClick={() => setCursor(data?.next_cursor ?? undefined)}>
            Next page
          </Button>
        )}
      </Flex>
    </Box>
  );
}
