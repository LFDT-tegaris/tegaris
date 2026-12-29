'use client';

import { millisecondsPerSecond } from './contract';
import { Box, Button, Flex, Heading, Text } from '@chakra-ui/react';
import { CopyValue } from '../../components/copy-value';
import { useWalletAdminInvitation } from './use-wallet-admin-invitation';

export function ExplorerWalletInvitationAdmin({ bindingId }: { bindingId: string }) {
  const { link, pending, problem, cancelled, blocked, change } =
    useWalletAdminInvitation(bindingId);
  if (blocked) return <Text role="alert">{problem}</Text>;

  return (
    <Box className="mt-6 space-y-3">
      <Heading size="sm">Explorer wallet invitation</Heading>
      {problem && <Text role="alert">{problem}</Text>}
      {cancelled && <Text role="status">Invitation cancelled.</Text>}
      {link && (
        <Flex direction="column" gap="2" align="start">
          <CopyValue value={link.invitation_url} label="wallet invitation link" />
          <Text className="text-sm text-[var(--ui-muted)]">
            Share this link with the wallet owner. It expires{' '}
            {new Date(link.expires_at * millisecondsPerSecond).toLocaleString()}.
          </Text>
        </Flex>
      )}
      <Flex gap="2" wrap="wrap">
        <Button size="sm" disabled={pending} onClick={() => void change()}>
          {link ? 'Replace invitation' : 'Create invitation'}
        </Button>
        {link && (
          <Button
            size="sm"
            variant="outline"
            disabled={pending}
            onClick={() => void change(link.invitation_id)}
          >
            Cancel invitation
          </Button>
        )}
      </Flex>
    </Box>
  );
}
