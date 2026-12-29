'use client';

import { Box, Button, Heading, Text } from '@chakra-ui/react';
import { useWalletInvitation } from './use-wallet-invitation';

export function ExplorerInvitePanel({ mayVerify }: { mayVerify: boolean }) {
  const { entry, status, start, verification, wallet, canStart } = useWalletInvitation(mayVerify);
  const problem = start.error ?? verification.error ?? status.error;
  const completed = verification.isSuccess && verification.data !== undefined;
  return (
    <Box className="w-full max-w-[480px] space-y-4 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
      <Heading size="lg">Verify your Explorer wallet</Heading>
      {problem && <Text role="alert">{problem.message}</Text>}
      {entry?.token && canStart && (
        <>
          <Text>Sign in with your Tegaris account to accept the invitation.</Text>
          <Button loading={start.isPending} onClick={() => start.mutate()}>
            Sign in
          </Button>
        </>
      )}
      {completed ? (
        <Text role="status">Wallet verified. Return to Explorer after activation to sign in.</Text>
      ) : (
        wallet && (
          <>
            <Text className="break-all">{wallet.address}</Text>
            <Button loading={verification.isPending} onClick={() => verification.mutate()}>
              Verify wallet
            </Button>
          </>
        )
      )}
      {entry && !entry.token && !mayVerify && <Text>This wallet invitation is unavailable.</Text>}
      {status.isFetching && <Text role="status">Checking your invitation…</Text>}
    </Box>
  );
}
