'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useState } from 'react';
import { FloatingInput } from '../../components/floating-field';
import { ExplorerWalletStep, walletAddress } from './wallet-contract';
import { useWalletSetup, type WalletSetupFlow } from './use-wallet-setup';

export function ExplorerWalletSetupPanel(flow: WalletSetupFlow) {
  const [address, setAddress] = useState('');
  const { status, requested, verified, issue, visible, canRetry } = useWalletSetup(flow);
  const step = visible?.status;
  return (
    <Box className="mt-4 space-y-3">
      {issue && <Text role="alert">{issue.message}</Text>}
      {canRetry && (
        <Button variant="outline" onClick={() => void status.refetch()}>
          Retry
        </Button>
      )}
      {step === ExplorerWalletStep.Request && (
        <Flex gap="2" direction="column">
          <FloatingInput
            label="Public wallet address"
            value={address}
            onChange={(event) => setAddress(event.target.value)}
            autoComplete="off"
          />
          <Button
            disabled={
              requested.isPending || !walletAddress.safeParse(address.trim().toLowerCase()).success
            }
            onClick={() => requested.mutate(address.trim().toLowerCase())}
          >
            Request wallet approval
          </Button>
        </Flex>
      )}
      {step === ExplorerWalletStep.Pending && (
        <Text role="status">Waiting for wallet approval or activation.</Text>
      )}
      {step === ExplorerWalletStep.Verify &&
        visible?.wallets
          .filter((wallet) => !wallet.verified)
          .map((wallet) => (
            <Flex key={wallet.binding_id} align="center" gap="2" wrap="wrap">
              <Text className="break-all">{wallet.address}</Text>
              <Button
                variant="outline"
                disabled={verified.isPending}
                onClick={() => verified.mutate(wallet)}
              >
                Verify wallet
              </Button>
            </Flex>
          ))}
      {step === ExplorerWalletStep.Ready && (
        <Button onClick={() => window.location.reload()}>Continue</Button>
      )}
    </Box>
  );
}
