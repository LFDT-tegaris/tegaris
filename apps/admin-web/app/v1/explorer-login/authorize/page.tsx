import { headers } from 'next/headers';
import { Box, Heading, Text } from '@chakra-ui/react';
import { ExplorerAuthorizationForm } from '../../../../features/explorer-login/authorization-form';
import { explorerPageHeader, resumePage } from '../../../../features/explorer-login/contract';

export default async function ExplorerAuthorizePage() {
  const entry = (await headers()).get(explorerPageHeader);
  const flow = resumePage.safeParse(
    entry ? JSON.parse(Buffer.from(entry, 'base64url').toString('utf8')) : undefined,
  );
  if (flow.success) return <ExplorerAuthorizationForm flow={flow.data} />;
  return (
    <Box>
      <Heading size="lg">Privacy Explorer</Heading>
      <Text>Privacy Explorer sign-in is temporarily unavailable.</Text>
    </Box>
  );
}
