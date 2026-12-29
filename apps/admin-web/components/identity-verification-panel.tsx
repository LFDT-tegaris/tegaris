import { Box, Button, Flex, Heading, Text } from '@chakra-ui/react';
import type { ReactNode } from 'react';

export function IdentityVerificationPanel({
  title = 'Identity verification required',
  description,
  children,
  actions,
  onVerify,
  busy = false,
  disabled = false,
}: {
  title?: string;
  description: string;
  children?: ReactNode;
  actions?: ReactNode;
  onVerify?: () => void;
  busy?: boolean;
  disabled?: boolean;
}) {
  return (
    <Box className="state mx-auto my-8 w-full max-w-md" textAlign="center">
      <Heading as="h2" size="md">
        {title}
      </Heading>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">{description}</Text>
      {children}
      <Flex className="mt-4 flex-wrap justify-center gap-2">
        {onVerify && (
          <Button
            type="button"
            className="primary cursor-pointer"
            disabled={busy || disabled}
            onClick={onVerify}
          >
            {busy ? 'Verifying…' : 'Verify identity'}
          </Button>
        )}
        {actions}
      </Flex>
    </Box>
  );
}
