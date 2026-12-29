'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { z } from 'zod';
import { FloatingInput } from './floating-field';
export function WalletBindingReviewLookup() {
  const router = useRouter(),
    [reference, setReference] = useState(''),
    [error, setError] = useState(false);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/readers">Simulation readers</BackLink>
      <h1>Wallet binding reviews</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Find an exact request prepared by a Participant operator.
      </Text>
      <Box as="section" className="mt-8 max-w-[650px]">
        <h2 className="text-base font-semibold">Find a request</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Enter the approval ID or resource reference from the original request.
        </Text>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            const id = reference
              .trim()
              .replace(/^urn:openpc:resource:/, '')
              .toLowerCase();
            if (!z.uuidv7().safeParse(id).success) {
              setError(true);
              return;
            }
            router.push(`/wallet-bindings/reviews/${id}`);
          }}
        >
          <FloatingInput
            label="Approval reference"
            required
            value={reference}
            onChange={(event) => {
              setReference(event.target.value);
              setError(false);
            }}
            aria-invalid={error}
          />
          {error && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Enter a valid approval UUID or resource reference.
            </Text>
          )}
          <Flex className="mt-4 justify-end">
            <Button type="submit" className="primary cursor-pointer">
              Find request
            </Button>
          </Flex>
        </form>
      </Box>
    </Box>
  );
}
