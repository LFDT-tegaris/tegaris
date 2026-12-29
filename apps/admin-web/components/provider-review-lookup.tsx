'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { z } from 'zod';
import { FloatingInput } from './floating-field';

export function ProviderReviewLookup() {
  const router = useRouter();
  const [reference, setReference] = useState('');
  const [error, setError] = useState(false);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/providers">Providers</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Find a provider request</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Read a specific registration, qualification or observation request.
          </Text>
        </div>
      </Flex>
      <Text className="mb-3 text-sm text-[var(--ui-muted)]">
        Enter the exact approval reference or UUID from the original request. A lookup does not
        authorize a decision or change provider routing.
      </Text>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          const id = reference
            .trim()
            .replace(/^urn:openpc:resource:/, '')
            .toLowerCase();
          if (!z.uuid().safeParse(id).success) {
            setError(true);
            return;
          }
          setError(false);
          router.push(`/providers/reviews/${id}`);
        }}
      >
        <div className="max-w-[560px]">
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
            <Text role="alert" className="-mt-2 text-sm text-[var(--ui-error)]">
              Enter a valid approval UUID or resource reference.
            </Text>
          )}
        </div>
        <Flex className="mt-5 justify-end">
          <Button type="submit" className="primary cursor-pointer">
            Find request
          </Button>
        </Flex>
      </form>
    </Box>
  );
}
