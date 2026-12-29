'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState, type FormEvent } from 'react';
import { z } from 'zod';
import { FloatingInput } from './floating-field';

export function AccessReviewLookup() {
  const router = useRouter();
  const [principalId, setPrincipalId] = useState('');
  const [error, setError] = useState('');
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const parsed = z.uuid().safeParse(principalId.trim());
    if (!parsed.success) {
      setError('Enter a valid principal ID.');
      return;
    }
    router.push(`/principals/${parsed.data.toLowerCase()}/access`);
  }
  return (
    <Box className="max-w-[1100px]">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Access review</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Inspect a principal’s administrative assignments and delegation paths.
          </Text>
        </Box>
        <Link className="secondary" href="/principals">
          Browse principals
        </Link>
      </Flex>
      <Box as="section" className="max-w-[650px]">
        <h2 className="text-base font-medium">Find a principal</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Enter the principal ID or choose a principal from the directory.
        </Text>
        <form onSubmit={submit}>
          <FloatingInput
            label="Principal ID"
            required
            value={principalId}
            onChange={(event) => {
              setPrincipalId(event.target.value);
              setError('');
            }}
            aria-invalid={!!error}
          />
          {error && (
            <Text role="alert" className="mb-3 text-sm text-[var(--ui-error)]">
              {error}
            </Text>
          )}
          <Flex className="justify-end">
            <Button type="submit" className="primary cursor-pointer">
              Review access
            </Button>
          </Flex>
        </form>
      </Box>
    </Box>
  );
}
