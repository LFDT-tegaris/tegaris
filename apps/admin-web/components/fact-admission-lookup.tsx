'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { z } from 'zod';
import { FloatingInput } from './floating-field';

export function FactAdmissionLookup() {
  const router = useRouter();
  const [reference, setReference] = useState('');
  const [error, setError] = useState(false);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/facts/sources">Fact sources</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Find reader admission</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Read an exact approval and candidate from the owner.
          </Text>
        </div>
        <Link className="secondary" href="/facts/sources">
          View Fact sources
        </Link>
      </Flex>
      <Text className="mb-4 text-sm text-[var(--ui-muted)]">
        Enter the approval reference from the original admission request. Approval and current
        reader qualification are separate.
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
          setError(false);
          router.push(`/facts/admissions/${id}`);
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
              Enter a valid UUIDv7 or resource reference.
            </Text>
          )}
        </div>
        <Flex className="mt-5 justify-end">
          <Button type="submit" className="primary cursor-pointer">
            Find request
          </Button>
        </Flex>
      </form>
      <Text className="mt-7 text-sm text-[var(--ui-muted)]">
        To create an admission request, select a source from Fact sources and choose Admit reader.
      </Text>
    </Box>
  );
}
