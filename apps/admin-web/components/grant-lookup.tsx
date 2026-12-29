'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { z } from 'zod';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
export function GrantLookup() {
  const router = useRouter();
  const [kind, setKind] = useState('');
  const [reference, setReference] = useState('');
  const [error, setError] = useState(false);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/assignments">Permission assignments</BackLink>
      <h1>Find a grant</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Read the exact assignment or delegation from its owner. An owner record does not by itself
        establish effective runtime access.
      </Text>
      <form
        className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6"
        onSubmit={(event) => {
          event.preventDefault();
          const id = reference
            .trim()
            .replace(/^urn:openpc:resource:/, '')
            .toLowerCase();
          if (!z.uuid().safeParse(id).success || !['assignment', 'delegation'].includes(kind)) {
            setError(true);
            return;
          }
          setError(false);
          router.push(`/${kind === 'assignment' ? 'assignments' : 'delegations'}/${id}`);
        }}
      >
        <div className="grid gap-x-4 md:grid-cols-2">
          <div className="my-4">
            <FloatingChakraSelect
              label="Grant type"
              placeholder="Choose a grant type"
              required
              value={kind}
              options={[
                { value: 'assignment', label: 'Assignment' },
                { value: 'delegation', label: 'Delegation' },
              ]}
              onChange={(value) => {
                setKind(value);
                setError(false);
              }}
            />
          </div>
          <FloatingInput
            label="Grant ID"
            required
            value={reference}
            onChange={(event) => {
              setReference(event.target.value);
              setError(false);
            }}
            aria-invalid={error}
          />
        </div>
        {error ? (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            Choose a grant type and enter its UUID or resource reference.
          </Text>
        ) : null}
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary">
            Find grant
          </Button>
        </Flex>
      </form>
    </Box>
  );
}
