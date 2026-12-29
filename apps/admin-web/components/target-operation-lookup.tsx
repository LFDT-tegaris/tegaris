'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';

import { useRouter } from 'next/navigation';
import { useState } from 'react';
import { z } from 'zod';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';

export function TargetOperationLookup() {
  const router = useRouter();
  const [reference, setReference] = useState('');
  const [kind, setKind] = useState('');
  const [error, setError] = useState(false);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/targets">Runtime targets</BackLink>
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Find a runtime operation</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Read the original discovery or activation-refresh operation.
          </Text>
        </div>
      </Flex>
      <Text className="mb-3 text-sm text-[var(--ui-muted)]">
        Use the exact operation reference from the original request. A readback does not itself
        prove current runtime serving.
      </Text>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          const id = reference
            .trim()
            .replace(/^urn:openpc:operation:/, '')
            .toLowerCase();
          if (!z.uuidv7().safeParse(id).success || !['discovery', 'activation'].includes(kind)) {
            setError(true);
            return;
          }
          setError(false);
          router.push(`/targets/operations/${id}?kind=${kind}`);
        }}
      >
        <div className="grid gap-x-4 md:grid-cols-2">
          <div className="my-4">
            <FloatingChakraSelect
              label="Operation type"
              placeholder="Choose an operation type"
              required
              value={kind}
              options={[
                { value: 'discovery', label: 'Discover target' },
                { value: 'activation', label: 'Refresh target activation' },
              ]}
              onChange={(value) => {
                setKind(value);
                setError(false);
              }}
            />
          </div>
          <FloatingInput
            label="Operation reference"
            required
            value={reference}
            onChange={(event) => {
              setReference(event.target.value);
              setError(false);
            }}
            aria-invalid={error}
          />
        </div>
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            Choose an operation type and enter a valid operation UUID or reference.
          </Text>
        )}
        <Flex className="mt-5 justify-end">
          <Button type="submit" className="primary cursor-pointer">
            Find operation
          </Button>
        </Flex>
      </form>
    </Box>
  );
}
