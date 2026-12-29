'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailTabs } from './detail-tabs';

export function InteractionLookup({ view }: { view: 'requests' | 'records' }) {
  const router = useRouter();
  const [reference, setReference] = useState('');
  const [error, setError] = useState(false);
  const [kind, setKind] = useState('analysis');
  const records = view === 'records';
  return (
    <Box className="max-w-[1100px]">
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Interaction governance</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Inspect requests and owner records for interaction governance.
          </Text>
        </div>
        <Link className="primary" href="/interactions/manage">
          Prepare request
        </Link>
      </Flex>
      <DetailTabs
        label="Interaction lookup"
        items={[
          { href: '/interactions', label: 'Requests', selected: !records },
          { href: '/interactions?view=records', label: 'Records', selected: records },
        ]}
      />
      <h2 className="mb-3 text-base font-semibold">Find {records ? 'a record' : 'a request'}</h2>
      <Text className="mb-4 text-sm text-[var(--ui-muted)]">
        {records
          ? 'Read an exact analysis, method grant or settings record. Recorded state does not establish effective runtime access.'
          : 'Enter the approval reference from the original request. Approval, operation outcome and installed runtime authority are separate; this lookup does not change any of them.'}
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
          router.push(
            records ? `/interactions/records/${kind}/${id}` : `/interactions/reviews/${id}`,
          );
        }}
      >
        <div className={records ? 'grid max-w-[900px] gap-4 md:grid-cols-2' : 'max-w-[560px]'}>
          {records && (
            <div className="my-4">
              <FloatingChakraSelect
                label="Record type"
                placeholder="Select a record type"
                required
                value={kind}
                onChange={setKind}
                options={[
                  { value: 'analysis', label: 'Analysis' },
                  { value: 'grant', label: 'Method grant' },
                  { value: 'settings', label: 'Interaction settings' },
                ]}
              />
            </div>
          )}
          <div>
            <FloatingInput
              label={records ? 'Resource reference' : 'Approval reference'}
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
                Enter a valid UUID or resource reference.
              </Text>
            )}
          </div>
        </div>
        <Flex className="mt-5 justify-end">
          <Button type="submit" className="primary cursor-pointer">
            Find {records ? 'record' : 'request'}
          </Button>
        </Flex>
      </form>
    </Box>
  );
}
