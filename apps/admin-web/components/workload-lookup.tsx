'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { useState } from 'react';
import { z } from 'zod';
import { DetailTabs } from './detail-tabs';
import { FloatingInput } from './floating-field';
import { WorkloadDraftNotice } from './workload-draft-notice';
export function WorkloadTabs({ selected }: { selected: 'lookup' | 'reviews' | 'renewal' }) {
  return (
    <DetailTabs
      label="Workload credential views"
      items={[
        {
          href: '/workload-credentials',
          label: 'Find certificate',
          selected: selected === 'lookup',
        },
        { href: '/workload-reviews', label: 'Approvals', selected: selected === 'reviews' },
        {
          href: '/workload-credentials/renewal-policies',
          label: 'Renewal policies',
          selected: selected === 'renewal',
        },
      ]}
    />
  );
}
export function WorkloadLookup() {
  const [id, setId] = useState(''),
    [error, setError] = useState(''),
    router = useRouter();
  return (
    <Box className="max-w-[1100px]">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Workload credentials</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Find an exact certificate record or review credential requests.
          </Text>
        </Box>
        <Link className="primary" href="/workload-credentials/manage">
          Change credential
        </Link>
      </Flex>
      <WorkloadTabs selected="lookup" />
      <WorkloadDraftNotice />
      <form
        className="max-w-[650px]"
        onSubmit={(event) => {
          event.preventDefault();
          const value = id.trim().replace(/^urn:openpc:resource:/u, '');
          if (!z.uuid().safeParse(value).success) {
            setError('Enter the exact credential UUID or resource reference.');
            return;
          }
          setError('');
          router.push(`/workload-credentials/${value}`);
        }}
      >
        <FloatingInput
          label="Credential ID"
          required
          value={id}
          onChange={(event) => {
            setId(event.target.value);
            setError('');
          }}
        />
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary cursor-pointer">
            Find certificate
          </Button>
        </Flex>
      </form>
      <Box className="mt-6 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        Discovery certificate recovery is not yet available in this workspace. A recorded
        certificate does not establish consumer adoption.
      </Box>
    </Box>
  );
}
