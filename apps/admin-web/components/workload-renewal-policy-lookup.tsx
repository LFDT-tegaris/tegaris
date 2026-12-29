'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { z } from 'zod';
import { simulationActor } from '../lib/event-simulation';
import { loadRenewalPolicy } from '../lib/workload-renewal-workflow';
import Link from 'next/link';
import { PageActionsMenu, PageActionItem } from './page-actions';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { WorkloadTabs } from './workload-lookup';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { DetailsSkeleton } from './details-skeleton';
export function WorkloadRenewalPolicyLookup() {
  const session = useSession();
  return <Scoped key={actorKey(session.data).join(':')} />;
}
function Scoped() {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data),
    actor = parsed.success ? parsed.data : null;
  const [input, setInput] = useState(''),
    [selected, setSelected] = useState(''),
    [error, setError] = useState('');
  const query = useQuery({
    queryKey: ['workload-renewal-policy', ...actorKey(session.data), selected],
    enabled: !!actor && !!selected,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      return loadRenewalPolicy(actor, selected, signal);
    },
  });
  return (
    <Box className="max-w-[1100px]">
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>Workload credentials</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Inspect governed workload renewal policy records.
          </Text>
        </Box>
        <Flex className="items-center gap-2">
          <Link className="primary" href="/workload-credentials/renewal-policies/manage">
            Create policy
          </Link>
          <PageActionsMenu>
            <PageActionItem value="reviews">
              <Link href="/workload-credentials/renewal-policies/reviews">Find approval</Link>
            </PageActionItem>
          </PageActionsMenu>
        </Flex>
      </Flex>
      <WorkloadTabs selected="renewal" />
      <form
        className="max-w-[650px]"
        onSubmit={(event) => {
          event.preventDefault();
          const value = input.trim().replace(/^urn:openpc:resource:/, '');
          if (!z.uuidv7().safeParse(value).success) {
            setError('Enter a valid renewal policy UUID.');
            return;
          }
          setError('');
          setSelected(value);
        }}
      >
        <FloatingInput
          label="Renewal policy ID"
          required
          value={input}
          onChange={(event) => {
            setInput(event.target.value);
            setError('');
            setSelected('');
          }}
          aria-invalid={!!error}
        />
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary cursor-pointer">
            Find policy
          </Button>
        </Flex>
      </form>
      {query.isFetching && (
        <DetailsSkeleton
          labels={['State', 'Revision', 'Workload']}
          status="Loading renewal policy…"
        />
      )}
      {query.isError && (
        <Box className="state mt-5">
          <h2>Renewal policy unavailable</h2>
          <p>The owner could not provide this exact policy in the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      )}
      {!query.isFetching && query.data && (
        <Box className="mt-7">
          <Flex className="items-center justify-between gap-4">
            <h2>Renewal policy</h2>
            <Link
              className="secondary"
              href={`/workload-credentials/renewal-policies/manage?${new URLSearchParams({ policy: query.data.policyId })}`}
            >
              Change policy
            </Link>
          </Flex>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            The recorded policy does not itself establish credential adoption or runtime access.
          </Text>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="State" help="The state recorded by the policy owner.">
              <StatusBadge label={query.data.state} />
            </DetailRow>
            <DetailRow label="Policy ID" help="The exact governed policy identifier.">
              <CopyValue value={query.data.policyId} label="policy ID" />
            </DetailRow>
            <DetailRow label="Revision" help="The owner-recorded policy revision.">
              {query.data.revision}
            </DetailRow>
            <DetailRow
              label="Runtime permission"
              help="The policy does not itself grant runtime permissions."
            >
              {query.data.runtimePermission}
            </DetailRow>
            <DetailRow label="Workload" help="The workload governed by this policy.">
              <CopyValue value={query.data.definition.workloadId} label="workload reference" />
            </DetailRow>
            <DetailRow label="Principal" help="The workload principal governed by this policy.">
              <CopyValue value={query.data.definition.principalId} label="principal ID" />
            </DetailRow>
            <DetailRow label="Maximum instances" help="Maximum admitted workload instances.">
              {query.data.definition.maximumInstances}
            </DetailRow>
            <DetailRow label="Enrollments per minute" help="Maximum enrollment rate.">
              {query.data.definition.maximumEnrollmentsPerMinute}
            </DetailRow>
            <DetailRow label="Certificate lifetime" help="Maximum certificate lifetime in seconds.">
              {query.data.definition.certificateLifetimeSeconds} seconds
            </DetailRow>
            <DetailRow label="Recovery reserve" help="Recovery reserve in seconds.">
              {query.data.definition.recoveryReserveSeconds} seconds
            </DetailRow>
            <DetailRow label="Maximum overlap" help="Maximum certificate overlap in seconds.">
              {query.data.definition.maximumOverlapSeconds} seconds
            </DetailRow>
            <DetailRow label="Valid from" help="The beginning of the policy's validity interval.">
              {new Date(query.data.definition.validFrom).toLocaleString()}
            </DetailRow>
            <DetailRow label="Valid until" help="The end of the policy's validity interval.">
              {new Date(query.data.definition.validUntil).toLocaleString()}
            </DetailRow>
          </dl>
          <details className="mt-5 text-sm">
            <summary className="cursor-pointer text-[var(--ui-link)]">
              View technical details
            </summary>
            <dl className="mt-3 max-w-[1000px]">
              {(
                [
                  ['Definition digest', query.data.definitionDigest],
                  ['Issuer profile digest', query.data.definition.issuerProfileDigest],
                  [
                    'Provider qualification digest',
                    query.data.definition.providerQualificationDigest,
                  ],
                  ['Attestation profile digest', query.data.definition.attestationProfileDigest],
                  [
                    'Managed attestor scope digest',
                    query.data.definition.managedAttestorScopeDigest,
                  ],
                  ['Governance operation', query.data.governanceOperationId],
                ] as const
              ).map(([label, value]) => (
                <DetailRow key={label} label={label} help="The owner-recorded reference.">
                  <CopyValue value={value} label={label} />
                </DetailRow>
              ))}
            </dl>
          </details>
        </Box>
      )}
    </Box>
  );
}
