'use client';
import { BackLink } from './back-link';
import { Box, Button, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';

import Link from 'next/link';
import { z } from 'zod';
import { sameSimulationActor, simulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { DetailsSkeleton } from './details-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { PageActionItem, PageActionsMenu } from './page-actions';
import { PolicyVersionSelector } from './policy-version-selector';
const version = z.object({
  policyVersionId: z.string(),
  policySetId: z.string(),
  semanticVersion: z.string(),
  state: z.string(),
  revision: z.string(),
  normalizedPolicyDigest: z.string(),
  dependencyClosureDigest: z.string(),
});
export function PolicyVersionDetail({ id }: { id: string }) {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  const [showVersions, setShowVersions] = useState(false);
  const actionsRef = useRef<HTMLButtonElement>(null);
  const scope = actorKey(session.data).join(':');
  useEffect(() => setShowVersions(false), [scope, id]);
  const reference = `urn:openpc:policy-version:${id}`;
  const query = useQuery({
    queryKey: ['composed-policy-version', ...actorKey(session.data), id],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const response = await fetch(
        `/api/v1/ui/policy-release-workbench?${new URLSearchParams({ policyVersionId: id })}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw Error('Version unavailable');
      const value = z.object({ version }).parse(await response.json()).version;
      if (value.policyVersionId !== reference) throw Error('Version changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Workspace changed');
      const currentSession = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(currentSession, actor.data)) throw Error('Workspace changed');
      return value;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading this version.</p>
      </Box>
    );
  const value = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/policies/versions">Policy versions</BackLink>
      <div className="mb-7 flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Policy version</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">Composed policy owner record</Text>
        </div>
        <div className="ml-auto flex min-h-10 items-center justify-end gap-2">
          {query.isLoading ? (
            <span
              aria-label="Loading actions"
              className="inline-block h-10 w-48 animate-pulse rounded bg-[var(--ui-subtle)]"
            />
          ) : value ? (
            <>
              <Link className="secondary" href={`/policies/versions/${id}/simulate-ptv`}>
                Simulate method access
              </Link>
              <Link className="primary" href={`/lifecycle/prepare?version=${id}`}>
                Prepare release
              </Link>
              <PageActionsMenu triggerRef={actionsRef}>
                <PageActionItem value="choose-version">
                  <button
                    type="button"
                    aria-expanded={showVersions}
                    aria-controls="policy-version-picker"
                    onClick={() => setShowVersions((open) => !open)}
                  >
                    Choose another version
                  </button>
                </PageActionItem>
                <PageActionItem value="simulate-visibility">
                  <Link href={`/policies/versions/${id}/simulate-visibility`}>
                    Simulate visibility
                  </Link>
                </PageActionItem>
                <PageActionItem value="simulate-source">
                  <Link href={`/policies/versions/${id}/simulate-source`}>
                    Simulate source access
                  </Link>
                </PageActionItem>
                <PageActionItem value="simulate-deployment">
                  <Link href={`/policies/versions/${id}/simulate-deployment`}>
                    Simulate deployment
                  </Link>
                </PageActionItem>
              </PageActionsMenu>
            </>
          ) : null}
        </div>
      </div>
      {value && showVersions && (
        <PolicyVersionSelector
          id="policy-version-picker"
          policySetId={value.policySetId}
          currentVersionId={reference}
          onClose={() => {
            setShowVersions(false);
            actionsRef.current?.focus();
          }}
        />
      )}
      {query.isLoading ? (
        <DetailsSkeleton
          labels={['Version', 'State', 'Policy set']}
          status="Loading policy version…"
        />
      ) : query.isError ? (
        <Box className="state">
          <h2>Policy version unavailable</h2>
          <p>The owner could not provide this version for the current workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : value ? (
        <>
          <h2 className="mb-3 text-base font-semibold">Overview</h2>
          <dl className="m-0 max-w-[1000px]">
            <DetailRow
              label="Version"
              help="The immutable semantic version recorded by the policy owner."
            >
              {value.semanticVersion}
            </DetailRow>
            <DetailRow
              label="State"
              help="The policy version owner's state; activation and installation are separate."
            >
              <StatusBadge label={value.state} />
            </DetailRow>
            <DetailRow label="Policy set" help="The policy set that owns this version.">
              <span className="inline-flex items-center gap-2">
                <Link
                  href={`/policies/sets/${value.policySetId.slice(-36)}`}
                  className="font-semibold"
                >
                  View policy set
                </Link>
                <CopyValue value={value.policySetId} label="policy set ID" showValue={false} />
              </span>
            </DetailRow>
          </dl>
          <Text className="mt-5 text-sm text-[var(--ui-muted)]">
            A composed version may include PTV and event contributions. The recorded version state
            does not establish publication, installation or effective access.
          </Text>
          <details className="mt-6 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4 max-w-[1000px]">
              <DetailRow label="Version ID" help="The exact policy version identifier.">
                <CopyValue value={value.policyVersionId} label="policy version ID" />
              </DetailRow>
              <DetailRow label="Revision" help="The policy owner's record revision.">
                {value.revision}
              </DetailRow>
              <DetailRow label="Policy digest" help="Digest of the normalized policy.">
                <CopyValue value={value.normalizedPolicyDigest} label="policy digest" />
              </DetailRow>
              <DetailRow
                label="Dependency digest"
                help="Digest of the recorded dependency closure."
              >
                <CopyValue value={value.dependencyClosureDigest} label="dependency digest" />
              </DetailRow>
            </dl>
          </details>
        </>
      ) : null}
    </Box>
  );
}
