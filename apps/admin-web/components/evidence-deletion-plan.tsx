'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { EvidenceTabs } from './evidence-tabs';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { EvidenceDeletionHistory } from './evidence-deletion-history';
import { deletionPlans, type DeletionPlanKind } from '../lib/evidence-deletion-plan';
import NextLink from 'next/link';
const kinds = {
  deletionRecordId: 'Local evidence object',
  deletionBatchRecordId: 'Local evidence batch',
  deletionContinuationId: 'Continue evidence batch',
  rawDeletionObjectId: 'Protected proof object',
  rawDeletionContinuationId: 'Continue protected proof batch',
  searchProjectionRecordId: 'Search projection',
  normalizedProjectionRecordId: 'Normalized projection',
  projectionContinuationId: 'Continue projection batch',
} as const;
type Kind = keyof typeof kinds;
const planKinds: Record<Kind, DeletionPlanKind> = {
  deletionRecordId: 'evidence-deletion',
  deletionBatchRecordId: 'evidence-deletion-batch',
  deletionContinuationId: 'evidence-deletion-continuation',
  rawDeletionObjectId: 'evidence-deletion-raw',
  rawDeletionContinuationId: 'evidence-deletion-raw-continuation',
  searchProjectionRecordId: 'evidence-deletion-search',
  normalizedProjectionRecordId: 'evidence-deletion-normalized',
  projectionContinuationId: 'evidence-deletion-projection-continuation',
};
const result = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  actorKey: z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  plan: z
    .object({
      eligible: z.boolean(),
      blockers: z.array(z.string()),
      selection: z.unknown().nullable().optional(),
      beforeDigest: z.string().nullable().optional(),
      continuationState: z.string().optional(),
    })
    .passthrough(),
});
export function EvidenceDeletionPlan() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Deletion plan']} status="Loading workspace…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to inspect deletion eligibility.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const client = useQueryClient(),
    [visible, setVisible] = useState(true),
    [kind, setKind] = useState<Kind>('deletionRecordId'),
    [input, setInput] = useState(''),
    [selected, setSelected] = useState<{ kind: Kind; id: string }>(),
    [error, setError] = useState(''),
    visibleRef = useRef(true);
  useEffect(() => {
    const hide = () => {
        visibleRef.current = false;
        setVisible(false);
        setInput('');
        setSelected(undefined);
        void client.cancelQueries({ queryKey: ['evidence-deletion-plan'] });
        client.removeQueries({ queryKey: ['evidence-deletion-plan'] });
      },
      focus = () => {
        visibleRef.current = true;
        setVisible(true);
      },
      visibility = () => {
        if (document.visibilityState !== 'visible') hide();
      };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
      void client.cancelQueries({ queryKey: ['evidence-deletion-plan'] });
      client.removeQueries({ queryKey: ['evidence-deletion-plan'] });
    };
  }, [client]);
  const query = useQuery({
      queryKey: ['evidence-deletion-plan', ...Object.values(actor), selected],
      enabled: visible && !!selected,
      retry: false,
      gcTime: 0,
      refetchOnWindowFocus: false,
      queryFn: async ({ signal }) => {
        if (!selected) throw Error('Selection unavailable');
        const response = await fetch(
          `/api/v1/ui/evidence-workbench?${new URLSearchParams({ [selected.kind]: selected.id })}`,
          { cache: 'no-store', signal },
        );
        const value = result.parse(response.ok ? await response.json() : undefined);
        if (
          value.actor.participantId !== actor.participantId ||
          value.actor.privacyDomainId !== actor.privacyDomainId
        )
          throw Error('Context changed');
        await verifySessionActor(actor, 'PARTICIPANT', signal);
        if (!visibleRef.current) throw Error('Window inactive');
        return value.plan;
      },
    }),
    plan = visible && !query.isError ? query.data : undefined;
  return (
    <Box className="w-full min-w-0">
      <h1>Evidence deletion</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect an exact owner plan and its blockers. An eligible plan does not establish approval
        or physical deletion.
      </Text>
      <EvidenceTabs selected="deletions" />
      <Flex className="mt-4 flex-wrap justify-end gap-2">
        <Button asChild>
          <NextLink href="/evidence/manage?kind=evidence-deletion-fact">
            Retire Fact payload
          </NextLink>
        </Button>
        <Button asChild>
          <NextLink href="/evidence/manage?kind=evidence-deletion-candidate">
            Retire candidate payload
          </NextLink>
        </Button>
      </Flex>
      {!visible ? (
        <Text className="mt-6 text-sm text-[var(--ui-muted)]">
          Evidence is hidden while this window is inactive.
        </Text>
      ) : (
        <>
          <form
            className="mt-5 max-w-[900px]"
            onSubmit={(event) => {
              event.preventDefault();
              const id = input.trim().replace(/^urn:openpc:resource:/u, '');
              if (!z.uuidv7().safeParse(id).success) {
                setError('Enter a valid evidence or deletion resource ID.');
                return;
              }
              setError('');
              setSelected({ kind, id });
            }}
          >
            <div className="grid gap-x-4 md:grid-cols-2">
              <div className="my-4">
                <FloatingChakraSelect
                  label="Plan type"
                  placeholder="Select a plan type"
                  value={kind}
                  options={Object.entries(kinds).map(([value, label]) => ({ value, label }))}
                  onChange={(value) => {
                    if (value in kinds) {
                      setKind(value as Kind);
                      setSelected(undefined);
                    }
                  }}
                />
              </div>
              <FloatingInput
                label="Resource ID"
                required
                value={input}
                onChange={(event) => {
                  setInput(event.target.value);
                  setSelected(undefined);
                }}
              />
            </div>
            {error && (
              <Text role="alert" className="text-sm text-[var(--ui-error)]">
                {error}
              </Text>
            )}
            <Flex className="mt-4 justify-end">
              <Button type="submit" className="primary cursor-pointer" disabled={query.isFetching}>
                Inspect plan
              </Button>
            </Flex>
          </form>
          {query.isLoading && selected ? (
            <DetailsSkeleton labels={['Eligibility', 'Blockers']} status="Loading deletion plan…" />
          ) : query.isError ? (
            <Box className="state mt-6">
              <h2>Plan unavailable</h2>
              <p>The owner could not confirm the exact deletion plan in this workspace.</p>
            </Box>
          ) : (
            plan && (
              <Box className="mt-7">
                <h2 className="text-base font-semibold">Owner plan</h2>
                <dl className="mt-3 max-w-[1000px]">
                  <DetailRow
                    label="Eligibility"
                    help="Current owner evaluation; this grants no deletion authority."
                  >
                    {plan.eligible ? 'Eligible for review' : 'Blocked or unavailable'}
                  </DetailRow>
                  <DetailRow label="Blockers" help="Current owner-reported deletion blockers.">
                    {plan.blockers.length ? plan.blockers.join(', ') : 'None reported'}
                  </DetailRow>
                  {plan.continuationState && (
                    <DetailRow label="Continuation" help="Current state of the retained cursor.">
                      {plan.continuationState}
                    </DetailRow>
                  )}
                  {plan.beforeDigest && (
                    <DetailRow
                      label="Before digest"
                      help="The owner-bound evidence before deletion."
                    >
                      <CopyValue value={plan.beforeDigest} label="before digest" />
                    </DetailRow>
                  )}
                </dl>
                {plan.selection != null && (
                  <details className="mt-5 text-sm">
                    <summary className="cursor-pointer text-[var(--ui-link)]">
                      Review exact selection
                    </summary>
                    <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
                      {JSON.stringify(plan.selection, null, 2)}
                    </pre>
                  </details>
                )}
                {selected &&
                  plan.eligible &&
                  !plan.blockers.length &&
                  plan.selection != null &&
                  plan.beforeDigest &&
                  (selected.kind === 'deletionRecordId' || plan.continuationState === 'READY') && (
                    <Flex className="mt-5 justify-end">
                      <Button asChild className="primary cursor-pointer">
                        <NextLink
                          href={`/evidence/manage?${new URLSearchParams({ kind: planKinds[selected.kind], deletionId: selected.id })}`}
                        >
                          Prepare {deletionPlans[planKinds[selected.kind]].label.toLowerCase()}
                        </NextLink>
                      </Button>
                    </Flex>
                  )}
                <Text className="mt-5 text-sm text-[var(--ui-muted)]">
                  The plan is checked again before approval. Approval and physical deletion are
                  separate.
                </Text>
              </Box>
            )
          )}
        </>
      )}
      <EvidenceDeletionHistory actor={actor} />
    </Box>
  );
}
