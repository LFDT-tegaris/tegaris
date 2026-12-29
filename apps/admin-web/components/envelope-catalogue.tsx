'use client';
import { IdentityVerificationPanel } from './identity-verification-panel';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, Inbox } from 'lucide-react';
import { Fragment, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { z } from 'zod';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import { verifySessionActor } from '../lib/verify-session-actor';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { simulationActor, sameSimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CursorPagination, DataTable } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { StatusBadge } from './status-badge';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { BoundedReferences } from './bounded-references';
const record = z.object({
  id: z.uuid(),
  state: z.string(),
  semanticDigest: z.string(),
  resourceIds: z.array(z.string()),
  privacyDomainIds: z.array(z.string()),
  actionIntentIds: z.array(z.string()).optional(),
  capabilityIds: z.array(z.string()).optional(),
  riskClasses: z.array(z.string()).optional(),
  makerCheckerRequired: z.boolean(),
  stepUpRequired: z.boolean(),
  validFrom: z.string(),
  validUntil: z.string().nullable(),
});
const schema = z.object({
  actor: simulationActor.extend({ contextMode: z.literal('PARTICIPANT') }),
  requiresStepUp: z
    .object({
      actionIntentId: z.string(),
      actionIntentDigest: z.string(),
      resourceId: z.string(),
      resourceDigest: z.string(),
    })
    .optional(),
  envelopes: z.array(z.object({ effect: record })),
  envelopeNextCursor: z.string().nullable().optional(),
});
function purpose(actions?: string[]) {
  if (!actions) return 'Not reported';
  return actions.length === 1 && actions[0] === 'ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1'
    ? 'Fact publication'
    : actions.length
      ? 'Participant administration'
      : 'Runtime access';
}
export function EnvelopeCatalogue() {
  const session = useSession();
  return <Scoped key={actorKey(session.data).join(':')} />;
}
function Scoped() {
  const session = useSession();
  const active = useRef(true);
  const verificationBlocked = useGovernedMakerVerification();
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState(false);
  const actor = simulationActor.safeParse(session.data);
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [expanded, setExpanded] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ['participant-envelopes', ...actorKey(session.data), cursor],
    enabled: actor.success,
    queryFn: async ({ signal }) => {
      if (!actor.success) throw Error('Context unavailable');
      const params = new URLSearchParams({
        mode: 'participant-envelopes',
        section: 'envelopes',
        ...(cursor ? { envelopeAfter: cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Envelopes unavailable');
      const data = schema.parse(await response.json());
      if (
        !sameSimulationActor(data.actor, actor.data) ||
        data.envelopes.some(
          ({ effect }) => !effect.privacyDomainIds.includes(actor.data.privacyDomainId),
        )
      )
        throw Error('Envelope context changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Context unavailable');
      const checked = z
        .object({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(checked, actor.data)) throw Error('Context changed');
      return data;
    },
    refetchOnWindowFocus: false,
  });
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before reading permission bounds.</p>
      </Box>
    );
  const page = query.isError ? undefined : query.data;
  return (
    <Box className="w-full min-w-0">
      <Flex className="mb-7 flex-wrap items-start justify-between gap-4">
        <div>
          <h1>Permission envelopes</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Participant authority bounds recorded by the owner.
          </Text>
        </div>
        <Flex className="gap-2">
          <Button asChild variant="outline">
            <Link href="/envelopes/reviews">Approvals</Link>
          </Button>
          <Button asChild className="primary cursor-pointer">
            <Link href="/envelopes/manage">Create envelope</Link>
          </Button>
        </Flex>
      </Flex>
      <Text className="mb-5 text-sm text-[var(--ui-muted)]">
        An envelope bounds authority; it does not itself assign a role or grant runtime access.
      </Text>
      <Flex className="mb-3 items-center">
        <Text className="text-[12px] text-[var(--ui-muted)]">Participant permission envelopes</Text>
        <CursorPagination
          canPrevious={history.length > 0}
          canNext={Boolean(page?.envelopeNextCursor)}
          busy={query.isFetching}
          onPrevious={() => {
            setExpanded(null);
            setCursor(history.at(-1) ?? null);
            setHistory(history.slice(0, -1));
          }}
          onNext={() => {
            setExpanded(null);
            setHistory([...history, cursor]);
            setCursor(page?.envelopeNextCursor ?? null);
          }}
        />
      </Flex>
      {query.isError ? (
        <Box className="state">
          <h2>Envelopes unavailable</h2>
          <p>The owner could not provide permission bounds for this workspace.</p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : page?.requiresStepUp ? (
        <IdentityVerificationPanel
          description="Verify your authenticator to view permission envelopes."
          busy={verifying}
          disabled={verificationBlocked}
          onVerify={() => {
            const step = page.requiresStepUp;
            if (!step || !actor.success) return;
            setVerifying(true);
            setVerifyError(false);
            void performGovernedMakerStepUp({
              actor: actor.data,
              originalRef: step.resourceId,
              candidateDigest: step.resourceDigest,
              step,
              isCurrent: () => active.current,
              verifyCurrent: async () => {
                await verifySessionActor(actor.data, 'PARTICIPANT', AbortSignal.timeout(15000));
              },
            })
              .then(() => query.refetch())
              .catch(() => setVerifyError(true))
              .finally(() => setVerifying(false));
          }}
          actions={
            <>
              {(verifyError || verificationBlocked) && (
                <Button
                  type="button"
                  className="secondary cursor-pointer"
                  onClick={() => void query.refetch()}
                >
                  Refresh
                </Button>
              )}
            </>
          }
        >
          <GovernedMakerVerificationNotice blocked={verificationBlocked} />
          {verifyError && <Text role="alert">Identity verification could not be confirmed.</Text>}
        </IdentityVerificationPanel>
      ) : query.isLoading ? (
        <DataTable busy>
          <thead>
            <tr>
              <th>Envelope</th>
              <th>Purpose</th>
              <th>Recorded state</th>
              <th>Valid until</th>
            </tr>
          </thead>
          <TableSkeleton columns={4} />
        </DataTable>
      ) : page?.envelopes.length === 0 ? (
        <Box className="state">
          <Inbox size={26} />
          <h2>No envelopes on this page</h2>
          <p>The owner returned no permission bounds on this page.</p>
        </Box>
      ) : (
        <DataTable>
          <thead>
            <tr>
              <th>Envelope</th>
              <th>Purpose</th>
              <th>Recorded state</th>
              <th>Valid until</th>
            </tr>
          </thead>
          <tbody>
            {page?.envelopes.map(({ effect }) => (
              <Fragment key={effect.id}>
                <tr>
                  <td>
                    <button
                      type="button"
                      aria-expanded={expanded === effect.id}
                      onClick={() => setExpanded(expanded === effect.id ? null : effect.id)}
                      className="inline-flex cursor-pointer items-center gap-2 border-0 bg-transparent p-0 text-left font-semibold text-[var(--ui-link)]"
                    >
                      <ChevronDown
                        size={16}
                        aria-hidden="true"
                        className={expanded === effect.id ? 'shrink-0' : 'shrink-0 -rotate-90'}
                      />
                      Envelope …{effect.id.slice(-6)}
                    </button>
                  </td>
                  <td>{purpose(effect.actionIntentIds)}</td>
                  <td>
                    <StatusBadge label={effect.state} />
                  </td>
                  <td>
                    {effect.validUntil
                      ? new Date(effect.validUntil).toLocaleString()
                      : 'No expiry recorded'}
                    {effect.validUntil && Date.parse(effect.validUntil) < Date.now() && (
                      <div className="mt-1">
                        <StatusBadge label="Past validity" />
                        <span className="ml-2 text-xs text-[var(--ui-muted)]">
                          According to device clock
                        </span>
                      </div>
                    )}
                  </td>
                </tr>
                {expanded === effect.id && (
                  <tr>
                    <td colSpan={4} className="bg-[var(--ui-subtle)] px-[30px] py-[18px]">
                      <dl className="m-0 max-w-[1000px]">
                        <DetailRow label="Envelope ID" help="The exact envelope identifier.">
                          <CopyValue value={effect.id} label="envelope ID" />
                        </DetailRow>
                        <DetailRow
                          label="Valid from"
                          help="The beginning of the recorded validity period."
                        >
                          {new Date(effect.validFrom).toLocaleString()}
                        </DetailRow>
                        <DetailRow
                          label="Independent approval"
                          help="Whether these bounds require independent approval."
                        >
                          {effect.makerCheckerRequired
                            ? 'Required'
                            : 'Not required by this envelope'}
                        </DetailRow>
                        <DetailRow
                          label="Fresh authentication"
                          help="Whether these bounds require step-up authentication."
                        >
                          {effect.stepUpRequired ? 'Required' : 'Not required by this envelope'}
                        </DetailRow>
                        <DetailRow
                          label="Runtime capabilities"
                          help="The runtime capability bounds recorded on this envelope."
                        >
                          {effect.capabilityIds === undefined
                            ? 'Not reported'
                            : effect.capabilityIds.length
                              ? effect.capabilityIds.join(', ')
                              : 'None recorded'}
                        </DetailRow>
                        <DetailRow
                          label="Administrative actions"
                          help="The administrative action bounds recorded on this envelope."
                        >
                          {effect.actionIntentIds === undefined ? (
                            'Not reported'
                          ) : effect.actionIntentIds.length ? (
                            <BoundedReferences
                              values={effect.actionIntentIds}
                              label="administrative actions"
                            />
                          ) : (
                            'None recorded'
                          )}
                        </DetailRow>
                        <DetailRow
                          label="Resources"
                          help="The resource bounds recorded on this envelope."
                        >
                          {effect.resourceIds.length ? (
                            <BoundedReferences
                              values={effect.resourceIds}
                              label="bound resources"
                            />
                          ) : (
                            'None recorded'
                          )}
                        </DetailRow>
                        <DetailRow
                          label="Risk classes"
                          help="The risk classes recorded on this envelope."
                        >
                          {effect.riskClasses === undefined
                            ? 'Not reported'
                            : effect.riskClasses.join(', ') || 'None recorded'}
                        </DetailRow>
                        <DetailRow
                          label="Semantic digest"
                          help="The exact digest of these recorded bounds."
                        >
                          <CopyValue value={effect.semanticDigest} label="envelope digest" />
                        </DetailRow>
                      </dl>
                      {['DRAFT', 'APPROVED'].includes(effect.state) &&
                        !effect.actionIntentIds?.some(
                          (action) => action !== 'ACT-FACT_ARTIFACTS_UPDATE_RESOURCE-V1',
                        ) && (
                          <Flex className="mt-4 justify-end">
                            <Button asChild variant="outline">
                              <Link
                                href={`/envelopes/manage?${new URLSearchParams({ envelope: effect.id, action: effect.state === 'DRAFT' ? 'submit' : 'activate' })}`}
                              >
                                {effect.state === 'DRAFT'
                                  ? 'Review submission'
                                  : 'Review activation'}
                              </Link>
                            </Button>
                          </Flex>
                        )}
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </DataTable>
      )}
    </Box>
  );
}
