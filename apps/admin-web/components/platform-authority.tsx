'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowUpRight, ChevronDown, Inbox, ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { Fragment, useState } from 'react';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { BoundedReferences } from './bounded-references';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { SessionSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
import { PlatformEnvelopeReviews } from './platform-envelope-reviews';
import { PlatformEnvelopeMakerNotice } from './platform-envelope-maker-notice';
import { PlatformEnvelopeSubmissionNotice } from './platform-envelope-submission-notice';
import { PlatformAuthorityProof } from './platform-authority-proof';

const localActor = z.object({
  enabled: z.literal(true),
  authenticated: z.literal(true),
  contextMode: z.literal('PLATFORM'),
  sessionId: z.uuid(),
  principalId: z.uuid(),
  participantId: z.uuid(),
  privacyDomainId: z.uuid().nullish(),
  contextEpoch: z.string(),
  role: z.enum(['operator', 'viewer']),
});
const ownerActor = localActor
  .omit({ enabled: true, authenticated: true })
  .extend({ privacyDomainId: z.uuid() });
const envelope = z.object({
  effect: z.object({
    id: z.uuid(),
    participantId: z.uuid(),
    state: z.string(),
    authorityEpoch: z.string(),
    revision: z.string().optional(),
    capabilityIds: z.array(z.string()).optional(),
    actionIntentIds: z.array(z.string()).optional(),
    riskClasses: z.array(z.string()).optional(),
    resourceIds: z.array(z.string()),
    privacyDomainIds: z.array(z.string()),
    validFrom: z.string().datetime(),
    validUntil: z.string().datetime().nullable(),
    makerCheckerRequired: z.boolean(),
    stepUpRequired: z.boolean(),
    semanticDigest: z.string(),
  }),
});
const responseSchema = z.object({
  actor: ownerActor,
  requiresStepUp: z
    .object({
      actionIntentId: z.literal('ACT-IDENTITY_UPDATE_STEP_UP-V1'),
      actionIntentDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
      resourceId: z.uuid(),
      resourceDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
    })
    .optional(),
  approvals: z
    .array(
      z.object({
        approvalRequestId: z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/),
        actionIntentId: z.string(),
        candidateDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
        state: z.enum(['REQUESTED', 'APPROVED', 'REJECTED', 'EXPIRED', 'CANCELLED']),
        makerSubjectRef: z.string(),
        checkerSubjectRef: z.string().nullable(),
        revision: z.string(),
        updatedAt: z.string(),
        stepUp: z
          .object({
            actionIntentId: z.string(),
            actionIntentDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
            resourceId: z.uuid(),
            resourceDigest: z.string().regex(/^sha256:[a-f0-9]{64}$/),
          })
          .optional(),
      }),
    )
    .optional(),
  approvalNextCursor: z.string().nullable().optional(),
  items: z
    .array(
      z.object({
        participant: z.object({
          participantId: z.uuid(),
          displayName: z.string(),
        }),
        envelopes: z.array(envelope),
        envelopeNextCursor: z.string().nullable().optional(),
      }),
    )
    .optional(),
});
function sameActor(a: z.infer<typeof localActor>, b: z.infer<typeof ownerActor>) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextMode === b.contextMode &&
    a.contextEpoch === b.contextEpoch &&
    a.role === b.role &&
    (!a.privacyDomainId || a.privacyDomainId === b.privacyDomainId)
  );
}
export function PlatformAuthority({ id, reviews = false }: { id: string; reviews?: boolean }) {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  const actor = localActor.safeParse(session.data);
  if (!actor.success)
    return (
      <Box className="state">
        <h2>Platform context unavailable</h2>
        <p>Refresh or select an authorized Platform session.</p>
        <Link href="/session">Open session settings</Link>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${reviews}`}
      id={id}
      actor={actor.data}
      reviews={reviews}
    />
  );
}
function Scoped({
  id,
  actor,
  reviews,
}: {
  id: string;
  actor: z.infer<typeof localActor>;
  reviews: boolean;
}) {
  const client = useQueryClient();
  const [cursor, setCursor] = useState<string | null>(null);
  const [history, setHistory] = useState<(string | null)[]>([]);
  const [expanded, setExpanded] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ['platform-authority', ...actorKey(actor), actor.role, id, reviews, cursor],
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        mode: 'platform',
        participantId: id,
        ...(cursor ? (reviews ? { approvalCursor: cursor } : { envelopeAfter: cursor }) : {}),
      });
      const result = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!result.ok) throw Error('Authority unavailable');
      const data = responseSchema.parse(await result.json());
      if (!sameActor(actor, data.actor)) throw Error('Actor changed');
      if (reviews && !data.requiresStepUp && !data.approvals)
        throw Error('Approval family unavailable');
      if (
        !data.requiresStepUp &&
        (data.items?.length !== 1 ||
          data.items[0].participant.participantId !== id ||
          data.items[0].envelopes.some(({ effect }) => effect.participantId !== id))
      )
        throw Error('Participant changed');
      const current = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal,
      });
      if (!current.ok) throw Error('Session unavailable');
      const checked = localActor.parse(await current.json());
      if (!sameActor(checked, data.actor) || JSON.stringify(actor) !== JSON.stringify(checked))
        throw Error('Session changed');
      return data;
    },
    refetchOnWindowFocus: false,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const page = query.isError ? undefined : query.data;
  const item = page?.items?.[0];
  return (
    <Box className="w-full min-w-0">
      <Flex className="mb-7 flex-wrap items-center justify-between gap-4">
        {!reviews && (
          <Text className="text-sm text-[var(--ui-muted)]">
            Envelopes bound authority; assignments and policy determine access.
          </Text>
        )}
        <Flex className="ml-auto items-start gap-2">
          {reviews ? (
            <Button asChild variant="outline" className="secondary cursor-pointer">
              <Link href={`/platform/participants/${id}/authority/recover`}>Find a proposal</Link>
            </Button>
          ) : (
            <Link
              className="secondary inline-flex cursor-pointer items-center"
              href={`/platform/participants/${id}/ceiling`}
            >
              Manage runtime ceiling
            </Link>
          )}
          {!reviews && actor.role === 'operator' && (
            <Link
              className="primary inline-flex cursor-pointer items-center"
              href={`/platform/participants/${id}/authority/create`}
            >
              Create envelope
            </Link>
          )}
        </Flex>
      </Flex>
      <PlatformEnvelopeMakerNotice actor={actor} participantId={id} />
      <PlatformEnvelopeSubmissionNotice actor={actor} participantId={id} />
      {page && (
        <PlatformAuthorityProof
          actor={actor}
          step={page.requiresStepUp}
          onConfirmed={() => {
            void query.refetch();
          }}
          readOwner={async () => {
            const params = new URLSearchParams({ mode: 'platform', participantId: id });
            const response = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
              cache: 'no-store',
            });
            if (!response.ok) throw Error('Authority unavailable');
            const data = responseSchema.parse(await response.json());
            if (
              !sameActor(actor, data.actor) ||
              data.actor.privacyDomainId !== page.actor.privacyDomainId ||
              (!data.requiresStepUp &&
                (data.items?.length !== 1 ||
                  data.items[0].participant.participantId !== id ||
                  data.items[0].envelopes.some(({ effect }) => effect.participantId !== id)))
            )
              throw Error('Authority changed');
            return data;
          }}
        />
      )}
      {query.isError ? (
        <Box className="state">
          <h2>{reviews ? 'Approvals unavailable' : 'Envelopes unavailable'}</h2>
          <p>
            {reviews
              ? 'The owner could not provide the approval family in this context.'
              : 'The owner could not provide authority bounds for this Participant.'}
          </p>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : page?.requiresStepUp ? null : reviews ? (
        <PlatformEnvelopeReviews
          rows={page?.approvals}
          actor={actor}
          ownerPrivacyDomainId={page?.actor.privacyDomainId ?? ''}
          nextCursor={page?.approvalNextCursor ?? null}
          cursor={cursor}
          history={history}
          busy={query.isFetching}
          onPage={(next, nextHistory) => {
            setCursor(next);
            setHistory(nextHistory);
          }}
          refresh={() => {
            void client.invalidateQueries({
              queryKey: ['platform-authority', ...actorKey(actor), actor.role, id],
            });
          }}
        />
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <CursorPagination
              canPrevious={history.length > 0}
              canNext={Boolean(item?.envelopeNextCursor)}
              busy={query.isFetching}
              onPrevious={() => {
                setExpanded(null);
                setCursor(history.at(-1) ?? null);
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                setExpanded(null);
                setHistory([...history, cursor]);
                setCursor(item?.envelopeNextCursor ?? null);
              }}
            />
          </Flex>
          {item?.envelopes.length === 0 ? (
            <Box className="state">
              <Inbox size={26} />
              <h2>No envelopes on this page</h2>
              <p>The owner returned no bounds on this page.</p>
            </Box>
          ) : (
            <DataTable busy={query.isLoading}>
              <thead>
                <tr>
                  <th>Envelope</th>
                  <th>Recorded state</th>
                  <th>Valid until</th>
                </tr>
              </thead>
              {query.isLoading ? (
                <TableSkeleton columns={3} />
              ) : (
                <tbody>
                  {item?.envelopes.map(({ effect }) => (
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
                              className={
                                expanded === effect.id ? 'shrink-0' : 'shrink-0 -rotate-90'
                              }
                            />
                            Envelope …{effect.id.slice(-6)}
                          </button>
                        </td>
                        <td>
                          <StatusBadge label={effect.state} />
                        </td>
                        <td>
                          {effect.validUntil
                            ? new Date(effect.validUntil).toLocaleString()
                            : 'No expiry recorded'}
                          {effect.validUntil && Date.parse(effect.validUntil) < Date.now() && (
                            <span className="mt-1 block text-xs text-[var(--ui-warning)]">
                              Past on device clock
                            </span>
                          )}
                        </td>
                      </tr>
                      {expanded === effect.id && (
                        <tr>
                          <td colSpan={3} className="bg-[var(--ui-subtle)] px-[30px] py-[18px]">
                            <dl className="m-0 max-w-[1000px]">
                              <DetailRow
                                label="Envelope ID"
                                help="The exact owner-recorded envelope identifier."
                              >
                                <CopyValue value={effect.id} label="envelope ID" />
                              </DetailRow>
                              <DetailRow
                                label="Valid from"
                                help="The beginning of the owner-recorded validity period."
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
                                help="Whether these bounds require fresh authentication."
                              >
                                {effect.stepUpRequired
                                  ? 'Required'
                                  : 'Not required by this envelope'}
                              </DetailRow>
                              <DetailRow
                                label="Runtime capabilities"
                                help="Capability bounds recorded by the owner."
                              >
                                {effect.capabilityIds === undefined ? (
                                  'Not reported'
                                ) : effect.capabilityIds.length ? (
                                  <BoundedReferences
                                    values={effect.capabilityIds}
                                    label="runtime capabilities"
                                  />
                                ) : (
                                  'None recorded'
                                )}
                              </DetailRow>
                              <DetailRow
                                label="Administrative actions"
                                help="Administrative action bounds recorded by the owner."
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
                                help="The resource bounds recorded by the owner."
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
                                help="Risk classes recorded on the envelope."
                              >
                                {effect.riskClasses === undefined
                                  ? 'Not reported'
                                  : effect.riskClasses.join(', ') || 'None recorded'}
                              </DetailRow>
                              <DetailRow
                                label="Privacy domains"
                                help="The privacy-domain bounds recorded by the owner."
                              >
                                {effect.privacyDomainIds.length ? (
                                  <BoundedReferences
                                    values={effect.privacyDomainIds}
                                    label="privacy domains"
                                  />
                                ) : (
                                  'None recorded'
                                )}
                              </DetailRow>
                              <DetailRow
                                label="Authority epoch"
                                help="The authority epoch recorded on the envelope."
                              >
                                {effect.authorityEpoch}
                              </DetailRow>
                              <DetailRow
                                label="Revision"
                                help="The owner-recorded envelope revision."
                              >
                                {effect.revision ?? 'Not reported'}
                              </DetailRow>
                              <DetailRow
                                label="Semantic digest"
                                help="The exact digest of the recorded bounds."
                              >
                                <CopyValue value={effect.semanticDigest} label="envelope digest" />
                              </DetailRow>
                            </dl>
                            {effect.state === 'ACTIVE' && actor.role === 'operator' && (
                              <Flex className="mt-4 justify-end">
                                <Link
                                  className="secondary inline-flex items-center gap-1"
                                  href={`/platform/participants/${id}/authority/envelopes/${effect.id}/revoke`}
                                >
                                  View revocation <ArrowUpRight size={15} />
                                </Link>
                              </Flex>
                            )}
                            {effect.state === 'APPROVED' && actor.role === 'operator' && (
                              <Flex className="mt-4 justify-end">
                                <Link
                                  className="secondary inline-flex items-center gap-1"
                                  href={`/platform/participants/${id}/authority/envelopes/${effect.id}/activate`}
                                >
                                  View activation <ArrowUpRight size={15} />
                                </Link>
                              </Flex>
                            )}
                            {effect.state === 'DRAFT' && actor.role === 'operator' && (
                              <Flex className="mt-4 justify-end">
                                <Link
                                  className="secondary inline-flex items-center gap-1"
                                  href={`/platform/participants/${id}/authority/envelopes/${effect.id}/submit${cursor ? `?after=${encodeURIComponent(cursor)}` : ''}`}
                                >
                                  Request approval <ArrowUpRight size={15} />
                                </Link>
                              </Flex>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              )}
            </DataTable>
          )}
        </>
      )}
    </Box>
  );
}
