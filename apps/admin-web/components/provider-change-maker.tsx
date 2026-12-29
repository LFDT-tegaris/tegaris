'use client';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  providerChangeDraft,
  providerChangeDraftKey,
  readProviderChangeDraft,
  type ProviderChangeDraft,
} from '../lib/provider-change';
import { readProviderDecisionSnapshot } from '../lib/provider-qualification';
import { useProviderChange } from '../lib/use-provider-change';
import { readProviderSource } from '../lib/use-provider-qualification';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { SearchCombobox } from './search-combobox';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';

const checkerPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuidv7(),
          participantId: z.uuidv7(),
          displayLabel: z.string(),
          state: z.string(),
          kind: z.string(),
        }),
      }),
    )
    .max(10),
});
export function ProviderChangeMaker({ id }: { id?: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Provider']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before preparing a provider request.</p>
      </Box>
    );
  if (id && !z.uuidv7().safeParse(id).success)
    return (
      <Box className="state">
        <h2>Provider unavailable</h2>
        <p>Open a valid provider and try again.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${id ?? 'create'}`}
      actor={actor.data}
      id={id}
    />
  );
}
function Scoped({ actor, id }: { actor: SimulationActor; id?: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const kind = id ? 'provider-observation-renewal' : 'provider-profile',
    maker = useProviderChange(actor, kind, id),
    [draft, setDraft] = useState<ProviderChangeDraft>({
      actor,
      kind,
      ...(id ? { targetId: id } : {}),
      chainId: '',
      endpointSecretRef: '',
      fingerprint: '',
      reason: '',
    }),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading'),
    [checker, setChecker] = useState(''),
    [input, setInput] = useState(''),
    [search, setSearch] = useState('');
  useEffect(() => {
    try {
      const existing = readProviderChangeDraft();
      if (
        existing &&
        (!sameSimulationActor(existing.actor, actor) ||
          existing.kind !== kind ||
          existing.targetId !== id)
      ) {
        setDraftStatus('blocked');
        return;
      }
      if (existing) setDraft(existing);
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }, [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
    id,
    kind,
  ]);
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(timer);
  }, [input]);
  function change(
    field: 'chainId' | 'endpointSecretRef' | 'fingerprint' | 'reason' | 'renewalValidUntil',
    value: string,
  ) {
    try {
      if (!maker.lease.isHeld()) throw Error('Lease unavailable');
      const old = readProviderChangeDraft();
      if (
        old &&
        (!sameSimulationActor(old.actor, actor) || old.kind !== kind || old.targetId !== id)
      )
        throw Error('Draft changed');
      const next = providerChangeDraft.parse({ ...draft, [field]: value });
      localStorage.setItem(providerChangeDraftKey, JSON.stringify(next));
      if (JSON.stringify(readProviderChangeDraft()) !== JSON.stringify(next))
        throw Error('Draft not retained');
      setDraft(next);
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  function clearDraft() {
    try {
      if (!maker.lease.isHeld()) throw Error('Lease unavailable');
      const existing = readProviderChangeDraft();
      if (existing && JSON.stringify(existing) !== JSON.stringify(draft))
        throw Error('Draft changed');
      localStorage.removeItem(providerChangeDraftKey);
      if (readProviderChangeDraft() !== null) throw Error('Draft retained');
      setDraft({
        actor,
        kind,
        ...(id ? { targetId: id } : {}),
        chainId: '',
        endpointSecretRef: '',
        fingerprint: '',
        reason: '',
      });
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (localStorage.getItem('openpc:reader-admission-original:v1') === null) clearDraft();
    } catch {
      setDraftStatus('blocked');
    }
  }
  const source = useQuery({
    queryKey: [
      'provider-change-source',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    enabled: !!id,
    queryFn: ({ signal }) => readProviderSource(actor, id!, signal),
    refetchOnWindowFocus: false,
  });
  const checkers = useQuery({
    queryKey: [
      'provider-change-checkers',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      search,
    ],
    enabled: !!maker.saved && maker.own && maker.saved.phase === 'PREPARED',
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const r = await fetch(
        `/api/v1/ui/principal-catalogue?${new URLSearchParams({ search, state: 'ACTIVE', kind: 'USER', limit: '10' })}`,
        { cache: 'no-store', signal },
      );
      const v = checkerPage.parse(r.ok ? await r.json() : undefined);
      if (
        !sameSimulationActor(v.actor, actor) ||
        v.items.some(
          ({ effect }) =>
            effect.participantId !== actor.participantId ||
            effect.state !== 'ACTIVE' ||
            effect.kind !== 'USER',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return v;
    },
  });
  const approval = useQuery({
    queryKey: [
      'provider-change-owner',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      maker.saved?.approvalId,
    ],
    enabled: !!maker.saved?.approvalId && maker.sameScope,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const original = maker.saved;
      if (!original?.approvalId) throw Error('Approval unavailable');
      const v = await readProviderDecisionSnapshot(actor, original.approvalId, kind, signal);
      if (
        v.candidate.candidateDigest !== original.candidateDigest ||
        v.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        v.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}`
      )
        throw Error('Original changed');
      return v;
    },
  });
  const saved = maker.saved,
    blocked = maker.busy || maker.lease.state !== 'held' || draftStatus !== 'ready';
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={id ? `/providers/${id}` : '/providers'}>
        {id ? 'Provider' : 'Providers'}
      </BackLink>
      <h1>{id ? 'Renew provider observation' : 'Register provider'}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        {id
          ? 'Review the current provider and request a new observation.'
          : 'Register a provider profile for independent review.'}
      </Text>
      {id &&
        (source.isLoading ? (
          <DetailsSkeleton labels={['State', 'Chain', 'Revision']} status="Loading provider…" />
        ) : source.isError ? (
          <Box className="state mt-6">
            <h2>Provider unavailable</h2>
            <Button onClick={() => void source.refetch()}>Try again</Button>
          </Box>
        ) : (
          source.data && (
            <>
              <h2 className="mt-7 mb-3 text-base font-semibold">Current provider</h2>
              <dl className="m-0 max-w-[1000px]">
                <DetailRow label="State" help="The provider owner's current state.">
                  <StatusBadge label={source.data.state} />
                </DetailRow>
                <DetailRow label="Chain" help="The registered chain.">
                  {source.data.chainId}
                </DetailRow>
                <DetailRow label="Revision" help="The revision bound to the review.">
                  {source.data.revision}
                </DetailRow>
                <DetailRow
                  label="Current fingerprint"
                  help="The owner-recorded provider behavior fingerprint."
                >
                  <CopyValue value={source.data.behaviorFingerprint} label="provider fingerprint" />
                </DetailRow>
              </dl>
            </>
          )
        ))}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        {id
          ? 'Renewal returns the provider for a new observation; qualification and routing are separate.'
          : 'Registration does not qualify the provider or grant runtime authority.'}
      </Text>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {maker.message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {maker.message}
        </Text>
      )}
      {maker.lease.state === 'unavailable' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate the request.
        </Text>
      )}
      {maker.lease.state === 'busy' && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another governed request is open in a new-UI tab.
        </Text>
      )}
      {maker.loaded && (saved === undefined || (saved && !maker.sameScope)) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved request needs attention in its original workspace. It remains unchanged.
        </Text>
      )}
      {draftStatus === 'blocked' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved draft could not be opened safely in this workspace. It remains unchanged.
        </Text>
      )}
      {maker.loaded && saved === null && (
        <form
          className="mt-7"
          onSubmit={(e) => {
            e.preventDefault();
            void maker.prepare(draft);
          }}
        >
          <h2 className="text-base font-semibold">Prepare request</h2>
          {!id && (
            <>
              <FloatingInput
                label="Chain ID"
                required
                value={draft.chainId}
                disabled={blocked}
                onChange={(e) => change('chainId', e.target.value)}
              />
              <FloatingInput
                label="Endpoint secret reference"
                required
                value={draft.endpointSecretRef}
                disabled={blocked}
                onChange={(e) => change('endpointSecretRef', e.target.value)}
              />
            </>
          )}
          <FloatingInput
            label={id ? 'Replacement behavior fingerprint (optional)' : 'Behavior fingerprint'}
            required={!id}
            value={draft.fingerprint}
            disabled={blocked}
            onChange={(e) => change('fingerprint', e.target.value)}
          />
          {id && (
            <Text className="mb-4 text-xs text-[var(--ui-muted)]">
              Leave empty to renew the current fingerprint.
            </Text>
          )}
          {!!id && source.data?.renewalAnchor && (
            <FloatingInput
              label="Automatic requalification until (UTC, optional)"
              type="datetime-local"
              value={draft.renewalValidUntil ?? ''}
              disabled={blocked}
              onChange={(e) => change('renewalValidUntil', e.target.value)}
            />
          )}
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={draft.reason}
            disabled={blocked}
            onChange={(e) => change('reason', e.target.value)}
          />
          <Flex className="justify-end gap-2">
            {(draft.chainId ||
              draft.endpointSecretRef ||
              draft.fingerprint ||
              draft.reason ||
              draft.renewalValidUntil) && (
              <Button variant="outline" type="button" disabled={blocked} onClick={clearDraft}>
                Clear draft
              </Button>
            )}
            <Button
              className="primary"
              type="submit"
              disabled={blocked || (!!id && (!source.data || source.data.state === 'RETIRED'))}
            >
              Review request
            </Button>
          </Flex>
        </form>
      )}
      {saved && maker.sameScope && (
        <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
          <h2 className="text-base font-semibold">Original request</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Status" help="The locally retained stage of this request.">
              {saved.phase === 'REQUESTING' ? 'Outcome unconfirmed' : saved.phase}
            </DetailRow>
            {saved.kind === 'provider-profile' && (
              <>
                <DetailRow label="Chain" help="The chain in the reviewed registration.">
                  {String(saved.candidate.chainId)}
                </DetailRow>
                <DetailRow
                  label="Endpoint secret"
                  help="The reviewed candidate contains an endpoint secret reference."
                >
                  Reference configured
                </DetailRow>
              </>
            )}
            {saved.operationId && (
              <DetailRow label="Original operation" help="The owner-confirmed terminal operation.">
                <CopyValue value={saved.operationId} label="operation ID" />
              </DetailRow>
            )}
            {saved.sourceRevision && (
              <DetailRow
                label="Provider revision"
                help="The exact revision in the reviewed request."
              >
                {saved.sourceRevision}
              </DetailRow>
            )}
            <DetailRow
              label="Behavior fingerprint"
              help="The fingerprint included in this request."
            >
              <CopyValue
                value={String(
                  saved.candidate.behaviorFingerprint ?? saved.candidate.replacementDigest,
                )}
                label="provider fingerprint"
              />
            </DetailRow>
            <DetailRow label="Reason" help="The reason included in the reviewed request.">
              <span className="whitespace-pre-wrap break-words">
                {String(saved.candidate.reason)}
              </span>
            </DetailRow>
          </dl>
          {saved.phase === 'PREPARED' && (
            <div className="mt-5">
              <div className="max-w-[650px]">
                <SearchCombobox
                  label="Independent checker"
                  placeholder="Search active users"
                  value={checker}
                  items={(checkers.data?.items ?? [])
                    .filter(({ effect }) => effect.principalId !== actor.principalId)
                    .map(({ effect }) => ({
                      value: effect.principalId,
                      label: effect.displayLabel,
                    }))}
                  loading={checkers.isFetching || input.trim() !== search}
                  onSearch={(text) => {
                    setInput(text);
                    setChecker('');
                  }}
                  onSelect={setChecker}
                />
                {checkers.isError && (
                  <Text role="alert" className="text-sm text-[var(--ui-warning)]">
                    Checker catalogue unavailable.
                  </Text>
                )}
              </div>
              <Flex className="mt-4 justify-end gap-2">
                <Button
                  variant="outline"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  onClick={() => void archive()}
                >
                  Retain and start over
                </Button>
                <Button
                  className="primary"
                  disabled={
                    maker.busy ||
                    !maker.own ||
                    maker.lease.state !== 'held' ||
                    !z.uuidv7().safeParse(checker).success ||
                    checker === actor.principalId
                  }
                  onClick={() => void maker.request(checker)}
                >
                  Request approval
                </Button>
              </Flex>
            </div>
          )}
          {saved.phase === 'REQUESTING' && (
            <>
              <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
                The approval response was not confirmed. Check the saved request with its owner.
              </Text>
              <Flex className="mt-4 flex-wrap justify-end gap-2">
                <Button
                  variant="outline"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  onClick={() => void maker.check()}
                >
                  Check original
                </Button>
                {maker.approvalRecovery?.canContinue && (
                  <Button
                    variant="outline"
                    disabled={maker.busy}
                    onClick={() => void maker.check(true)}
                  >
                    Continue original request
                  </Button>
                )}
                {maker.approvalRecovery?.state === 'EXPIRED_UNUSED' && (
                  <Button variant="outline" disabled={maker.busy} onClick={() => void archive()}>
                    Archive expired request
                  </Button>
                )}
              </Flex>
            </>
          )}
          {saved.approvalId && (
            <Link
              href={`/providers/reviews/${saved.approvalId}`}
              className="mt-4 inline-flex items-center gap-1 text-sm text-[var(--ui-link)]"
            >
              Open exact approval <ArrowRight size={15} />
            </Link>
          )}
          {saved.phase === 'APPROVAL' && (
            <>
              {approval.isLoading ? (
                <DetailsSkeleton labels={['Approval', 'Candidate']} status="Checking approval…" />
              ) : approval.isError ? (
                <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
                  Approval owner unavailable. Check the original again.
                </Text>
              ) : (
                approval.data && (
                  <dl className="mt-4 max-w-[1000px]">
                    <DetailRow label="Approval" help="The approval owner's state.">
                      <StatusBadge label={approval.data.approval.state} />
                    </DetailRow>
                    <DetailRow label="Candidate" help="The candidate owner's state.">
                      <StatusBadge label={approval.data.candidate.state} />
                    </DetailRow>
                  </dl>
                )
              )}
              {approval.data?.approval.state === 'APPROVED' &&
                (!approval.data.reviewToken ||
                  !approval.data.candidate.attemptId ||
                  !approval.data.candidate.businessIdempotencyKey) && (
                  <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
                    A current owner-bound execution review is unavailable. The original remains
                    saved.
                  </Text>
                )}
              <Flex className="mt-4 justify-end gap-2">
                <Button
                  variant="outline"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  onClick={() => {
                    void maker.check();
                    void approval.refetch();
                  }}
                >
                  Check original
                </Button>
                <Button
                  className="primary"
                  disabled={
                    verificationBlocked ||
                    maker.busy ||
                    !maker.own ||
                    maker.lease.state !== 'held' ||
                    approval.isError ||
                    approval.data?.approval.state !== 'APPROVED' ||
                    approval.data?.candidate.state !== 'APPROVED' ||
                    !approval.data?.reviewToken ||
                    !approval.data?.candidate.attemptId ||
                    !approval.data?.candidate.businessIdempotencyKey
                  }
                  onClick={() => void maker.execute()}
                >
                  Authenticate and submit
                </Button>
                {approval.data?.candidate.canRequestResume &&
                  approval.data.candidate.providerExecutionOutcome === 'NO_EFFECT' && (
                    <Button
                      disabled={maker.busy || maker.lease.state !== 'held'}
                      onClick={() => void maker.resume()}
                    >
                      Request fresh approval
                    </Button>
                  )}
              </Flex>
            </>
          )}
          {saved.phase === 'EXECUTING' && (
            <>
              <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
                The original operation may still be running. Check it before another attempt.
              </Text>
              <Flex className="mt-4 justify-end gap-2">
                <Button
                  variant="outline"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  onClick={() => {
                    void maker.check();
                    void approval.refetch();
                  }}
                >
                  Check original
                </Button>
                {saved.kind === 'provider-profile' &&
                  maker.own &&
                  approval.data?.approval.state === 'APPROVED' &&
                  approval.data.candidate.state === 'APPROVED' &&
                  approval.data.candidate.approvalUsable === true &&
                  approval.data.candidate.makerSessionMatches === true &&
                  approval.data.candidate.attemptId === saved.executionAttemptId &&
                  approval.data.candidate.businessIdempotencyKey === saved.executionBusinessKey &&
                  !approval.data.operation && (
                    <Button
                      disabled={verificationBlocked || maker.busy || maker.lease.state !== 'held'}
                      onClick={() => void maker.execute()}
                    >
                      Retry original registration
                    </Button>
                  )}
                {approval.data?.candidate.providerExecutionOutcome === 'NO_EFFECT' &&
                  approval.data.candidate.approvalUsable === true &&
                  maker.own && (
                    <Button
                      disabled={maker.busy || maker.lease.state !== 'held'}
                      onClick={() => void maker.continueOriginal()}
                    >
                      Continue original
                    </Button>
                  )}
                {approval.data?.candidate.canRequestResume &&
                  approval.data.candidate.providerExecutionOutcome === 'NO_EFFECT' && (
                    <Button
                      disabled={maker.busy || maker.lease.state !== 'held'}
                      onClick={() => void maker.resume()}
                    >
                      Request fresh approval
                    </Button>
                  )}
              </Flex>
            </>
          )}
          {saved.phase === 'RESUMING' && (
            <Flex className="mt-4 justify-end">
              <Button
                variant="outline"
                disabled={maker.busy || maker.lease.state !== 'held'}
                onClick={() => void maker.check()}
              >
                Check original continuation
              </Button>
            </Flex>
          )}
          {['COMPLETE', 'CLOSED'].includes(saved.phase) && (
            <Flex className="mt-4 justify-end">
              <Button
                variant="outline"
                disabled={maker.busy || maker.lease.state !== 'held'}
                onClick={() => void archive()}
              >
                Retain and finish
              </Button>
            </Flex>
          )}
        </section>
      )}
    </Box>
  );
}
