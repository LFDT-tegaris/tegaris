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
import { moduleLifecycleDraftKey, readModuleLifecycleDraft } from '../lib/module-lifecycle-custody';
import {
  readModuleLifecycleSnapshot,
  type ModuleLifecycleKind,
} from '../lib/module-lifecycle-review';
import { readModuleLifecycleSource, useModuleLifecycle } from '../lib/use-module-lifecycle';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingTextarea } from './floating-field';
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
export function ModuleLifecycleMaker({
  id,
  kind,
  approvalId,
}: {
  id: string;
  kind: ModuleLifecycleKind;
  approvalId?: string;
}) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Module', 'State']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before preparing a module request.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${id}:${kind}`}
      actor={actor.data}
      id={id}
      kind={kind}
      approvalId={approvalId}
    />
  );
}
function Scoped({
  actor,
  id,
  kind,
  approvalId,
}: {
  actor: SimulationActor;
  id: string;
  kind: ModuleLifecycleKind;
  approvalId?: string;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const maker = useModuleLifecycle(actor, id, kind),
    [reason, setReason] = useState(''),
    [input, setInput] = useState(''),
    [search, setSearch] = useState(''),
    [checker, setChecker] = useState(''),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading');
  useEffect(() => {
    try {
      const draft = readModuleLifecycleDraft();
      if (
        draft &&
        (!sameSimulationActor(draft.actor, actor) || draft.sourceId !== id || draft.kind !== kind)
      ) {
        setDraftStatus('blocked');
        return;
      }
      if (draft) setReason(draft.reason);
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
  function changeReason(value: string) {
    try {
      if (!maker.lease.isHeld()) throw Error('Lease unavailable');
      const old = readModuleLifecycleDraft();
      if (
        old &&
        (!sameSimulationActor(old.actor, actor) || old.sourceId !== id || old.kind !== kind)
      )
        throw Error('Draft changed');
      if (!value) localStorage.removeItem(moduleLifecycleDraftKey);
      else
        localStorage.setItem(
          moduleLifecycleDraftKey,
          JSON.stringify({ actor, sourceId: id, kind, reason: value }),
        );
      const saved = readModuleLifecycleDraft();
      if (
        value
          ? !saved ||
            !sameSimulationActor(saved.actor, actor) ||
            saved.sourceId !== id ||
            saved.kind !== kind ||
            saved.reason !== value
          : saved !== null
      )
        throw Error('Draft not retained');
      setReason(value);
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (
        localStorage.getItem('openpc:reader-admission-original:v1') === null &&
        readModuleLifecycleDraft() === null
      )
        setReason('');
    } catch {
      setDraftStatus('blocked');
    }
  }
  const source = useQuery({
    queryKey: [
      'module-lifecycle-source',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    queryFn: ({ signal }) => readModuleLifecycleSource(actor, id, signal),
    refetchOnWindowFocus: false,
  });
  const checkers = useQuery({
    queryKey: [
      'module-lifecycle-checkers',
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
      'module-lifecycle-owner',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      maker.saved?.approvalId,
    ],
    enabled: !!maker.saved?.approvalId && maker.own,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const original = maker.saved;
      if (!original?.approvalId) throw Error('Approval unavailable');
      const v = await readModuleLifecycleSnapshot(actor, original.approvalId, kind, signal);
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
    eligible =
      !!source.data &&
      (kind === 'module-install'
        ? source.data.state === 'REGISTERED'
        : ['INSTALLED', 'DISABLED'].includes(source.data.state)),
    label = kind === 'module-install' ? 'Install module' : 'Enable module';
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/modules/${id}`}>Module</BackLink>
      <h1>{label}</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the exact release, request independent approval, then submit the approved change.
      </Text>
      {source.isLoading ? (
        <DetailsSkeleton
          labels={['Module', 'Version', 'State', 'Revision']}
          status="Loading module…"
        />
      ) : source.isError ? (
        <Box className="state mt-6">
          <h2>Module unavailable</h2>
          <Button onClick={() => void source.refetch()}>Try again</Button>
        </Box>
      ) : (
        source.data && (
          <>
            <h2 className="mt-7 mb-3 text-base font-semibold">Module release</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="Module" help="The exact release in this request.">
                {source.data.name}
              </DetailRow>
              <DetailRow label="Version" help="The owner-recorded release version.">
                {source.data.semanticVersion}
              </DetailRow>
              <DetailRow label="State" help="The current module lifecycle state.">
                <StatusBadge label={source.data.state} />
              </DetailRow>
              <DetailRow label="Revision" help="The owner revision bound to the request.">
                {source.data.revision}
              </DetailRow>
              <DetailRow label="Manifest digest" help="The release manifest bound to the review.">
                <CopyValue value={source.data.manifestDigest} label="manifest digest" />
              </DetailRow>
            </dl>
          </>
        )
      )}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        {kind === 'module-install'
          ? 'Installation and activation are separate. The owner checks dependencies before installation.'
          : 'Approval and submission do not establish activation or runtime access. The owner checks required dependencies.'}
      </Text>
      {source.data && !eligible && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          {kind === 'module-install'
            ? 'A registered release is required for installation.'
            : 'An installed or disabled release is required for activation.'}
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {maker.message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {maker.message}
        </Text>
      )}
      {maker.lease.state === 'unavailable' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate this request.
        </Text>
      )}
      {maker.lease.state === 'busy' && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another governed request is open in a new-UI tab.
        </Text>
      )}
      {maker.loaded && (saved === undefined || (saved && !maker.own)) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved request needs attention in its original workspace. It remains unchanged.
        </Text>
      )}
      {draftStatus === 'blocked' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved draft could not be opened safely in this workspace. It remains unchanged.
        </Text>
      )}
      {maker.loaded && saved === null && approvalId && (
        <Box className="mt-7 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4">
          <Text className="text-sm">
            Continue the exact approved request after checking its owner record. The existing
            Workbench original remains saved.
          </Text>
          <Flex className="mt-4 justify-end">
            <Button
              className="primary"
              disabled={
                maker.busy || maker.lease.state !== 'held' || draftStatus !== 'ready' || !eligible
              }
              onClick={() => void maker.adopt(approvalId)}
            >
              Continue original approval
            </Button>
          </Flex>
        </Box>
      )}
      {maker.loaded && saved === null && !approvalId && (
        <form
          className="mt-7"
          onSubmit={(e) => {
            e.preventDefault();
            void maker.prepare(reason);
          }}
        >
          <h2 className="text-base font-semibold">Prepare request</h2>
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={reason}
            disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
            onChange={(e) => changeReason(e.target.value)}
          />
          <Flex className="justify-end gap-2">
            {reason && (
              <Button
                variant="outline"
                type="button"
                disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
                onClick={() => changeReason('')}
              >
                Clear draft
              </Button>
            )}
            <Button
              className="primary"
              type="submit"
              disabled={
                !eligible ||
                source.isError ||
                maker.busy ||
                maker.lease.state !== 'held' ||
                draftStatus !== 'ready'
              }
            >
              Review request
            </Button>
          </Flex>
        </form>
      )}
      {saved && maker.own && (
        <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
          <h2 className="text-base font-semibold">Original request</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Status" help="The locally retained stage of the request.">
              {saved.phase === 'REQUESTING' ? 'Outcome unconfirmed' : saved.phase}
            </DetailRow>
            {saved.completion && (
              <>
                <DetailRow
                  label="Original operation"
                  help="The terminal operation confirmed by its owner."
                >
                  <CopyValue value={saved.completion.operationId} label="operation ID" />
                </DetailRow>
                <DetailRow label="Operation result" help="The terminal operation and truth state.">
                  {saved.completion.state} / {saved.completion.truthState}
                </DetailRow>
                <DetailRow
                  label="Module readback"
                  help="The state and revision read when the original was reconciled."
                >
                  {saved.completion.readerState} / revision {saved.completion.readerRevision}
                </DetailRow>
              </>
            )}
            <DetailRow label="Reviewed revision" help="The exact release revision in the request.">
              {saved.candidate.expectedRevision}
            </DetailRow>
            <DetailRow label="Reason" help="The reason in the reviewed request.">
              <span className="whitespace-pre-wrap break-words">{saved.candidate.reason}</span>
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
            <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
              The original approval response was not confirmed. It remains saved; do not submit
              another request.
            </Text>
          )}
          {saved.approvalId && (
            <Link
              href={`/modules/reviews/${saved.approvalId}`}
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
              </Flex>
            </>
          )}
          {saved.phase === 'EXECUTING' && (
            <>
              <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
                The original operation may still be running. Check it before another attempt.
              </Text>
              <Flex className="mt-4 justify-end">
                <Button
                  variant="outline"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  onClick={() => void maker.check()}
                >
                  Check original
                </Button>
              </Flex>
            </>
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
