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
  readReaderAdmission,
  readReaderAdmissionDraft,
  readerAdmissionDraftKey,
  readReaderAdmissionSnapshot,
} from '../lib/reader-admission';
import { readReaderSource, useReaderAdmission } from '../lib/use-reader-admission';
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
export function ReaderAdmissionMaker({ id }: { id: string }) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Reader', 'State']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before preparing admission.</p>
      </Box>
    );
  return <Scoped key={`${actorKey(session.data).join(':')}:${id}`} actor={actor.data} id={id} />;
}
function Scoped({ actor, id }: { actor: SimulationActor; id: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const maker = useReaderAdmission(actor, id),
    [reason, setReason] = useState(''),
    [input, setInput] = useState(''),
    [search, setSearch] = useState(''),
    [checker, setChecker] = useState(''),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading');
  useEffect(() => {
    try {
      const draft = readReaderAdmissionDraft();
      if (draft && (!sameSimulationActor(draft.actor, actor) || draft.sourceId !== id)) {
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
  ]);
  function changeReason(value: string) {
    setReason(value);
    try {
      const current = readReaderAdmissionDraft();
      if (current && (!sameSimulationActor(current.actor, actor) || current.sourceId !== id))
        throw Error('Draft belongs to another workspace');
      if (!value) localStorage.removeItem(readerAdmissionDraftKey);
      else
        localStorage.setItem(
          readerAdmissionDraftKey,
          JSON.stringify({ actor, sourceId: id, reason: value }),
        );
      const stored = readReaderAdmissionDraft();
      if (
        (value &&
          (!stored ||
            stored.reason !== value ||
            !sameSimulationActor(stored.actor, actor) ||
            stored.sourceId !== id)) ||
        (!value && stored)
      )
        throw Error('Draft not retained');
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (readReaderAdmission() === null && readReaderAdmissionDraft() === null) setReason('');
    } catch {
      setDraftStatus('blocked');
    }
  }
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(timer);
  }, [input]);
  const source = useQuery({
    queryKey: [
      'reader-admission-source',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    queryFn: ({ signal }) => readReaderSource(actor, id, signal),
    refetchOnWindowFocus: false,
  });
  const checkers = useQuery({
    queryKey: [
      'reader-admission-checkers',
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
      'reader-admission-owner',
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
      const value = await readReaderAdmissionSnapshot(actor, original.approvalId, signal);
      if (
        value.candidate.candidateDigest !== original.candidateDigest ||
        value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        value.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}`
      )
        throw Error('Original changed');
      return value;
    },
  });
  const saved = maker.saved;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/facts/sources/source/${id}`}>Fact source</BackLink>
      <h1>Admit chain reader</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the current reader, request independent approval, then submit the approved admission.
      </Text>
      {source.isLoading ? (
        <DetailsSkeleton labels={['Reader', 'State', 'Revision']} status="Loading reader…" />
      ) : source.isError ? (
        <Box className="state mt-6">
          <h2>Reader unavailable</h2>
          <p>The owner could not provide this exact reader.</p>
          <Button onClick={() => void source.refetch()}>Try again</Button>
        </Box>
      ) : (
        source.data && (
          <>
            <h2 className="mt-7 mb-3 text-base font-semibold">Reader</h2>
            <dl className="m-0 max-w-[1000px]">
              <DetailRow label="State" help="The current reader owner state.">
                <StatusBadge label={source.data.state} />
              </DetailRow>
              <DetailRow label="Engine" help="The registered reader engine.">
                {source.data.engine} {source.data.engineVersion}
              </DetailRow>
              <DetailRow label="Revision" help="The revision bound to the review.">
                {source.data.revision}
              </DetailRow>
              <DetailRow label="Profile digest" help="The artifact digest bound to the review.">
                <CopyValue value={source.data.methodProfileDigest} label="reader profile digest" />
              </DetailRow>
            </dl>
          </>
        )
      )}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        Admission queues qualification. Approval or submission alone does not establish reader
        qualification or contract access.
      </Text>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {maker.message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {maker.message}
        </Text>
      )}
      {maker.lease.state === 'unavailable' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate reader admission.
        </Text>
      )}
      {maker.lease.state === 'busy' && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Reader admission is open in another new-UI tab.
        </Text>
      )}
      {maker.loaded && (saved === undefined || (saved && !maker.own)) && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved reader admission needs attention in its original session and workspace.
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
          onSubmit={(event) => {
            event.preventDefault();
            void maker.prepare(reason);
          }}
        >
          <h2 className="text-base font-semibold">Prepare admission</h2>
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={reason}
            disabled={draftStatus !== 'ready' || maker.lease.state !== 'held' || maker.busy}
            onChange={(event) => changeReason(event.target.value)}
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
              className="primary cursor-pointer"
              type="submit"
              disabled={
                !source.data ||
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
            <DetailRow label="Status" help="The locally retained stage of this request.">
              {saved.phase === 'REQUESTING' ? 'Outcome unconfirmed' : saved.phase}
            </DetailRow>
            {saved.closure && (
              <DetailRow
                label="Owner status"
                help="The terminal approval and candidate states read from the owner."
              >
                {saved.closure.approvalState} / {saved.closure.candidateState}
              </DetailRow>
            )}
            {saved.completion && (
              <>
                <DetailRow
                  label="Original operation"
                  help="The terminal operation confirmed by its owner."
                >
                  <CopyValue value={saved.completion.operationId} label="operation ID" />
                </DetailRow>
                <DetailRow
                  label="Operation result"
                  help="The terminal operation state and truth state."
                >
                  {saved.completion.state} / {saved.completion.truthState}
                </DetailRow>
                <DetailRow
                  label="Reader readback"
                  help="The reader state and revision read when the original was reconciled."
                >
                  {saved.completion.readerState} / revision {saved.completion.readerRevision}
                </DetailRow>
              </>
            )}
            <DetailRow label="Reader revision" help="The exact revision in the reviewed request.">
              {saved.candidate.expectedRevision}
            </DetailRow>
            <DetailRow
              label="Profile digest"
              help="The exact artifact digest in the reviewed request."
            >
              <CopyValue value={saved.candidate.inputDigest} label="reader profile digest" />
            </DetailRow>
            <DetailRow label="Reason" help="The reason included in the reviewed request.">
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
                  className="primary cursor-pointer"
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
              href={`/facts/admissions/${saved.approvalId}`}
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
                    <DetailRow label="Approval" help="The approval owner's recorded state.">
                      <StatusBadge label={approval.data.approval.state} />
                    </DetailRow>
                    <DetailRow label="Candidate" help="The candidate owner's recorded state.">
                      <StatusBadge label={approval.data.candidate.state} />
                    </DetailRow>
                  </dl>
                )
              )}
              {approval.data?.approval.state === 'APPROVED' &&
                approval.data?.candidate.state === 'APPROVED' &&
                (!approval.data.reviewToken ||
                  !approval.data.candidate.attemptId ||
                  !approval.data.candidate.businessIdempotencyKey) && (
                  <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
                    A current owner-bound execution review is unavailable. The original remains
                    saved; check it again before submission.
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
                  className="primary cursor-pointer"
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
          {(saved.phase === 'COMPLETE' || saved.phase === 'CLOSED') && (
            <Flex className="mt-4 justify-end">
              <Button
                variant="outline"
                disabled={maker.busy || maker.lease.state !== 'held'}
                onClick={() => void archive()}
              >
                Retain original and finish
              </Button>
            </Flex>
          )}
        </section>
      )}
    </Box>
  );
}
