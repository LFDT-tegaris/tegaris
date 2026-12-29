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
  moduleRegistrationDraft,
  moduleRegistrationDraftKey,
  readModuleRegistrationDraft,
  readModuleRegistrationSnapshot,
  type ModuleRegistrationDraft,
} from '../lib/module-registration';
import { useModuleRegistration } from '../lib/use-module-registration';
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
export function ModuleRegistrationMaker() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Module release']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before registering a module.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const verificationBlocked = useGovernedMakerVerification();
  const maker = useModuleRegistration(actor),
    [draft, setDraft] = useState<ModuleRegistrationDraft>({
      actor,
      name: '',
      semanticVersion: '',
      manifestDigest: '',
      reason: '',
    }),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading'),
    [checker, setChecker] = useState(''),
    [input, setInput] = useState(''),
    [search, setSearch] = useState('');
  useEffect(() => {
    try {
      const existing = readModuleRegistrationDraft();
      if (existing && !sameSimulationActor(existing.actor, actor)) {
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
  ]);
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(timer);
  }, [input]);
  function change(field: 'name' | 'semanticVersion' | 'manifestDigest' | 'reason', value: string) {
    try {
      if (!maker.lease.isHeld()) throw Error('Lease unavailable');
      const old = readModuleRegistrationDraft();
      if (old && !sameSimulationActor(old.actor, actor)) throw Error('Draft changed');
      const next = moduleRegistrationDraft.parse({ ...draft, [field]: value });
      localStorage.setItem(moduleRegistrationDraftKey, JSON.stringify(next));
      if (JSON.stringify(readModuleRegistrationDraft()) !== JSON.stringify(next))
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
      const old = readModuleRegistrationDraft();
      if (old && JSON.stringify(old) !== JSON.stringify(draft)) throw Error('Draft changed');
      localStorage.removeItem(moduleRegistrationDraftKey);
      if (readModuleRegistrationDraft() !== null) throw Error('Draft retained');
      setDraft({ actor, name: '', semanticVersion: '', manifestDigest: '', reason: '' });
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
  const checkers = useQuery({
    queryKey: [
      'module-registration-checkers',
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
      'module-registration-owner',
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
      const v = await readModuleRegistrationSnapshot(actor, original.approvalId, signal);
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
      <BackLink href="/modules">Modules</BackLink>
      <h1>Register module</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the exact release and request independent approval. Registration does not install or
        enable the module.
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
      {maker.loaded && saved === null && (
        <form
          className="mt-7"
          onSubmit={(e) => {
            e.preventDefault();
            void maker.prepare(draft);
          }}
        >
          <h2 className="text-base font-semibold">Release details</h2>
          <div className="grid gap-x-4 md:grid-cols-2">
            <FloatingInput
              label="Module name"
              required
              value={draft.name}
              disabled={blocked}
              onChange={(e) => change('name', e.target.value)}
            />
            <FloatingInput
              label="Semantic version"
              required
              value={draft.semanticVersion}
              disabled={blocked}
              onChange={(e) => change('semanticVersion', e.target.value)}
            />
          </div>
          <FloatingInput
            label="Manifest digest"
            required
            value={draft.manifestDigest}
            disabled={blocked}
            onChange={(e) => change('manifestDigest', e.target.value)}
          />
          <Text className="mb-4 text-sm text-[var(--ui-muted)]">Support profile: R1</Text>
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={draft.reason}
            disabled={blocked}
            onChange={(e) => change('reason', e.target.value)}
          />
          <Flex className="justify-end gap-2">
            {(draft.name || draft.semanticVersion || draft.manifestDigest || draft.reason) && (
              <Button variant="outline" type="button" disabled={blocked} onClick={clearDraft}>
                Clear draft
              </Button>
            )}
            <Button className="primary" type="submit" disabled={blocked}>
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
            {saved.operationId && (
              <DetailRow label="Original operation" help="The owner-confirmed terminal operation.">
                <CopyValue value={saved.operationId} label="operation ID" />
              </DetailRow>
            )}
            <DetailRow label="Module" help="The exact module name in the reviewed candidate.">
              {saved.candidate.name}
            </DetailRow>
            <DetailRow label="Version" help="The exact version in the reviewed candidate.">
              {saved.candidate.semanticVersion}
            </DetailRow>
            <DetailRow label="Support profile" help="The reviewed support profile.">
              {saved.candidate.supportProfile}
            </DetailRow>
            <DetailRow label="Manifest digest" help="The exact release manifest fingerprint.">
              <CopyValue value={saved.candidate.manifestDigest} label="manifest digest" />
            </DetailRow>
            <DetailRow label="Reason" help="The reason included in this request.">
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
