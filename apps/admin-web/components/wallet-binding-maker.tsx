'use client';
import { BackLink } from './back-link';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  sameSimulationActor,
  simulationActor,
  uuidV7,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  readWalletMakerDraft,
  readWalletMakerOriginal,
  walletBindingApprovalAvailable,
  walletMakerDraftKey,
  type WalletMakerDraft,
} from '../lib/wallet-maker-custody';
import { useWalletMaker } from '../lib/use-wallet-maker';
import { readWalletBindingSnapshot, walletCandidate } from '../lib/wallet-binding-review';
import { verifySessionActor } from '../lib/verify-session-actor';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { SearchCombobox } from './search-combobox';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';
const principalPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuidv7(),
          participantId: z.uuidv7(),
          displayLabel: z.string().min(1).max(256),
          state: z.string(),
          kind: z.string(),
        }),
      }),
    )
    .max(10),
});
export function WalletBindingMaker() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Wallet binding']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before preparing a wallet binding.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const verificationBlocked = useGovernedMakerVerification();
  const maker = useWalletMaker(actor),
    [draft, setDraft] = useState<WalletMakerDraft>(),
    [draftStatus, setDraftStatus] = useState<'loading' | 'ready' | 'blocked'>('loading'),
    [subjectInput, setSubjectInput] = useState(''),
    [subjectSearch, setSubjectSearch] = useState(''),
    [checkerInput, setCheckerInput] = useState(''),
    [checkerSearch, setCheckerSearch] = useState(''),
    [checker, setChecker] = useState(''),
    [invalid, setInvalid] = useState(false);
  useEffect(() => {
    try {
      const existing = readWalletMakerDraft();
      if (existing && !sameSimulationActor(existing.actor, actor)) {
        setDraftStatus('blocked');
        return;
      }
      setDraft(
        existing ?? {
          actor,
          walletBindingId: uuidV7(),
          subjectId: '',
          subjectLabel: '',
          chainId: '',
          walletAddress: '',
          reason: '',
        },
      );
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
    const t = setTimeout(() => setSubjectSearch(subjectInput.trim()), 250);
    return () => clearTimeout(t);
  }, [subjectInput]);
  useEffect(() => {
    const t = setTimeout(() => setCheckerSearch(checkerInput.trim()), 250);
    return () => clearTimeout(t);
  }, [checkerInput]);
  function change(patch: Partial<WalletMakerDraft>) {
    if (!draft) return;
    const next = { ...draft, ...patch };
    setDraft(next);
    setInvalid(false);
    try {
      const prior = readWalletMakerDraft();
      if (prior && !sameSimulationActor(prior.actor, actor)) throw Error('Foreign draft');
      const meaningful = !!(next.subjectId || next.chainId || next.walletAddress || next.reason);
      if (meaningful) localStorage.setItem(walletMakerDraftKey, JSON.stringify(next));
      else localStorage.removeItem(walletMakerDraftKey);
      const stored = readWalletMakerDraft();
      if (meaningful ? JSON.stringify(stored) !== JSON.stringify(next) : !!stored)
        throw Error('Draft not retained');
      setDraftStatus('ready');
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function archive() {
    await maker.archive();
    try {
      if (!readWalletMakerDraft() && !readWalletMakerOriginal())
        setDraft({
          actor,
          walletBindingId: uuidV7(),
          subjectId: '',
          subjectLabel: '',
          chainId: '',
          walletAddress: '',
          reason: '',
        });
    } catch {
      setDraftStatus('blocked');
    }
  }
  async function catalogue(search: string, kind: 'ALL' | 'USER', signal: AbortSignal) {
    const response = await fetch(
      `/api/v1/ui/principal-catalogue?${new URLSearchParams({ search, state: 'ACTIVE', kind, limit: '10' })}`,
      { cache: 'no-store', signal },
    );
    const result = principalPage.parse(response.ok ? await response.json() : undefined);
    if (
      !sameSimulationActor(result.actor, actor) ||
      result.items.some(
        ({ effect }) =>
          effect.participantId !== actor.participantId ||
          effect.state !== 'ACTIVE' ||
          (kind === 'USER' && effect.kind !== 'USER'),
      )
    )
      throw Error('Principal context changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return result;
  }
  const subjects = useQuery({
    queryKey: ['wallet-binding-subjects', ...Object.values(actor), subjectSearch],
    enabled: !!draft && maker.saved === null && subjectInput.trim() === subjectSearch,
    queryFn: ({ signal }) => catalogue(subjectSearch, 'ALL', signal),
    staleTime: 60000,
    refetchOnWindowFocus: false,
  });
  const checkers = useQuery({
    queryKey: ['wallet-binding-checkers', ...Object.values(actor), checkerSearch],
    enabled:
      walletBindingApprovalAvailable &&
      !!maker.saved &&
      maker.own &&
      maker.saved.phase === 'PREPARED' &&
      checkerInput.trim() === checkerSearch,
    queryFn: ({ signal }) => catalogue(checkerSearch, 'USER', signal),
    staleTime: 60000,
    refetchOnWindowFocus: false,
  });
  const approval = useQuery({
    queryKey: ['wallet-binding-owner', ...Object.values(actor), maker.saved?.approvalId],
    enabled: !!maker.saved?.approvalId && maker.own,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const original = maker.saved;
      if (!original?.approvalId) throw Error('Approval unavailable');
      const value = await readWalletBindingSnapshot(actor, original.approvalId, signal);
      if (
        value.candidate.candidateDigest !== original.candidateDigest ||
        value.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
        value.approval.checkerSubjectRef !== `urn:openpc:resource:${original.checkerId}`
      )
        throw Error('Original changed');
      return value;
    },
  });
  const saved = maker.saved,
    blocked = maker.busy || maker.lease.state !== 'held' || draftStatus !== 'ready';
  const subjectItems = (subjects.data?.items ?? [])
    .filter(({ effect }) => ['USER', 'WALLET', 'WORKLOAD'].includes(effect.kind))
    .map(({ effect }) => ({ value: effect.principalId, label: effect.displayLabel }));
  if (draft?.subjectId && !subjectItems.some((item) => item.value === draft.subjectId))
    subjectItems.unshift({ value: draft.subjectId, label: draft.subjectLabel || draft.subjectId });
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/readers">Simulation readers</BackLink>
      <h1>Bind a wallet</h1>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Bind a subject to a public address on one chain. Independent approval is required; a binding
        alone does not grant access.
      </Text>
      {!walletBindingApprovalAvailable && (
        <Text
          role="status"
          className="mt-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-text)]"
        >
          Wallet binding approval and submission are temporarily unavailable because the approval
          record cannot verify the request reason. You can save a draft or check an existing
          request.
        </Text>
      )}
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
      {maker.loaded && saved === null && draft && (
        <form
          className="mt-7"
          onSubmit={(event) => {
            event.preventDefault();
            const parsed = walletCandidate.safeParse({
              walletBindingId: draft.walletBindingId,
              subjectId: draft.subjectId,
              chainId: draft.chainId.trim(),
              walletAddress: draft.walletAddress.trim().toLowerCase(),
              participantId: actor.participantId,
            });
            if (!parsed.success || !draft.reason.trim()) {
              setInvalid(true);
              return;
            }
            void maker.prepare(draft);
          }}
        >
          <h2 className="mb-3 text-base font-semibold">Binding details</h2>
          <div className="grid gap-x-4 md:grid-cols-2">
            <SearchCombobox
              label="Subject"
              placeholder="Search active principals"
              value={draft.subjectId}
              items={subjectItems}
              disabled={blocked || subjects.isError}
              loading={subjects.isFetching || subjectInput.trim() !== subjectSearch}
              onSearch={(text) => {
                setSubjectInput(text);
                change({ subjectId: '', subjectLabel: '' });
              }}
              onSelect={(id) => {
                const item = subjectItems.find((v) => v.value === id);
                change({ subjectId: id, subjectLabel: item?.label ?? id });
                setSubjectInput('');
              }}
            />
            <FloatingInput
              label="Chain ID"
              required
              value={draft.chainId}
              disabled={blocked}
              onChange={(event) => change({ chainId: event.target.value })}
            />
          </div>
          {subjects.isError && (
            <Text role="alert" className="mt-2 text-sm text-[var(--ui-warning)]">
              The principal catalogue is unavailable. Retry by changing the search or reloading.
            </Text>
          )}
          <FloatingInput
            label="Public wallet address"
            required
            value={draft.walletAddress}
            disabled={blocked}
            onChange={(event) => change({ walletAddress: event.target.value })}
          />
          <Text className="text-xs text-[var(--ui-muted)]">
            Enter an EVM address. Never enter a private key.
          </Text>
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={draft.reason}
            disabled={blocked}
            onChange={(event) => change({ reason: event.target.value })}
          />
          {invalid && (
            <Text role="alert" className="mb-3 text-sm text-[var(--ui-error)]">
              Select a subject and enter a valid chain, public address and reason.
            </Text>
          )}
          <Flex className="justify-end gap-2">
            {(draft.subjectId || draft.chainId || draft.walletAddress || draft.reason) && (
              <Button
                variant="outline"
                type="button"
                disabled={blocked}
                onClick={() =>
                  change({
                    subjectId: '',
                    subjectLabel: '',
                    chainId: '',
                    walletAddress: '',
                    reason: '',
                  })
                }
              >
                Clear draft
              </Button>
            )}
            <Button
              className="primary"
              type="submit"
              disabled={blocked || !walletBindingApprovalAvailable}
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
            <DetailRow label="Subject" help="The exact Identity principal in the candidate.">
              <span className="break-all font-mono text-xs">{saved.candidate.subjectId}</span>
            </DetailRow>
            <DetailRow
              label="Wallet address"
              help="The exact public wallet address in the candidate."
            >
              <span className="break-all font-mono text-xs">{saved.candidate.walletAddress}</span>
            </DetailRow>
            <DetailRow label="Chain" help="The exact chain in the candidate.">
              {saved.candidate.chainId}
            </DetailRow>
            <DetailRow label="Reason" help="The reason supplied with the original request.">
              <span className="whitespace-pre-wrap break-words">{saved.reason}</span>
            </DetailRow>
            {saved.operationId && (
              <DetailRow label="Original operation" help="The Identity owner operation.">
                <CopyValue value={saved.operationId} label="operation ID" />
              </DetailRow>
            )}
          </dl>
          {saved.phase === 'PREPARED' && (
            <div className="mt-5">
              <div className="max-w-[650px]">
                <SearchCombobox
                  label="Independent checker"
                  placeholder="Search active users"
                  value={checker}
                  disabled={!walletBindingApprovalAvailable}
                  items={(checkers.data?.items ?? [])
                    .filter(({ effect }) => effect.principalId !== actor.principalId)
                    .map(({ effect }) => ({
                      value: effect.principalId,
                      label: effect.displayLabel,
                    }))}
                  loading={checkers.isFetching || checkerInput.trim() !== checkerSearch}
                  onSearch={(text) => {
                    setCheckerInput(text);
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
                    !walletBindingApprovalAvailable ||
                    verificationBlocked ||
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
              href={`/wallet-bindings/reviews/${saved.approvalId}`}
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
                    !walletBindingApprovalAvailable ||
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
