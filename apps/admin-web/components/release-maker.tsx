'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { approval, release, activation } from '../lib/lifecycle';
import {
  readSavedRelease,
  archiveSavedRelease,
  lifecyclePending,
  lifecyclePendingKey,
  releaseCommand,
  releasePending,
  releasePendingKey,
  releaseReview,
  saveRelease,
  type ReleasePending,
  type SavedRelease,
} from '../lib/release-maker';
import { usePolicyReleaseLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { SearchCombobox } from './search-combobox';
import { StatusBadge } from './status-badge';
import { activationGovernanceOriginalPresent } from '../lib/activation-governance';
import { administrationReservationPresent } from '../lib/administration-reservation-custody';
import { occurrenceStagePresent } from '../lib/occurrence-stage-custody';
import { FloatingTextarea } from './floating-field';
const id = z.uuidv7(),
  digest = z.string().regex(/^sha256:[0-9a-f]{64}$/),
  version = z.object({
    policyVersionId: z.string(),
    semanticVersion: z.string().optional(),
    normalizedPolicyDigest: digest,
    dependencyClosureDigest: digest,
  });
const checkerPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuid(),
          participantId: z.uuid(),
          displayLabel: z.string(),
          state: z.string(),
          kind: z.string(),
        }),
      }),
    )
    .max(10),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
});
const snapshot = z.object({
  actor: simulationActor,
  approval: approval.optional(),
  release: release.optional(),
  occurrence: activation.optional(),
});
export function ReleaseMaker() {
  const session = useSession(),
    params = useSearchParams(),
    selected = params.get('version'),
    parsed = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Policy version']} status="Loading workspace…" />;
  if (session.isError)
    return (
      <Box className="state">
        <h2>Workspace unavailable</h2>
        <p>The authenticated context could not be read.</p>
        <Button onClick={() => void session.refetch()}>Try again</Button>
      </Box>
    );
  if (!parsed.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace before preparing a policy release.</p>
      </Box>
    );
  if (!selected || !id.safeParse(selected).success)
    return (
      <Box className="state">
        <h2>Policy version required</h2>
        <p>Open an immutable policy version to prepare its release.</p>
        <Link className="secondary" href="/policies/versions">
          Policy versions
        </Link>
      </Box>
    );
  return (
    <ReleaseMakerScoped
      key={actorKey(session.data).join(':') + selected}
      actor={parsed.data}
      versionId={selected}
    />
  );
}
function ReleaseMakerScoped({ actor, versionId }: { actor: SimulationActor; versionId: string }) {
  const lease = usePolicyReleaseLease(),
    scope = [
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ];
  const [checker, setChecker] = useState(''),
    [input, setInput] = useState(''),
    [search, setSearch] = useState(''),
    [reason, setReason] = useState(''),
    [saved, setSaved] = useState<SavedRelease>(),
    [pending, setPending] = useState<ReleasePending>(),
    [loaded, setLoaded] = useState(false),
    [conflict, setConflict] = useState(false),
    [otherOriginal, setOtherOriginal] = useState<z.infer<typeof lifecyclePending>>(),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState('');
  const active = useRef(true),
    running = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    const t = setTimeout(() => setSearch(input), 250);
    return () => clearTimeout(t);
  }, [input]);
  const selectedVersion = useQuery({
    queryKey: ['release-version', ...scope, versionId],
    retry: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/policy-release-workbench?${new URLSearchParams({ policyVersionId: versionId })}`,
        { cache: 'no-store', signal },
      );
      const value = z
        .object({ version })
        .parse(response.ok ? await response.json() : undefined).version;
      if (value.policyVersionId !== `urn:openpc:policy-version:${versionId}`)
        throw Error('Version changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const checkers = useQuery({
    queryKey: ['release-checkers', ...scope, search],
    enabled: !saved?.review,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search,
        state: 'ACTIVE',
        kind: 'USER',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const page = checkerPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.authorizedEmpty !== (page.items.length === 0) ||
        page.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            x.effect.kind !== 'USER',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  const details = useQuery({
    queryKey: [
      'release-progress',
      ...scope,
      saved?.approvalId,
      saved?.releaseId,
      saved?.occurrenceId,
    ],
    enabled: !!(saved?.approvalId || saved?.releaseId || saved?.occurrenceId),
    retry: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        ...(saved?.approvalId ? { approvalId: saved.approvalId } : {}),
        ...(saved?.releaseId ? { releaseId: saved.releaseId } : {}),
        ...(saved?.occurrenceId ? { occurrenceId: saved.occurrenceId } : {}),
      });
      const response = await fetch(`/api/v1/ui/policy-release-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = snapshot.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(value.actor, actor) ||
        (saved?.approvalId
          ? value.approval?.approvalRequestId !== `urn:openpc:resource:${saved.approvalId}`
          : !!value.approval) ||
        (saved?.releaseId
          ? value.release?.releaseBundleId !== `urn:openpc:resource:${saved.releaseId}`
          : !!value.release) ||
        (saved?.occurrenceId
          ? value.occurrence?.activationOccurrenceId !== `urn:openpc:resource:${saved.occurrenceId}`
          : !!value.occurrence) ||
        (value.occurrence &&
          value.release &&
          value.occurrence.releaseBundleId !== value.release.releaseBundleId)
      )
        throw Error('Release references changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    try {
      const otherRaw = localStorage.getItem(lifecyclePendingKey(actor));
      setOtherOriginal(
        otherRaw !== null ? lifecyclePending.parse(JSON.parse(otherRaw)) : undefined,
      );
      const stored = readSavedRelease(actor),
        raw = localStorage.getItem(releasePendingKey(actor)),
        original = raw !== null ? releasePending.parse(JSON.parse(raw)) : undefined;
      if (
        stored.state === 'conflict' ||
        (original &&
          (stored.state !== 'saved' ||
            !stored.value.review ||
            original.policyVersionId !== stored.value.review.review.policyVersionId ||
            original.manifestDigest !== stored.value.review.review.manifestDigest))
      )
        throw Error('Saved release conflict');
      setSaved(stored.state === 'saved' ? stored.value : undefined);
      setPending(original);
      setConflict(false);
      setLoaded(true);
    } catch {
      setConflict(true);
      setLoaded(true);
    }
  }, [
    lease.state,
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ]);
  async function current() {
    if (!active.current || !lease.isHeld()) throw Error('Workspace changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!active.current || !lease.isHeld()) throw Error('Workspace changed');
  }
  function hold(command: ReleasePending['command'], value: SavedRelease) {
    const r = value.review?.review;
    if (!r) throw Error('Review unavailable');
    const key = releasePendingKey(actor);
    if (
      localStorage.getItem(key) !== null ||
      localStorage.getItem(lifecyclePendingKey(actor)) !== null ||
      activationGovernanceOriginalPresent() ||
      administrationReservationPresent() ||
      occurrenceStagePresent()
    )
      throw Error('Original already exists');
    const original: ReleasePending = {
      command,
      policyVersionId: r.policyVersionId,
      manifestDigest: r.manifestDigest,
      ...(command === 'CREATE_OCCURRENCE' && value.releaseId ? { releaseId: value.releaseId } : {}),
    };
    localStorage.setItem(key, JSON.stringify(original));
    setPending(original);
    return original;
  }
  function clear(original: ReleasePending) {
    const key = releasePendingKey(actor),
      raw = localStorage.getItem(key);
    if (!raw || JSON.stringify(releasePending.parse(JSON.parse(raw))) !== JSON.stringify(original))
      throw Error('Original changed');
    localStorage.removeItem(key);
    if (localStorage.getItem(key) !== null) throw Error('Original retained');
    setPending(undefined);
  }
  async function preview() {
    if (
      activationGovernanceOriginalPresent() ||
      administrationReservationPresent() ||
      occurrenceStagePresent()
    ) {
      setStatus(
        'Resolve the saved activation, staging or reservation request before preparing another release.',
      );
      return;
    }
    if (!selectedVersion.data || saved?.review || pending || running.current || !lease.isHeld())
      return;
    const why = reason.trim();
    if (
      !z.uuid().safeParse(checker).success ||
      checker === actor.principalId ||
      why.length < 10 ||
      why.length > 1024
    ) {
      setStatus('Select a distinct checker and enter a reason of at least 10 characters.');
      return;
    }
    running.current = true;
    setBusy(true);
    try {
      await current();
      if (
        activationGovernanceOriginalPresent() ||
        administrationReservationPresent() ||
        occurrenceStagePresent()
      )
        throw Error('A governed original exists');
      const fresh = await selectedVersion.refetch();
      if (
        fresh.isError ||
        !fresh.data ||
        fresh.data.normalizedPolicyDigest !== selectedVersion.data.normalizedPolicyDigest ||
        fresh.data.dependencyClosureDigest !== selectedVersion.data.dependencyClosureDigest
      )
        throw Error('Version changed');
      const result = releaseReview.parse(
        await releaseCommand({
          command: 'PREVIEW',
          policyVersionId: versionId,
          checkerPrincipalId: checker,
          manifestDigest: fresh.data.normalizedPolicyDigest,
          dependencyClosureDigest: fresh.data.dependencyClosureDigest,
          reason: why,
        }),
      );
      await current();
      const r = result.review;
      if (
        r.policyVersionId !== versionId ||
        r.checkerPrincipalId !== checker ||
        r.manifestDigest !== fresh.data.normalizedPolicyDigest ||
        r.dependencyClosureDigest !== fresh.data.dependencyClosureDigest ||
        r.reason !== why
      )
        throw Error('Review changed');
      const next = { ...(saved ?? {}), review: result };
      if (!saveRelease(actor, next, saved)) throw Error('Saved release changed');
      setSaved(next);
      setStatus('Review the exact version and checker before requesting approval.');
    } catch {
      setStatus('The release review could not be confirmed. Saved work has not been replaced.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function send(command: ReleasePending['command']) {
    if (
      activationGovernanceOriginalPresent() ||
      administrationReservationPresent() ||
      occurrenceStagePresent()
    ) {
      setStatus(
        'Resolve the saved activation, staging or reservation request before starting another release action.',
      );
      return;
    }
    if (!saved?.review || pending || running.current) return;
    running.current = true;
    setBusy(true);
    let original: ReleasePending | undefined;
    try {
      await current();
      if (command !== 'SUBMIT_APPROVAL') {
        const fresh = await details.refetch(),
          state = fresh.isError ? undefined : fresh.data,
          r = saved.review.review;
        if (
          command === 'CREATE_RELEASE' &&
          (!saved.approvalId ||
            state?.approval?.state !== 'APPROVED' ||
            state.approval.candidateDigest !== r.manifestDigest ||
            state.approval.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
            state.approval.checkerSubjectRef !== `urn:openpc:resource:${r.checkerPrincipalId}`)
        )
          throw Error('Approval unavailable');
        if (
          command === 'CREATE_OCCURRENCE' &&
          (!saved.releaseId ||
            state?.release?.state !== 'PUBLISHED' ||
            state.release.manifestDigest !== r.manifestDigest ||
            state.release.dependencyClosureDigest !== r.dependencyClosureDigest)
        )
          throw Error('Publication unavailable');
      }
      original = hold(command, saved);
      const result = await releaseCommand({
        command,
        reviewToken: saved.review.reviewToken,
        ...(command === 'CREATE_OCCURRENCE' ? { releaseId: saved.releaseId } : {}),
      });
      const reference = z
          .string()
          .regex(/^urn:openpc:resource:[0-9a-f-]{36}$/)
          .parse(result.resourceRef),
        resource = z.uuid().parse(reference.slice(-36));
      await current();
      const next = {
        ...saved,
        ...(command === 'SUBMIT_APPROVAL'
          ? { approvalId: resource }
          : command === 'CREATE_RELEASE'
            ? { releaseId: resource }
            : { occurrenceId: resource }),
      };
      if (!saveRelease(actor, next, saved)) throw Error('Saved release changed');
      clear(original);
      setSaved(next);
      setStatus(
        command === 'SUBMIT_APPROVAL'
          ? 'Approval request recorded. The independent checker must decide it.'
          : command === 'CREATE_RELEASE'
            ? 'Release request recorded. Check its owner state before publication.'
            : 'Activation occurrence request recorded. Check its owner state before activation.',
      );
    } catch {
      setStatus(
        original
          ? 'The original request may still be running. Its saved details remain unchanged; reconcile it with the owner before another request.'
          : 'The required owner state could not be confirmed. No request was sent.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  if (
    lease.state === 'checking' ||
    (lease.state === 'held' && (!loaded || selectedVersion.isLoading))
  )
    return (
      <DetailsSkeleton
        labels={['Workspace', 'Policy version', 'Saved release']}
        status="Checking release preparation…"
      />
    );
  if (lease.state !== 'held')
    return (
      <Box className="state">
        <h2>Release workflow unavailable in this tab</h2>
        <p>
          Close another new-UI release tab or check browser coordination. Older Workbench tabs do
          not share this lock.
        </p>
        <Button onClick={lease.retry}>Check again</Button>
      </Box>
    );
  if (conflict)
    return (
      <Box className="state">
        <h2>Saved release work needs attention</h2>
        <p>
          The saved release or original belongs to another context or cannot be read. It remains
          unchanged.
        </p>
      </Box>
    );
  if (otherOriginal)
    return (
      <Box className="state">
        <h2>Another lifecycle request is saved</h2>
        <p>Check the original before preparing another release.</p>
        <Link className="secondary" href={`/lifecycle/${otherOriginal.kind}/${otherOriginal.id}`}>
          Open original request
        </Link>
      </Box>
    );
  if (selectedVersion.isError || !selectedVersion.data)
    return (
      <Box className="state">
        <h2>Policy version unavailable</h2>
        <p>The immutable version could not be read for this workspace.</p>
        <Button onClick={() => void selectedVersion.refetch()}>Try again</Button>
      </Box>
    );
  if (saved?.review && saved.review.review.policyVersionId !== versionId)
    return (
      <Box className="state">
        <h2>Another release review is saved</h2>
        <p>Continue the original review before preparing a different release.</p>
        <Link
          className="secondary"
          href={`/lifecycle/prepare?version=${saved.review.review.policyVersionId}`}
        >
          Open saved release review
        </Link>
      </Box>
    );
  if (saved && !saved.review)
    return (
      <Box className="state">
        <h2>Saved release work needs attention</h2>
        <p>The existing release references do not include a review. They remain unchanged.</p>
      </Box>
    );
  const selected = selectedVersion.data,
    r = saved?.review?.review,
    p = details.isError ? undefined : details.data,
    choices = (checkers.data?.items ?? [])
      .filter((x) => x.effect.principalId !== actor.principalId)
      .map((x) => ({
        value: x.effect.principalId,
        label: x.effect.displayLabel,
      }));
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/policies/versions/${versionId}`}>Policy version</BackLink>
      <h1>Prepare policy release</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Review the immutable version, request an independent decision, then prepare publication and
        activation separately.
      </Text>
      <Box className="my-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        Approval, publication, activation and installed runtime state are separate.
      </Box>
      {!r ? (
        <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2>Release details</h2>
          <dl className="mt-4 max-w-[900px]">
            <DetailRow label="Policy version" help="The immutable version to release.">
              {selected.semanticVersion ?? 'Selected version'}
            </DetailRow>
            <DetailRow label="Policy artifact" help="The exact normalized artifact digest.">
              <CopyValue value={selected.normalizedPolicyDigest} label="policy artifact" />
            </DetailRow>
            <DetailRow label="Dependencies" help="The exact dependency closure digest.">
              <CopyValue value={selected.dependencyClosureDigest} label="dependency closure" />
            </DetailRow>
          </dl>
          <SearchCombobox
            label="Independent checker"
            placeholder="Search active users"
            items={choices}
            value={checker}
            loading={checkers.isFetching || input !== search}
            onSearch={(value) => {
              setInput(value);
              setChecker('');
            }}
            onSelect={setChecker}
          />
          {checkers.isError ? (
            <Text className="text-sm text-[var(--ui-warning)]">
              Checkers could not be read.{' '}
              <Button className="secondary" onClick={() => void checkers.refetch()}>
                Try again
              </Button>
            </Text>
          ) : (
            <Text className="text-sm text-[var(--ui-muted)]">
              Showing the first 10 matches. Search to narrow the catalogue.
            </Text>
          )}
          <FloatingTextarea
            label="Business reason"
            required
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            maxLength={1024}
          />
          <Flex className="mt-5 justify-end">
            <Button className="primary" disabled={busy} onClick={() => void preview()}>
              Review release
            </Button>
          </Flex>
        </Box>
      ) : (
        <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2>Release review and progress</h2>
          <dl className="mt-4 max-w-[900px]">
            <DetailRow label="Policy version" help="The exact immutable version in this review.">
              <CopyValue value={r.policyVersionId} label="policy version ID" />
            </DetailRow>
            <DetailRow label="Independent checker" help="The checker bound to this release review.">
              <CopyValue value={r.checkerPrincipalId} label="checker principal ID" />
            </DetailRow>
            <DetailRow label="Reason" help="The unchanged business reason.">
              {r.reason}
            </DetailRow>
            <DetailRow label="Approval" help="The owner-recorded independent review.">
              {p?.approval ? (
                <span className="inline-flex items-center gap-2">
                  <StatusBadge label={p.approval.state} />
                  <Link href={`/lifecycle/approvals/${saved?.approvalId}`}>View approval</Link>
                </span>
              ) : saved?.approvalId ? (
                'Read pending'
              ) : (
                'Not yet requested'
              )}
            </DetailRow>
            <DetailRow label="Release" help="Publication is separate from approval.">
              {p?.release ? (
                <span className="inline-flex items-center gap-2">
                  <StatusBadge label={p.release.state} />
                  <Link href={`/lifecycle/releases/${saved?.releaseId}`}>View release</Link>
                </span>
              ) : saved?.releaseId ? (
                'Read pending'
              ) : (
                'Not yet created'
              )}
            </DetailRow>
            <DetailRow
              label="Activation"
              help="An occurrence must be activated and installed separately."
            >
              {p?.occurrence ? (
                <span className="inline-flex items-center gap-2">
                  <StatusBadge label={p.occurrence.state} />
                  <Link href={`/lifecycle/activations/${saved?.occurrenceId}`}>
                    View activation
                  </Link>
                </span>
              ) : saved?.occurrenceId ? (
                'Read pending'
              ) : (
                'Not yet staged'
              )}
            </DetailRow>
          </dl>
          <details className="mt-5 text-sm text-[var(--ui-muted)]">
            <summary className="w-fit cursor-pointer underline decoration-dashed underline-offset-4">
              View technical details
            </summary>
            <dl className="mt-4 max-w-[900px]">
              <DetailRow label="Policy artifact" help="The artifact digest in the review.">
                <CopyValue value={r.manifestDigest} label="policy artifact" />
              </DetailRow>
              <DetailRow label="Dependencies" help="The closure digest in the review.">
                <CopyValue value={r.dependencyClosureDigest} label="dependency closure" />
              </DetailRow>
            </dl>
          </details>
          {details.isError ? (
            <Text className="mt-4 text-sm text-[var(--ui-warning)]">
              Owner state could not be read.{' '}
              <Button className="secondary" onClick={() => void details.refetch()}>
                Try again
              </Button>
            </Text>
          ) : null}
          {pending ? (
            <Text className="mt-4 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]">
              The original {pending.command.toLowerCase().replaceAll('_', ' ')} request may still be
              running. This service does not expose an exact lookup for a lost response without its
              resource reference. Keep the saved request and reconcile it with the owner before
              submitting another.
            </Text>
          ) : null}
          <Flex className="mt-5 flex-wrap justify-end gap-2">
            {saved?.approvalId || saved?.releaseId || saved?.occurrenceId ? (
              <Button
                className="secondary"
                disabled={busy || details.isFetching}
                onClick={() => void details.refetch()}
              >
                Refresh owner state
              </Button>
            ) : null}
            {!pending && saved?.occurrenceId && p?.occurrence ? (
              <Button
                className="secondary"
                disabled={busy}
                onClick={() => {
                  if (
                    !lease.isHeld() ||
                    localStorage.getItem(lifecyclePendingKey(actor)) !== null ||
                    !archiveSavedRelease(actor, saved)
                  ) {
                    setStatus('The saved release could not be preserved. It remains unchanged.');
                    return;
                  }
                  setSaved(undefined);
                  setStatus(
                    'The completed preparation was preserved. You can prepare another release.',
                  );
                }}
              >
                Finish preparation
              </Button>
            ) : null}
            {!pending && !saved?.approvalId ? (
              <Button
                className="primary"
                disabled={busy}
                onClick={() => void send('SUBMIT_APPROVAL')}
              >
                Request approval
              </Button>
            ) : !pending && saved?.approvalId && !saved.releaseId ? (
              <Button
                className="primary"
                disabled={busy || p?.approval?.state !== 'APPROVED'}
                onClick={() => void send('CREATE_RELEASE')}
              >
                Create release
              </Button>
            ) : !pending && saved?.releaseId && !saved.occurrenceId ? (
              <Button
                className="primary"
                disabled={busy || p?.release?.state !== 'PUBLISHED'}
                onClick={() => void send('CREATE_OCCURRENCE')}
              >
                Stage activation
              </Button>
            ) : null}
          </Flex>
        </Box>
      )}
      {status ? (
        <Text role="status" className="mt-4 rounded-md bg-[var(--ui-subtle)] p-4 text-sm">
          {status}
        </Text>
      ) : null}
    </Box>
  );
}
