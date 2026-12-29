'use client';
import { Box, Button, Checkbox, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import {
  credentialInventory,
  credentialState,
  savedCredentialReview,
} from '../lib/workbench-shared/lib/credential-workflow';
import { enrollmentReadbackSchema } from '../lib/workbench-shared/lib/authenticator-enrollment';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { useCredentialReplacementLease } from '../lib/use-workflow-lease';
import {
  credentialReplacementKey,
  readCredentialReplacement,
  saveCredentialReplacement,
  type CredentialReplacementRecord,
} from '../lib/credential-replacement-custody';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { SearchCombobox } from './search-combobox';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';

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
function base64url(value: ArrayBuffer) {
  let binary = '';
  for (const byte of new Uint8Array(value)) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
async function post(body: unknown, signal: AbortSignal) {
  const response = await fetch('/api/v1/ui/credential-workbench', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    cache: 'no-store',
    signal,
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Owner response unavailable');
  return response.json();
}
export function CredentialReplacement({ credentialId }: { credentialId?: string }) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  if (!parsed.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh your session to manage authenticators.</p>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${credentialId ?? ''}`}
      actor={parsed.data}
      credentialId={credentialId}
    />
  );
}
function Scoped({ actor, credentialId }: { actor: SimulationActor; credentialId?: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useCredentialReplacementLease();
  const [selected, setSelected] = useState(credentialId ?? ''),
    [checker, setChecker] = useState(''),
    [search, setSearch] = useState(''),
    [debounced, setDebounced] = useState(''),
    [reason, setReason] = useState('');
  const [hardware, setHardware] = useState(false),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [revision, setRevision] = useState(0);
  const active = useRef(true),
    controller = useRef<AbortController | undefined>(undefined),
    running = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const state = useQuery({
    queryKey: ['credential-replacement-owner', ...Object.values(actor), 'maker'],
    enabled: lease.state === 'held',
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch('/api/v1/ui/credential-workbench?lane=maker', {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Authenticators unavailable');
      const value = credentialState.parse(await response.json());
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.inventory.principalId !== actor.principalId ||
        value.inventory.participantId !== actor.participantId
      )
        throw Error('Workspace changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const checkers = useQuery({
    queryKey: ['credential-checkers', ...Object.values(actor), debounced],
    enabled: lease.state === 'held',
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search: debounced,
        state: 'ACTIVE',
        kind: 'USER',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Checkers unavailable');
      const value = checkerPage.parse(await response.json());
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.authorizedEmpty !== (value.items.length === 0) ||
        value.items.some(
          (x) =>
            x.effect.participantId !== actor.participantId ||
            x.effect.state !== 'ACTIVE' ||
            x.effect.kind !== 'USER',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const saved =
    lease.state === 'held' ? readCredentialReplacement(actor) : { state: 'empty' as const };
  const record = saved.state === 'saved' ? saved.value : undefined;
  const selectedChecker = checkers.data?.items.find((item) => item.effect.principalId === checker);
  const checkerItems = (checkers.data?.items ?? [])
    .filter((item) => item.effect.principalId !== actor.principalId)
    .map((item) => ({ value: item.effect.principalId, label: item.effect.displayLabel }));
  async function exactEnrollment(id: string, signal: AbortSignal) {
    const response = await fetch(
      `/api/v1/ui/webauthn/enrollment?${new URLSearchParams({ enrollmentId: id })}`,
      { cache: 'no-store', signal },
    );
    if (!response.ok) throw Error('Enrollment unavailable');
    const value = enrollmentReadbackSchema.parse(await response.json());
    if (
      value.enrollmentId !== id ||
      value.principalId !== actor.principalId ||
      value.participantId !== actor.participantId
    )
      throw Error('Enrollment changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    return value;
  }
  async function findActiveCredential(id: string, signal: AbortSignal) {
    let cursor: string | undefined;
    const seen = new Set<string>();
    do {
      const params = new URLSearchParams({
        read: 'inventory',
        ...(cursor ? { credentialCursor: cursor } : {}),
      });
      const response = await fetch(`/api/v1/ui/credential-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Authenticator inventory unavailable');
      const value = z
        .object({ actor: simulationActor, inventory: credentialInventory })
        .parse(await response.json());
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.inventory.principalId !== actor.principalId ||
        value.inventory.participantId !== actor.participantId
      )
        throw Error('Authenticator scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      const match = value.inventory.items.find((item) => item.credentialId === id);
      if (match) return match.active;
      cursor = value.inventory.nextCursor ?? undefined;
      if (cursor && (seen.has(cursor) || seen.size >= 100))
        throw Error('Authenticator inventory incomplete');
      if (cursor) seen.add(cursor);
    } while (cursor);
    return false;
  }
  function save(value: CredentialReplacementRecord, expected: string | null) {
    if (!lease.isHeld()) throw Error('Coordination lost');
    const raw = saveCredentialReplacement(actor, value, expected);
    setRevision((v) => v + 1);
    return raw;
  }
  function archiveCompleted(id: string, raw: string) {
    if (!lease.isHeld() || localStorage.getItem(credentialReplacementKey) !== raw)
      throw Error('Original changed');
    const archiveKey = `openpc:credential-replacement-completed:v1:${id}`;
    const existing = localStorage.getItem(archiveKey);
    if (existing !== null && existing !== raw) throw Error('Existing history differs');
    if (existing === null) localStorage.setItem(archiveKey, raw);
    if (localStorage.getItem(archiveKey) !== raw) throw Error('History unavailable');
    if (localStorage.getItem(credentialReplacementKey) !== raw) throw Error('Original changed');
    localStorage.removeItem(credentialReplacementKey);
    setRevision((v) => v + 1);
  }
  async function confirmApproval(original: CredentialReplacementRecord, signal: AbortSignal) {
    if (!original.review?.approvalRequestId || !original.enrollmentId)
      throw Error('Approval unavailable');
    let cursor: string | undefined;
    const seen = new Set<string>();
    let match: z.infer<typeof credentialState>['approvals'][number] | undefined;
    do {
      const params = new URLSearchParams({ lane: 'maker', ...(cursor ? { cursor } : {}) });
      const response = await fetch(`/api/v1/ui/credential-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Approval unavailable');
      const page = credentialState.parse(await response.json());
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.inventory.principalId !== actor.principalId ||
        page.inventory.participantId !== actor.participantId
      )
        throw Error('Approval scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      match = page.approvals.find(
        (item) =>
          item.approvalRequestId === `urn:openpc:resource:${original.review!.approvalRequestId}`,
      );
      if (match) break;
      cursor = page.nextCursor ?? undefined;
      if (cursor && (seen.has(cursor) || seen.size >= 100))
        throw Error('Approval catalogue incomplete');
      if (cursor) seen.add(cursor);
    } while (cursor);
    if (
      !match ||
      match.state !== 'APPROVED' ||
      match.candidateDigest !== original.review.review.candidateDigest ||
      match.makerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      match.checkerSubjectRef !==
        `urn:openpc:resource:${original.review.review.checkerPrincipalId}` ||
      match.proposal.candidateDigest !== original.review.review.candidateDigest ||
      match.proposal.expectedRevision !== original.review.review.expectedRevision ||
      match.proposal.approval?.approvalRequestId !== original.review.approvalRequestId ||
      match.proposal.candidate.enrollmentId !== original.enrollmentId ||
      match.proposal.candidate.replacedCredentialId !== original.credentialId ||
      match.proposal.approval?.reason !== original.review.review.reason ||
      Date.parse(match.proposal.expiresAt) <= Date.now()
    )
      throw Error('Approval not current');
  }
  async function confirmChecker(id: string) {
    const latest = await checkers.refetch();
    if (
      latest.isError ||
      !latest.data?.items.some(
        (item) => item.effect.principalId === id && item.effect.principalId !== actor.principalId,
      )
    )
      throw Error('Checker unavailable');
  }
  async function prepare() {
    if (running.current || !lease.isHeld() || saved.state !== 'empty') return;
    if (
      !z.uuid().safeParse(selected).success ||
      !selectedChecker ||
      checker === actor.principalId ||
      reason.trim().length < 10
    ) {
      setStatus(
        'Choose an active authenticator and independent checker, and enter a reason of at least 10 characters.',
      );
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let raw: string | null = null;
    let dispatched = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (!(await findActiveCredential(selected, run.signal)))
        throw Error('Authenticator unavailable');
      await confirmChecker(checker);
      if (!lease.isHeld() || readCredentialReplacement(actor).state !== 'empty')
        throw Error('Original changed');
      const original: CredentialReplacementRecord = {
        actor,
        credentialId: selected,
        pending: 'OPTIONS',
      };
      raw = save(original, null);
      dispatched = true;
      const options = z
        .object({
          enrollmentId: z.uuid(),
          replacedCredentialId: z.uuid(),
          publicKey: z.record(z.string(), z.unknown()),
        })
        .parse(
          await post(
            {
              command: 'OPTIONS',
              replacedCredentialId: selected,
              hardwareAttestation: hardware,
              expectedSessionId: actor.sessionId,
            },
            run.signal,
          ),
        );
      if (options.replacedCredentialId !== selected || !lease.isHeld())
        throw Error('Authenticator changed');
      raw = save({ ...original, enrollmentId: options.enrollmentId, pending: 'PREPARE' }, raw);
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(
        options.publicKey as unknown as PublicKeyCredentialCreationOptionsJSON,
      );
      const registered = await navigator.credentials.create({ publicKey, signal: run.signal });
      if (
        !(registered instanceof PublicKeyCredential) ||
        !(registered.response instanceof AuthenticatorAttestationResponse) ||
        !active.current ||
        !lease.isHeld()
      )
        throw Error('Registration unavailable');
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      await confirmChecker(checker);
      const enrollment = await exactEnrollment(options.enrollmentId, run.signal);
      if (enrollment.state !== 'PENDING' || Date.parse(enrollment.expiresAt) <= Date.now())
        throw Error('Enrollment expired');
      if (localStorage.getItem(credentialReplacementKey) !== raw) throw Error('Original changed');
      const attestation = {
        id: registered.id,
        rawId: base64url(registered.rawId),
        type: 'public-key',
        response: {
          attestationObject: base64url(registered.response.attestationObject),
          clientDataJSON: base64url(registered.response.clientDataJSON),
          transports: registered.response.getTransports(),
        },
        clientExtensionResults: registered.getClientExtensionResults(),
        authenticatorAttachment: registered.authenticatorAttachment,
      };
      const review = savedCredentialReview.parse(
        await post(
          {
            command: 'PREPARE',
            enrollmentId: options.enrollmentId,
            response: attestation,
            reason: reason.trim(),
            checkerPrincipalId: checker,
            expectedSessionId: actor.sessionId,
          },
          run.signal,
        ),
      );
      if (
        review.review.enrollmentId !== options.enrollmentId ||
        review.review.replacedCredentialId !== selected ||
        review.review.checkerPrincipalId !== checker ||
        review.review.reason !== reason.trim() ||
        review.review.stepUp.actionIntentId !== onboardingActions.updateParticipant ||
        review.review.stepUp.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
        review.review.stepUp.resourceId !== selected ||
        review.review.stepUp.resourceDigest !== review.review.candidateDigest
      )
        throw Error('Prepared review changed');
      save(
        {
          actor,
          credentialId: selected,
          enrollmentId: options.enrollmentId,
          review,
          originalReviewToken: review.reviewToken,
        },
        raw,
      );
      setStatus('Replacement prepared. Request independent approval before it expires.');
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original registration may have continued. It remains saved; check its owner record before considering another attempt.'
            : 'Registration could not be prepared. No request was sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function submit() {
    if (
      running.current ||
      !lease.isHeld() ||
      saved.state !== 'saved' ||
      !record?.review ||
      record.pending ||
      record.review.approvalRequestId
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let raw = saved.raw;
    let dispatched = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      if (Date.parse(record.review.review.expiresAt) <= Date.now()) throw Error('Review expired');
      const enrollment = await exactEnrollment(record.review.review.enrollmentId, run.signal);
      if (enrollment.state !== 'PENDING' || Date.parse(enrollment.expiresAt) <= Date.now())
        throw Error('Enrollment expired');
      raw = save({ ...record, pending: 'SUBMIT' }, raw);
      dispatched = true;
      const result = z
        .object({
          reviewToken: savedCredentialReview.shape.reviewToken,
          review: savedCredentialReview.shape.review,
          approval: z.object({ approvalRequestId: z.string() }),
        })
        .parse(
          await post({ command: 'SUBMIT', reviewToken: record.review.reviewToken }, run.signal),
        );
      const id = result.approval.approvalRequestId.slice(-36);
      if (
        !z.uuid().safeParse(id).success ||
        JSON.stringify(result.review) !== JSON.stringify(record.review.review)
      )
        throw Error('Approval changed');
      save(
        {
          ...record,
          review: { reviewToken: result.reviewToken, review: result.review, approvalRequestId: id },
        },
        raw,
      );
      setStatus('Approval requested. The independent checker must decide before you commit.');
      await state.refetch();
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original approval request may have continued. It remains saved; reconcile it before another attempt.'
            : 'The approval request could not be sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function commit() {
    if (
      running.current ||
      !lease.isHeld() ||
      saved.state !== 'saved' ||
      !record?.review?.approvalRequestId ||
      record.pending ||
      !record.enrollmentId
    )
      return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let raw = saved.raw;
    let dispatched = false;
    try {
      const before = await exactEnrollment(record.enrollmentId, run.signal);
      if (before.state === 'COMPLETED') {
        setStatus(
          'The owner already records this replacement as completed. Check the result before clearing saved work.',
        );
        return;
      }
      if (before.state !== 'PENDING' || Date.parse(record.review.review.expiresAt) <= Date.now())
        throw Error('Registration expired');
      await confirmApproval(record, run.signal);
      const step = record.review.review.stepUp;
      if (
        step.actionIntentId !== onboardingActions.updateParticipant ||
        step.actionIntentDigest !== onboardingActionDigests.updateParticipant ||
        step.resourceId !== record.credentialId ||
        step.resourceDigest !== record.review.review.candidateDigest
      )
        throw Error('Verification changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: record.review.approvalRequestId,
        candidateDigest: record.review.review.candidateDigest,
        step,
        signal: run.signal,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          !run.signal.aborted &&
          localStorage.getItem(credentialReplacementKey) === raw,
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', run.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      await confirmApproval(record, run.signal);
      raw = save({ ...record, pending: 'COMMIT' }, raw);
      dispatched = true;
      await post(
        {
          command: 'COMMIT',
          reviewToken: record.review.reviewToken,
          approvalRequestId: record.review.approvalRequestId,
        },
        run.signal,
      );
      const after = await exactEnrollment(record.enrollmentId, run.signal);
      if (
        after.state !== 'COMPLETED' ||
        !after.credential?.active ||
        localStorage.getItem(credentialReplacementKey) !== raw
      )
        throw Error('Completion unconfirmed');
      archiveCompleted(record.enrollmentId, raw);
      setStatus(
        'Replacement completed and confirmed by Identity. The previous authenticator has been replaced.',
      );
      await state.refetch();
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original commit may have continued. Check the same enrollment before considering another attempt.'
            : 'The replacement could not be committed. No commit was sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function checkOriginal() {
    if (!record?.enrollmentId || running.current || !lease.isHeld()) return;
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    try {
      const value = await exactEnrollment(record.enrollmentId, run.signal);
      if (value.state === 'COMPLETED' && value.credential?.active && saved.state === 'saved') {
        archiveCompleted(record.enrollmentId, saved.raw);
        setStatus(
          'Identity confirmed the completed replacement. The original has been retained in history.',
        );
        await state.refetch();
      } else {
        setStatus(
          `Identity records the original enrollment as ${value.state}. A pending enrollment does not prove that a prior operation failed.`,
        );
      }
    } catch {
      setStatus('The original enrollment could not be read. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  return (
    <Box className="max-w-[1100px]" key={revision}>
      <BackLink href="/authenticators">Authenticators</BackLink>
      <h1>Replace authenticator</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Register a replacement, request an independent approval, then verify and commit it. Your
        existing authenticator remains active until the owner confirms replacement.
      </Text>
      {lease.state !== 'held' ? (
        <Box className="state mt-5">
          <h2>Replacement unavailable</h2>
          <p>Close another replacement tab or use a browser that supports coordination.</p>
        </Box>
      ) : saved.state === 'conflict' ? (
        <Box className="state mt-5">
          <h2>Saved credential work needs attention</h2>
          <p>
            Existing work belongs to another context, came from an older workspace or could not be
            read. It has not been changed.
          </p>
        </Box>
      ) : record ? (
        <Box className="mt-6">
          <h2>Saved replacement</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Authenticator" help="The authenticator to be replaced.">
              <CopyValue value={record.credentialId} label="authenticator ID" />
            </DetailRow>
            {record.enrollmentId && (
              <DetailRow label="Enrollment" help="The owner record for the original replacement.">
                <CopyValue value={record.enrollmentId} label="enrollment ID" />
              </DetailRow>
            )}
            {record.review && (
              <DetailRow
                label="Checker"
                help="The independent checker selected for this replacement."
              >
                <CopyValue value={record.review.review.checkerPrincipalId} label="checker ID" />
              </DetailRow>
            )}
            {record.review && (
              <>
                <DetailRow
                  label="Candidate digest"
                  help="The immutable candidate prepared by the owner."
                >
                  <CopyValue
                    value={record.review.review.candidateDigest}
                    label="candidate digest"
                  />
                </DetailRow>
                <DetailRow label="Reason" help="The reason submitted for independent review.">
                  {record.review.review.reason}
                </DetailRow>
                <DetailRow label="Expires" help="The owner-recorded enrollment expiry.">
                  {new Date(record.review.review.expiresAt).toLocaleString()}
                </DetailRow>
              </>
            )}
            {record.review?.approvalRequestId && (
              <DetailRow label="Approval" help="The approval request for this replacement.">
                <CopyValue value={record.review.approvalRequestId} label="approval ID" />
              </DetailRow>
            )}
          </dl>
          {record.pending && (
            <Text className="mt-4 text-sm text-[var(--ui-warning)]">
              The original {record.pending.toLowerCase()} outcome is unresolved. Do not submit it
              again without owner reconciliation.
            </Text>
          )}
          <Flex className="mt-5 flex-wrap justify-end gap-2">
            {record.enrollmentId && (
              <Button
                className="secondary cursor-pointer"
                disabled={busy}
                onClick={() => void checkOriginal()}
              >
                Check original enrollment
              </Button>
            )}
            {record.review && !record.review.approvalRequestId && !record.pending && (
              <Button
                className="primary cursor-pointer"
                disabled={busy}
                onClick={() => void submit()}
              >
                Request approval
              </Button>
            )}
            {record.review?.approvalRequestId && !record.pending && (
              <Button
                className="primary cursor-pointer"
                disabled={busy || verificationBlocked}
                onClick={() => void commit()}
              >
                Verify and commit
              </Button>
            )}
          </Flex>
        </Box>
      ) : (
        <>
          <div className="mt-6 grid gap-x-4 md:grid-cols-2">
            <FloatingInput
              label="Authenticator ID"
              required
              value={selected}
              onChange={(e) => setSelected(e.target.value)}
            />
            <SearchCombobox
              label="Independent checker"
              placeholder="Search users"
              value={checker}
              items={checkerItems}
              loading={checkers.isFetching}
              onSearch={setSearch}
              onSelect={setChecker}
            />
            <div className="md:col-span-2">
              <FloatingTextarea
                label="Reason"
                required
                rows={3}
                maxLength={1024}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
          </div>
          <Checkbox.Root
            colorPalette="blue"
            checked={hardware}
            onCheckedChange={({ checked }) => setHardware(checked === true)}
          >
            <Checkbox.HiddenInput />
            <Checkbox.Control className="border-[var(--ui-border)]">
              <Checkbox.Indicator />
            </Checkbox.Control>
            <Checkbox.Label className="ml-2 cursor-pointer text-sm">
              Require hardware attestation
            </Checkbox.Label>
          </Checkbox.Root>
          {(state.isError || checkers.isError) && (
            <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
              Authenticators or checkers are unavailable in this workspace.
            </Text>
          )}
          <Flex className="mt-5 justify-end">
            <Button
              className="primary cursor-pointer"
              disabled={busy || !state.data || !checkers.data}
              onClick={() => void prepare()}
            >
              Register replacement
            </Button>
          </Flex>
        </>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {status && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
    </Box>
  );
}
