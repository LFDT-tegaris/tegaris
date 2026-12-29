'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  onboardingActions,
  onboardingActionDigests,
} from '../../../packages/security-kernel/src/onboarding-identifiers';
import { credentialState } from '../lib/workbench-shared/lib/credential-workflow';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useCredentialReplacementLease } from '../lib/use-workflow-lease';
import {
  credentialReplacementKey,
  readCredentialReplacement,
  saveCredentialReplacement,
  type CredentialReplacementRecord,
} from '../lib/credential-replacement-custody';
import { actorKey, useSession } from './session';
import { DetailTabs } from './detail-tabs';
import { DataTable, CursorPagination } from './data-table';
import { TableSkeleton } from './table-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
type Approval = z.infer<typeof credentialState>['approvals'][number];
async function sha(value: unknown) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return `sha256:${Array.from(new Uint8Array(digest), (x) => x.toString(16).padStart(2, '0')).join('')}`;
}
export function CredentialReviews() {
  const s = useSession();
  const parsed = simulationActor.safeParse(s.data);
  if (!parsed.success)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
      </Box>
    );
  return <Scoped key={actorKey(s.data).join(':')} actor={parsed.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useCredentialReplacementLease();
  const [cursor, setCursor] = useState<string>(),
    [history, setHistory] = useState<(string | undefined)[]>([]),
    [selected, setSelected] = useState<Approval>();
  const [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [revision, setRevision] = useState(0);
  const running = useRef(false),
    active = useRef(true),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  const query = useQuery({
    queryKey: ['credential-reviews', ...Object.values(actor), cursor],
    enabled: lease.state === 'held',
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ lane: 'checker', ...(cursor ? { cursor } : {}) });
      const response = await fetch(`/api/v1/ui/credential-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Approvals unavailable');
      const value = credentialState.parse(await response.json());
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.inventory.principalId !== actor.principalId ||
        value.inventory.participantId !== actor.participantId ||
        value.approvals.some(
          (item) => item.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}`,
        )
      )
        throw Error('Approval scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const saved =
    lease.state === 'held' ? readCredentialReplacement(actor) : { state: 'empty' as const };
  async function exact(id: string, digest: string, revision: string) {
    const fresh = await query.refetch();
    if (fresh.isError || !fresh.data) throw Error('Owner unavailable');
    const item = fresh.data.approvals.find(
      (value) => value.approvalRequestId === `urn:openpc:resource:${id}`,
    );
    if (
      !item ||
      item.candidateDigest !== digest ||
      item.proposal.candidateDigest !== digest ||
      BigInt(item.revision) < BigInt(revision)
    )
      throw Error('Original approval unavailable');
    return item;
  }
  function archive(id: string, raw: string) {
    if (!lease.isHeld() || localStorage.getItem(credentialReplacementKey) !== raw)
      throw Error('Original changed');
    const key = `openpc:credential-approval-completed:v1:${id}`;
    const old = localStorage.getItem(key);
    if (old !== null && old !== raw) throw Error('History differs');
    if (old === null) localStorage.setItem(key, raw);
    if (localStorage.getItem(key) !== raw || localStorage.getItem(credentialReplacementKey) !== raw)
      throw Error('History unavailable');
    localStorage.removeItem(credentialReplacementKey);
    setRevision((v) => v + 1);
  }
  async function checkOriginal() {
    if (
      saved.state !== 'saved' ||
      saved.value.pending !== 'APPROVE' ||
      !saved.value.approvalId ||
      !saved.value.candidateDigest ||
      !saved.value.revision ||
      !lease.isHeld() ||
      running.current
    )
      return;
    running.current = true;
    setBusy(true);
    try {
      const item = await exact(
        saved.value.approvalId,
        saved.value.candidateDigest,
        saved.value.revision,
      );
      if (
        item.state === 'APPROVED' ||
        item.state === 'REJECTED' ||
        item.state === 'EXPIRED' ||
        item.state === 'CANCELLED'
      ) {
        archive(saved.value.approvalId, saved.raw);
        setStatus(
          `The owner records the original decision as ${item.state}. Its saved original was retained in history.`,
        );
      } else
        setStatus(
          'The owner still shows the original request pending; this does not prove a prior decision failed.',
        );
    } catch {
      setStatus('The exact original approval could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function approve(item: Approval) {
    if (running.current || !lease.isHeld() || saved.state !== 'empty') return;
    const id = item.approvalRequestId.slice(-36);
    if (
      !z.uuid().safeParse(id).success ||
      item.state !== 'REQUESTED' ||
      item.makerSubjectRef === `urn:openpc:resource:${actor.principalId}` ||
      item.checkerSubjectRef !== `urn:openpc:resource:${actor.principalId}` ||
      item.proposal.candidateDigest !== item.candidateDigest ||
      Date.parse(item.proposal.expiresAt) <= Date.now()
    ) {
      setStatus('The selected approval is no longer eligible.');
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    let dispatched = false;
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const digest = await sha({
        actionIntentId: onboardingActions.approveRequest,
        approvalRequestId: item.approvalRequestId,
        candidateDigest: item.candidateDigest,
        expectedRevision: item.revision,
        decision: 'APPROVE',
      });
      if (
        item.stepUp.actionIntentId !== onboardingActions.approveRequest ||
        item.stepUp.actionIntentDigest !== onboardingActionDigests.approveRequest ||
        item.stepUp.resourceId !== id ||
        item.stepUp.resourceDigest !== digest
      )
        throw Error('Verification binding changed');
      await performGovernedMakerStepUp({
        actor,
        originalRef: id,
        candidateDigest: item.candidateDigest,
        step: item.stepUp,
        signal: run.signal,
        isCurrent: () =>
          active.current &&
          lease.isHeld() &&
          !run.signal.aborted &&
          readCredentialReplacement(actor).state === 'empty',
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', run.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const current = await exact(id, item.candidateDigest, item.revision);
      if (
        current.state !== 'REQUESTED' ||
        current.revision !== item.revision ||
        current.makerSubjectRef !== item.makerSubjectRef ||
        current.checkerSubjectRef !== item.checkerSubjectRef ||
        JSON.stringify(current.stepUp) !== JSON.stringify(item.stepUp) ||
        Date.parse(current.proposal.expiresAt) <= Date.now()
      )
        throw Error('Approval changed');
      const original: CredentialReplacementRecord = {
        actor,
        credentialId: item.proposal.candidate.replacedCredentialId,
        enrollmentId: item.proposal.candidate.enrollmentId,
        pending: 'APPROVE',
        approvalId: id,
        candidateDigest: item.candidateDigest,
        revision: item.revision,
      };
      const raw = saveCredentialReplacement(actor, original, null);
      setRevision((v) => v + 1);
      dispatched = true;
      const response = await fetch('/api/v1/ui/credential-workbench', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        signal: run.signal,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          command: 'APPROVE',
          approvalRequestId: id,
          candidateDigest: item.candidateDigest,
          expectedRevision: item.revision,
        }),
      });
      if (!response.ok) throw Error('Decision unknown');
      const confirmed = await exact(id, item.candidateDigest, item.revision);
      if (confirmed.state !== 'APPROVED') throw Error('Decision not confirmed');
      archive(id, raw);
      setSelected(undefined);
      setStatus('Approval recorded. The maker must separately commit the replacement.');
    } catch {
      if (active.current)
        setStatus(
          dispatched
            ? 'The original decision may have continued. Check the same owner record before another attempt.'
            : 'The approval or identity verification could not be confirmed. No decision was sent.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const items = query.isError ? undefined : query.data?.approvals;
  return (
    <Box className="w-full min-w-0" key={revision}>
      <Flex className="page-head flex-wrap items-start justify-between gap-4">
        <Box>
          <h1>My authenticators</h1>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Review authenticator replacements assigned to you.
          </Text>
        </Box>
      </Flex>
      <DetailTabs
        label="Authenticator views"
        items={[
          { href: '/authenticators', label: 'Authenticators', selected: false },
          { href: '/authenticators/reviews', label: 'Approvals', selected: true },
        ]}
      />
      {lease.state !== 'held' ? (
        <Box className="state">
          <h2>Approvals unavailable</h2>
          <p>Close another replacement tab or use a browser that supports coordination.</p>
        </Box>
      ) : saved.state === 'conflict' ? (
        <Box className="state">
          <h2>Saved credential work needs attention</h2>
          <p>
            Existing work belongs to another context or could not be read. It has not been changed.
          </p>
        </Box>
      ) : saved.state === 'saved' ? (
        <Box className="state">
          <h2>Saved credential work</h2>
          <p>Reconcile the original operation before starting another.</p>
          {saved.value.pending === 'APPROVE' && (
            <Button
              className="secondary cursor-pointer"
              disabled={busy}
              onClick={() => void checkOriginal()}
            >
              Check original decision
            </Button>
          )}
        </Box>
      ) : null}
      {query.isError ? (
        <Box className="state">
          <h2>Approvals unavailable</h2>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </Box>
      ) : (
        <>
          <Flex className="mb-3 items-center">
            <Text className="text-xs text-[var(--ui-muted)]">Assigned approvals</Text>
            <CursorPagination
              busy={query.isFetching}
              canPrevious={history.length > 0}
              canNext={!!query.data?.nextCursor}
              onPrevious={() => {
                setSelected(undefined);
                setCursor(history.at(-1));
                setHistory(history.slice(0, -1));
              }}
              onNext={() => {
                if (query.data?.nextCursor) {
                  setSelected(undefined);
                  setHistory([...history, cursor]);
                  setCursor(query.data.nextCursor);
                }
              }}
            />
          </Flex>
          <DataTable busy={query.isFetching}>
            <thead>
              <tr>
                <th>Request</th>
                <th>Status</th>
                <th>Maker</th>
                <th>
                  <span className="sr-only">Details</span>
                </th>
              </tr>
            </thead>
            {query.isLoading ? (
              <TableSkeleton columns={4} />
            ) : (
              <tbody>
                {items?.map((item) => (
                  <tr key={item.approvalRequestId}>
                    <td>
                      <CopyValue value={item.approvalRequestId} label="approval reference" />
                    </td>
                    <td>
                      <StatusBadge label={item.state} />
                    </td>
                    <td>
                      <CopyValue value={item.makerSubjectRef} label="maker reference" />
                    </td>
                    <td>
                      <Button
                        className="secondary cursor-pointer"
                        onClick={() => setSelected(item)}
                      >
                        View details
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </DataTable>
          {items?.length === 0 && (
            <Box className="state mt-4">
              <h2>No approvals on this page</h2>
              <p>The owner returned no assigned authenticator replacement requests.</p>
            </Box>
          )}
        </>
      )}
      {selected && (
        <Box className="mt-6">
          <h2>Approval details</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Authenticator" help="The authenticator proposed for replacement.">
              <CopyValue
                value={selected.proposal.candidate.replacedCredentialId}
                label="authenticator ID"
              />
            </DetailRow>
            <DetailRow label="Enrollment" help="The exact replacement enrollment.">
              <CopyValue value={selected.proposal.candidate.enrollmentId} label="enrollment ID" />
            </DetailRow>
            <DetailRow
              label="Candidate digest"
              help="The reviewed immutable replacement candidate."
            >
              <CopyValue value={selected.candidateDigest} label="candidate digest" />
            </DetailRow>
            <DetailRow
              label="Public key digest"
              help="The digest of the replacement authenticator's public key."
            >
              <CopyValue
                value={selected.proposal.candidate.publicKeyDigest}
                label="public key digest"
              />
            </DetailRow>
            <DetailRow
              label="Attestation digest"
              help="The digest of the owner-recorded registration attestation."
            >
              <CopyValue
                value={selected.proposal.candidate.attestationDigest}
                label="attestation digest"
              />
            </DetailRow>
            <DetailRow
              label="Hardware attestation"
              help="The recorded hardware attestation profile, when provided."
            >
              {selected.proposal.candidate.hardwareAttestation?.profileId ?? 'Not provided'}
            </DetailRow>
            <DetailRow label="Reason" help="The reason recorded with the approval.">
              {selected.proposal.approval?.reason ?? 'Not recorded'}
            </DetailRow>
            <DetailRow label="Expires" help="The owner-recorded candidate expiry.">
              {new Date(selected.proposal.expiresAt).toLocaleString()}
            </DetailRow>
          </dl>
          <Flex className="mt-5 justify-end gap-2">
            <Button className="secondary cursor-pointer" onClick={() => setSelected(undefined)}>
              Close
            </Button>
            {selected.state === 'REQUESTED' && (
              <Button
                className="primary cursor-pointer"
                disabled={
                  busy || verificationBlocked || lease.state !== 'held' || saved.state !== 'empty'
                }
                onClick={() => void approve(selected)}
              >
                Verify and approve
              </Button>
            )}
          </Flex>
        </Box>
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
