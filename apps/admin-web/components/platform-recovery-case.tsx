'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { CopyValue } from './copy-value';
import { StatusBadge } from './status-badge';
import { PlatformRecoveryTabs } from './platform-recovery-source';
import { platformRecoveryReceiptView } from '../lib/platform-recovery-views';
import { PlatformRecoveryAdministration } from './platform-recovery-administration';
import { localRootExpiryRecoveryReceiptView } from '../lib/platform-recovery-views';
import {
  identityEnvelopeRecoveryReceiptView,
  discoveryCertificateRecoveryReceiptView,
} from '../lib/platform-recovery-views';
const actor = z.object({
  sessionId: z.string().min(1),
  principalId: z.string().min(1),
  participantId: z.string().min(1),
  contextEpoch: z.string().min(1),
});
type Actor = z.infer<typeof actor>;
const result = z.object({
  actor,
  view: z
    .object({
      enrollmentId: z.uuidv7(),
      recoveryId: z.uuidv7(),
      state: z.string(),
      authority: z.string(),
      intentDigest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
      purpose: z.string().optional(),
      revision: z.string().optional(),
    })
    .passthrough(),
});
function same(a: Actor, b: Actor) {
  return (
    a.sessionId === b.sessionId &&
    a.principalId === b.principalId &&
    a.participantId === b.participantId &&
    a.contextEpoch === b.contextEpoch
  );
}
export function PlatformRecoveryCase({
  initial,
}: {
  initial?: { enrollment?: string; privacy?: string; recovery?: string; purpose?: string };
}) {
  const session = useSession(),
    parsed = actor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Recovery case']} status="Loading workspace…" />;
  if (
    session.isError ||
    !parsed.success ||
    !session.data?.authenticated ||
    session.data.contextMode !== 'PLATFORM'
  )
    return (
      <Box className="state">
        <h2>Platform context required</h2>
        <p>Sign in with the enrolled recovery identity in a Platform workspace.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={parsed.data} initial={initial} />;
}
function Scoped({
  actor: current,
  initial,
}: {
  actor: Actor;
  initial?: { enrollment?: string; privacy?: string; recovery?: string; purpose?: string };
}) {
  const [purpose, setPurpose] = useState<'ADMINISTRATION' | 'DISCOVERY_CERTIFICATE_REPLACEMENT'>(
      initial?.purpose === 'DISCOVERY_CERTIFICATE_REPLACEMENT'
        ? 'DISCOVERY_CERTIFICATE_REPLACEMENT'
        : 'ADMINISTRATION',
    ),
    [enrollment, setEnrollment] = useState(initial?.enrollment ?? ''),
    [privacy, setPrivacy] = useState(initial?.privacy ?? ''),
    [recovery, setRecovery] = useState(initial?.recovery ?? ''),
    [preparation, setPreparation] = useState(''),
    [view, setView] = useState<z.infer<typeof result>['view']>(),
    [error, setError] = useState(''),
    [busy, setBusy] = useState(false);
  const controller = useRef<AbortController | undefined>(undefined),
    active = useRef(true),
    running = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      controller.current?.abort();
    };
  }, []);
  async function read() {
    if (running.current) return;
    const enrollmentId = enrollment.trim(),
      privacyDomainId = privacy.trim(),
      recoveryId = recovery.trim(),
      preparationDigest = preparation.trim();
    if (
      !z.uuidv7().safeParse(enrollmentId).success ||
      !z.uuidv7().safeParse(privacyDomainId).success ||
      !z.uuidv7().safeParse(recoveryId).success ||
      (preparationDigest && !/^sha256:[0-9a-f]{64}$/.test(preparationDigest)) ||
      (purpose === 'DISCOVERY_CERTIFICATE_REPLACEMENT' && preparationDigest)
    ) {
      setError(
        'Enter valid enrollment, privacy-domain and case IDs, and a valid optional preparation digest.',
      );
      setView(undefined);
      return;
    }
    const run = new AbortController();
    controller.current = run;
    running.current = true;
    setBusy(true);
    setError('');
    setView(undefined);
    try {
      const response = await fetch('/api/v1/ui/platform-recovery-workbench', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          enrollmentId,
          privacyDomainId,
          command: {
            kind: 'READ',
            recoveryId,
            ...(preparationDigest ? { preparationDigest } : {}),
          },
          ...(purpose === 'DISCOVERY_CERTIFICATE_REPLACEMENT' ? { purpose } : {}),
        }),
        signal: run.signal,
      });
      const value = result.parse(response.ok ? await response.json() : undefined);
      if (
        !same(value.actor, current) ||
        value.view.enrollmentId !== enrollmentId ||
        value.view.recoveryId !== recoveryId
      )
        throw Error('Recovery context changed');
      const session = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        signal: run.signal,
      });
      const latest = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PLATFORM') })
        .and(actor)
        .parse(session.ok ? await session.json() : undefined);
      if (!same(current, latest)) throw Error('Recovery context changed');
      if (active.current) setView(value.view);
    } catch {
      if (active.current)
        setError('The exact recovery case could not be read in this Platform context.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const administration =
    purpose === 'ADMINISTRATION' && view ? platformRecoveryReceiptView.safeParse(view) : undefined;
  const rootRecovery =
    purpose === 'ADMINISTRATION' && view
      ? localRootExpiryRecoveryReceiptView.safeParse(view)
      : undefined;
  const discoveryRecovery =
    purpose === 'DISCOVERY_CERTIFICATE_REPLACEMENT' && view
      ? discoveryCertificateRecoveryReceiptView.safeParse(view)
      : undefined;
  const signerRecovery =
    purpose === 'ADMINISTRATION' && view
      ? identityEnvelopeRecoveryReceiptView.safeParse(view)
      : undefined;
  return (
    <Box className="max-w-[1100px]">
      <h1>Platform recovery</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect an exact recovery case and its recorded authority.
      </Text>
      <PlatformRecoveryTabs selected="case" />
      <form
        className="mt-5 max-w-[900px]"
        onSubmit={(e) => {
          e.preventDefault();
          void read();
        }}
      >
        <div className="grid gap-x-4 md:grid-cols-2">
          <div className="my-4">
            <FloatingChakraSelect
              label="Recovery purpose"
              placeholder="Choose a purpose"
              value={purpose}
              options={[
                { value: 'ADMINISTRATION', label: 'Platform administration' },
                { value: 'DISCOVERY_CERTIFICATE_REPLACEMENT', label: 'Discovery certificate' },
              ]}
              onChange={(value) => {
                if (value === 'ADMINISTRATION' || value === 'DISCOVERY_CERTIFICATE_REPLACEMENT') {
                  setPurpose(value);
                  setPreparation('');
                  setView(undefined);
                }
              }}
            />
          </div>
          <FloatingInput
            label="Enrollment ID"
            required
            value={enrollment}
            onChange={(e) => {
              setEnrollment(e.target.value);
              setView(undefined);
            }}
          />
          <FloatingInput
            label="Privacy-domain ID"
            required
            value={privacy}
            onChange={(e) => {
              setPrivacy(e.target.value);
              setView(undefined);
            }}
          />
          <FloatingInput
            label="Recovery case ID"
            required
            value={recovery}
            onChange={(e) => {
              setRecovery(e.target.value);
              setView(undefined);
            }}
          />
          {purpose === 'ADMINISTRATION' && (
            <FloatingInput
              label="Preparation digest (optional)"
              value={preparation}
              onChange={(e) => {
                setPreparation(e.target.value);
                setView(undefined);
              }}
            />
          )}
        </div>
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary cursor-pointer" disabled={busy}>
            Read recovery case
          </Button>
        </Flex>
      </form>
      {view && (
        <Box className="mt-7">
          <h2>Recovery case</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Case" help="The exact recovery case.">
              <CopyValue value={view.recoveryId} label="case ID" />
            </DetailRow>
            <DetailRow label="Enrollment" help="The enrolled recovery source.">
              <CopyValue value={view.enrollmentId} label="enrollment ID" />
            </DetailRow>
            <DetailRow label="State" help="The owner-recorded recovery state.">
              <StatusBadge label={view.state} />
            </DetailRow>
            <DetailRow label="Authority" help="The bounded authority reported by the owner.">
              {view.authority}
            </DetailRow>
            {view.purpose && (
              <DetailRow label="Purpose" help="The recovery purpose.">
                {view.purpose}
              </DetailRow>
            )}
            {view.revision && (
              <DetailRow label="Revision" help="The owner-recorded case revision.">
                {view.revision}
              </DetailRow>
            )}
            <DetailRow label="Intent digest" help="The exact recovery intent digest.">
              <CopyValue value={view.intentDigest} label="intent digest" />
            </DetailRow>
          </dl>
          <details className="mt-5 text-sm">
            <summary className="cursor-pointer text-[var(--ui-link)]">View case details</summary>
            <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
              {JSON.stringify(view, null, 2)}
            </pre>
          </details>
        </Box>
      )}
      {(administration?.success ||
        rootRecovery?.success ||
        signerRecovery?.success ||
        discoveryRecovery?.success) && (
        <PlatformRecoveryAdministration
          key={`${view?.recoveryId}:${view?.intentDigest}`}
          actor={current}
          enrollmentId={enrollment.trim()}
          privacyDomainId={privacy.trim()}
          initial={
            administration?.success
              ? administration.data
              : rootRecovery?.success
                ? rootRecovery.data
                : signerRecovery?.success
                  ? signerRecovery.data
                  : discoveryRecovery!.data!
          }
          onRead={setView}
        />
      )}
      <Text className="mt-6 text-sm text-[var(--ui-muted)]">
        A recorded case does not itself establish a currently usable recovery lease.
      </Text>
    </Box>
  );
}
