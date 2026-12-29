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
import { DetailTabs } from './detail-tabs';
import { platformRecoverySourceView } from '../lib/platform-recovery-views';
import { PlatformRecoveryPreparation } from './platform-recovery-preparation';
import { localRootExpiryRecoverySourceView } from '../lib/platform-recovery-views';
import { PlatformRecoveryRootPreparation } from './platform-recovery-root-preparation';
import { identityEnvelopeRecoverySourceView } from '../lib/platform-recovery-views';
import { PlatformRecoverySignerPreparation } from './platform-recovery-signer-preparation';
import { discoveryCertificateRecoverySourceView } from '../lib/platform-recovery-views';
import { PlatformRecoveryDiscoveryPreparation } from './platform-recovery-discovery-preparation';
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
      authority: z.literal('NONE'),
      assurance: z.string().optional(),
      purpose: z.string().optional(),
      source: z.object({ rootEpoch: z.string(), rootDigest: z.string() }).passthrough(),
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
export function PlatformRecoveryTabs({ selected }: { selected: 'source' | 'case' }) {
  return (
    <DetailTabs
      label="Platform recovery views"
      items={[
        { href: '/platform/recovery', label: 'Source', selected: selected === 'source' },
        { href: '/platform/recovery/case', label: 'Find case', selected: selected === 'case' },
      ]}
    />
  );
}
export function PlatformRecoverySource() {
  const session = useSession(),
    parsed = actor.safeParse(session.data);
  if (session.isLoading)
    return (
      <DetailsSkeleton labels={['Workspace', 'Recovery enrollment']} status="Loading workspace…" />
    );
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
  return <Scoped key={actorKey(session.data).join(':')} actor={parsed.data} />;
}
function Scoped({ actor: current }: { actor: Actor }) {
  const [purpose, setPurpose] = useState<'ADMINISTRATION' | 'DISCOVERY_CERTIFICATE_REPLACEMENT'>(
      'ADMINISTRATION',
    ),
    [enrollment, setEnrollment] = useState(''),
    [privacy, setPrivacy] = useState(''),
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
      privacyDomainId = privacy.trim();
    if (
      !z.uuidv7().safeParse(enrollmentId).success ||
      !z.uuidv7().safeParse(privacyDomainId).success
    ) {
      setError('Enter valid enrollment and privacy-domain IDs.');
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
          command: { kind: 'SOURCE' },
          ...(purpose === 'DISCOVERY_CERTIFICATE_REPLACEMENT' ? { purpose } : {}),
        }),
        signal: run.signal,
      });
      const value = result.parse(response.ok ? await response.json() : undefined);
      if (!same(value.actor, current) || value.view.enrollmentId !== enrollmentId)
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
        setError('The enrolled recovery source could not be read in this Platform context.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  const administration =
    purpose === 'ADMINISTRATION' && view ? platformRecoverySourceView.safeParse(view) : undefined;
  const rootRecovery =
    purpose === 'ADMINISTRATION' && view
      ? localRootExpiryRecoverySourceView.safeParse(view)
      : undefined;
  const signerRecovery =
    purpose === 'ADMINISTRATION' && view
      ? identityEnvelopeRecoverySourceView.safeParse(view)
      : undefined;
  const discoveryRecovery =
    purpose === 'DISCOVERY_CERTIFICATE_REPLACEMENT' && view
      ? discoveryCertificateRecoverySourceView.safeParse(view)
      : undefined;
  return (
    <Box className="max-w-[1100px]">
      <h1>Platform recovery</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Inspect the exact enrolled recovery source for Platform administration or a discovery
        certificate.
      </Text>
      <PlatformRecoveryTabs selected="source" />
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
        </div>
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="mt-4 justify-end">
          <Button type="submit" className="primary cursor-pointer" disabled={busy}>
            Read recovery source
          </Button>
        </Flex>
      </form>
      {view && (
        <Box className="mt-7">
          <h2>Recovery source</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Enrollment" help="The exact enrolled recovery source.">
              <CopyValue value={view.enrollmentId} label="enrollment ID" />
            </DetailRow>
            <DetailRow label="Authority" help="A source read does not grant recovery authority.">
              {view.authority}
            </DetailRow>
            {view.purpose && (
              <DetailRow label="Purpose" help="The enrolled recovery purpose.">
                {view.purpose}
              </DetailRow>
            )}
            {view.assurance && (
              <DetailRow label="Assurance" help="The source enrollment assurance.">
                {view.assurance}
              </DetailRow>
            )}
            <DetailRow label="Root epoch" help="The signed source root epoch.">
              {view.source.rootEpoch}
            </DetailRow>
            <DetailRow label="Root digest" help="The exact signed source root digest.">
              <CopyValue value={view.source.rootDigest} label="root digest" />
            </DetailRow>
          </dl>
          <details className="mt-5 text-sm">
            <summary className="cursor-pointer text-[var(--ui-link)]">View source details</summary>
            <pre className="mt-3 max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-[var(--ui-subtle)] p-4 text-xs">
              {JSON.stringify(view, null, 2)}
            </pre>
          </details>
        </Box>
      )}
      {administration?.success && (
        <PlatformRecoveryPreparation
          key={`${enrollment}:${privacy}:${administration.data.preparation.replacementId}`}
          actor={current}
          enrollmentId={enrollment.trim()}
          privacyDomainId={privacy.trim()}
          source={administration.data}
        />
      )}
      {rootRecovery?.success && (
        <PlatformRecoveryRootPreparation
          key={`${enrollment}:${privacy}:${rootRecovery.data.source.rootDigest}`}
          actor={current}
          enrollmentId={enrollment.trim()}
          privacyDomainId={privacy.trim()}
          source={rootRecovery.data}
        />
      )}
      {signerRecovery?.success && (
        <PlatformRecoverySignerPreparation
          key={`${enrollment}:${privacy}:${signerRecovery.data.source.oldTrustDigest}`}
          actor={current}
          enrollmentId={enrollment.trim()}
          privacyDomainId={privacy.trim()}
          source={signerRecovery.data}
        />
      )}
      {discoveryRecovery?.success && (
        <PlatformRecoveryDiscoveryPreparation
          key={`${enrollment}:${privacy}:${purpose}`}
          actor={current}
          enrollmentId={enrollment.trim()}
          privacyDomainId={privacy.trim()}
          source={discoveryRecovery.data}
        />
      )}
      <Text className="mt-6 text-sm text-[var(--ui-muted)]">
        Reading a source grants no recovery authority.
      </Text>
    </Box>
  );
}
