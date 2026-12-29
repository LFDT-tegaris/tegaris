'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { useReaderAdmissionLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { evidenceOriginalPresent } from '../lib/evidence-custody';
import { evidenceExportOriginalKey } from '../lib/evidence-export-custody';
import { interactionOriginalPresent } from '../lib/interaction-custody';
import {
  legacyReaderAdmissionPresent,
  readerAdmissionKey,
  readerAdmissionDraftKey,
  readerAdmissionDecisionKey,
} from '../lib/reader-admission';
import { legacyReaderSetupPresent, readerSetupPresent } from '../lib/reader-setup';
import { providerQualificationDraftPresent } from '../lib/provider-qualification';
import { actorKey, useSession } from './session';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailsSkeleton } from './details-skeleton';
const digest = z.string().regex(/^sha256:[0-9a-f]{64}$/u),
  sequence = z
    .string()
    .regex(/^(0|[1-9][0-9]{0,19})$/u)
    .refine((value) => BigInt(value) <= 18446744073709551615n),
  range = z
    .object({
      streamId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9:._-]{0,159}$/u),
      fromSequence: sequence,
      throughSequence: sequence,
      redactionProfileId: z.literal('pc.evidence.minimized-audit.v1'),
    })
    .strict()
    .refine(
      (value) =>
        BigInt(value.fromSequence) > 0n &&
        BigInt(value.throughSequence) >= BigInt(value.fromSequence) &&
        BigInt(value.throughSequence) - BigInt(value.fromSequence) < 128n,
    );
const originalKey = evidenceExportOriginalKey,
  originalSchema = z
    .object({
      actor: simulationActor,
      actorKey: digest,
      requestKey: z.uuid(),
      selection: range,
      reason: z.string().min(1).max(1024),
    })
    .strict();
type Original = z.infer<typeof originalSchema>;
function original(actor: SimulationActor) {
  try {
    const raw = localStorage.getItem(originalKey);
    if (raw === null) return { state: 'empty' as const };
    const value = originalSchema.safeParse(JSON.parse(raw));
    if (!value.success || !sameSimulationActor(value.data.actor, actor))
      return { state: 'conflict' as const };
    return { state: 'saved' as const, raw, value: value.data };
  } catch {
    return { state: 'conflict' as const };
  }
}
function conflicting() {
  try {
    return (
      evidenceOriginalPresent() ||
      interactionOriginalPresent() ||
      localStorage.getItem(readerAdmissionKey) !== null ||
      localStorage.getItem(readerAdmissionDraftKey) !== null ||
      localStorage.getItem(readerAdmissionDecisionKey) !== null ||
      providerQualificationDraftPresent() ||
      legacyReaderAdmissionPresent() ||
      readerSetupPresent() ||
      legacyReaderSetupPresent()
    );
  } catch {
    return true;
  }
}
export function EvidenceExportCreate() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Export request']} status="Loading workspace…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant workspace to request an export.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const lease = useReaderAdmissionLease(),
    [stream, setStream] = useState(''),
    [first, setFirst] = useState(''),
    [last, setLast] = useState(''),
    [reason, setReason] = useState(''),
    [visible, setVisible] = useState(true),
    [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [created, setCreated] = useState(''),
    [, revision] = useState(0),
    active = useRef(true),
    visibleRef = useRef(true),
    running = useRef(false),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    const hide = () => {
        visibleRef.current = false;
        setVisible(false);
        setStream('');
        setFirst('');
        setLast('');
        setReason('');
      },
      focus = () => {
        visibleRef.current = true;
        setVisible(true);
      },
      visibility = () => {
        if (document.visibilityState !== 'visible') hide();
      };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      active.current = false;
      controller.current?.abort();
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
    };
  }, []);
  const query = useQuery({
    queryKey: ['evidence-export-context', ...Object.values(actor)],
    enabled: visible,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch('/api/v1/ui/evidence-workbench', { cache: 'no-store', signal });
      const value = z
        .object({
          actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
          actorKey: digest,
        })
        .parse(response.ok ? await response.json() : undefined);
      if (
        value.actor.participantId !== actor.participantId ||
        value.actor.privacyDomainId !== actor.privacyDomainId
      )
        throw Error('Scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.actorKey;
    },
  });
  const saved = lease.state === 'held' ? original(actor) : { state: 'conflict' as const };
  async function confirm(value: Original, raw: string, ref: string, signal: AbortSignal) {
    const id = ref.replace(/^urn:openpc:resource:/u, '');
    if (!z.uuidv7().safeParse(id).success || ref !== `urn:openpc:resource:${id}`)
      throw Error('Export changed');
    const response = await fetch(
      `/api/v1/ui/evidence-workbench?${new URLSearchParams({ exportId: id })}`,
      { cache: 'no-store', signal },
    );
    const body = z
      .object({
        actorKey: digest,
        selected: z.object({
          evidenceExportId: z.string(),
          participantId: z.string(),
          requestDigest: digest,
          revision: sequence,
        }),
        selection: z.object({
          requestDigest: digest,
          range,
          records: z.array(z.unknown()).min(1).max(128),
        }),
      })
      .parse(response.ok ? await response.json() : undefined);
    if (
      body.actorKey !== value.actorKey ||
      body.selected.evidenceExportId !== ref ||
      body.selected.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      body.selected.requestDigest !== body.selection.requestDigest ||
      JSON.stringify(body.selection.range) !== JSON.stringify(value.selection)
    )
      throw Error('Selection changed');
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    if (!active.current || !lease.isHeld() || localStorage.getItem(originalKey) !== raw)
      throw Error('Original changed');
    const history = `openpc:evidence-export-create-history:v2:${id}`,
      prior = localStorage.getItem(history);
    if (prior !== null && prior !== raw) throw Error('History changed');
    if (prior === null) localStorage.setItem(history, raw);
    if (localStorage.getItem(history) !== raw) throw Error('History unavailable');
    localStorage.removeItem(originalKey);
    revision((v) => v + 1);
    setCreated(id);
    setStatus(
      'The owner confirmed the exact export request. Review its selected records before requesting approval.',
    );
  }
  async function send(value: Original, raw: string, signal: AbortSignal) {
    await verifySessionActor(actor, 'PARTICIPANT', signal);
    const fresh = await query.refetch();
    if (
      fresh.isError ||
      fresh.data !== value.actorKey ||
      !visibleRef.current ||
      !lease.isHeld() ||
      localStorage.getItem(originalKey) !== raw ||
      conflicting()
    )
      throw Error('Context changed');
    const response = await fetch('/api/v1/ui/evidence-workbench', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        actorKey: value.actorKey,
        requestKey: value.requestKey,
        selection: value.selection,
        reason: value.reason,
      }),
      signal,
    });
    const body = z
      .object({
        actorKey: digest,
        operation: z.object({ resourceRef: z.string(), idempotencyKey: z.string() }).passthrough(),
      })
      .parse(response.ok ? await response.json() : undefined);
    if (
      body.actorKey !== value.actorKey ||
      body.operation.idempotencyKey !== `workbench-evidence-${value.requestKey}`
    )
      throw Error('Operation changed');
    await confirm(value, raw, body.operation.resourceRef, signal);
  }
  async function create() {
    if (running.current || !lease.isHeld() || !visibleRef.current) return;
    const prior = original(actor);
    if (prior.state === 'conflict' || conflicting()) return;
    let value: Original, raw: string;
    try {
      if (prior.state === 'saved') {
        value = prior.value;
        raw = prior.raw;
      } else {
        if (!query.data || !reason.trim()) throw Error('Missing fields');
        value = originalSchema.parse({
          actor,
          actorKey: query.data,
          requestKey: crypto.randomUUID(),
          selection: {
            streamId: stream.trim(),
            fromSequence: first.trim(),
            throughSequence: last.trim(),
            redactionProfileId: 'pc.evidence.minimized-audit.v1',
          },
          reason: reason.trim(),
        });
        raw = JSON.stringify(value);
        if (localStorage.getItem(originalKey) !== null) throw Error('Original exists');
        localStorage.setItem(originalKey, raw);
        if (localStorage.getItem(originalKey) !== raw) throw Error('Original unavailable');
        revision((v) => v + 1);
      }
    } catch {
      setStatus('Review the required range and reason. The range may include at most 128 records.');
      return;
    }
    running.current = true;
    setBusy(true);
    const run = new AbortController();
    controller.current = run;
    try {
      await send(value, raw, run.signal);
    } catch {
      if (active.current)
        setStatus(
          'The original request may have continued. Check the same request before creating another.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/evidence/exports">Evidence exports</BackLink>
      <h1>Request evidence export</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Select a bounded receipt range. The owner resolves the exact records before independent
        export approval.
      </Text>
      {!visible ? (
        <Text className="mt-6 text-sm text-[var(--ui-muted)]">
          Evidence is hidden while this window is inactive.
        </Text>
      ) : (
        <>
          {lease.state !== 'held' ||
          saved.state === 'conflict' ||
          (saved.state === 'empty' && conflicting()) ? (
            <Box className="state mt-6">
              <h2>Saved work needs attention</h2>
              <p>
                Close another governed request or return to its original workspace. Existing work
                has not been changed.
              </p>
            </Box>
          ) : saved.state === 'empty' && !created ? (
            <form
              className="mt-5"
              onSubmit={(event) => {
                event.preventDefault();
                void create();
              }}
            >
              <div className="grid gap-x-4 md:grid-cols-2">
                <div className="md:col-span-2">
                  <FloatingInput
                    label="Evidence stream"
                    required
                    value={stream}
                    onChange={(event) => setStream(event.target.value)}
                  />
                </div>
                <FloatingInput
                  label="First sequence"
                  required
                  value={first}
                  onChange={(event) => setFirst(event.target.value)}
                />
                <FloatingInput
                  label="Last sequence"
                  required
                  value={last}
                  onChange={(event) => setLast(event.target.value)}
                />
                <div className="md:col-span-2">
                  <FloatingTextarea
                    label="Reason"
                    required
                    rows={3}
                    value={reason}
                    maxLength={1024}
                    onChange={(event) => setReason(event.target.value)}
                  />
                </div>
              </div>
              <Flex className="justify-end">
                <Button
                  type="submit"
                  className="primary cursor-pointer"
                  disabled={busy || query.isLoading || query.isError}
                >
                  Create export request
                </Button>
              </Flex>
            </form>
          ) : saved.state === 'saved' ? (
            <Box className="mt-6">
              <Text className="text-sm text-[var(--ui-muted)]">
                The original range request remains saved. Checking it reuses its original request
                identity.
              </Text>
              <Flex className="mt-4 justify-end">
                <Button
                  className="secondary cursor-pointer"
                  disabled={busy || query.isLoading || query.isError}
                  onClick={() => void create()}
                >
                  Check original request
                </Button>
              </Flex>
            </Box>
          ) : null}
          {query.isError && (
            <Text role="alert" className="mt-4 text-sm text-[var(--ui-error)]">
              The evidence context could not be confirmed.
            </Text>
          )}
          {created && (
            <Text className="mt-5 text-sm">
              <Link href={`/evidence/exports/${created}`} className="text-[var(--ui-link)]">
                Review selected export records
              </Link>
            </Text>
          )}
          {status && (
            <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
              {status}
            </Text>
          )}
        </>
      )}
    </Box>
  );
}
