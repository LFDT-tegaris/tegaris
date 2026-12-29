'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { policySetDraftOperation } from '../../../packages/security-kernel/src/configuration-operations';
import {
  policySetCreateDraftSchema,
  policySetSchema,
} from '../lib/workbench-shared/lib/policy-set-contract';
import { eventPolicyEditorStorageKey } from '../lib/workbench-shared/components/policy-workflow-storage';
import { validEventEditorDraft } from '../lib/workbench-shared/components/event-policy/use-editor-draft';
import { operationResponseSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  policySetCreation,
  policySetCreationHistoryPrefix,
  policySetCreationKey,
  readPolicySetCreation,
  type PolicySetCreation,
} from '../lib/policy-set-custody';
import { usePolicyComposerLease } from '../lib/use-workflow-lease';
import { verifySessionActor } from '../lib/verify-session-actor';
import { DetailsSkeleton } from './details-skeleton';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { actorKey, useSession } from './session';

async function actionDigest() {
  const bytes = new TextEncoder().encode(
    [
      policySetDraftOperation.actionIntentId,
      'policy-sets',
      'CREATE',
      'STANDARD',
      'false',
      'false',
      'true',
      'AUTHORIZED_TYPE_ONLY',
      'AUTHORIZED_MINIMAL',
      'CREATE_POLICY_SETS',
    ].join('\0'),
  );
  const value = await crypto.subtle.digest('SHA-256', bytes);
  return (
    'sha256:' + Array.from(new Uint8Array(value), (b) => b.toString(16).padStart(2, '0')).join('')
  );
}
function eventWorkPresent(actor: SimulationActor) {
  try {
    const raw = localStorage.getItem(eventPolicyEditorStorageKey);
    if (raw === null) return false;
    const saved = z
      .object({ actor: simulationActor, value: z.unknown() })
      .safeParse(JSON.parse(raw));
    return (
      !saved.success ||
      !sameSimulationActor(saved.data.actor, actor) ||
      !validEventEditorDraft(saved.data.value) ||
      saved.data.value.policySetCreation?.outcome === 'UNKNOWN'
    );
  } catch {
    return true;
  }
}
export function PolicySetMaker() {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Policy set']} status="Loading workspace…" />;
  if (!actor.success || session.data?.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <h2>Participant context required</h2>
        <p>Select a Participant before creating a policy set.</p>
      </Box>
    );
  return <Scoped key={actorKey(session.data).join(':')} actor={actor.data} />;
}
function Scoped({ actor }: { actor: SimulationActor }) {
  const router = useRouter(),
    lease = usePolicyComposerLease(),
    running = useRef(false),
    mounted = useRef(false),
    [saved, setSaved] = useState<PolicySetCreation | null | undefined>(),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState(''),
    [eventConflict, setEventConflict] = useState(false);
  useEffect(() => {
    mounted.current = true;
    try {
      setSaved(readPolicySetCreation());
      setEventConflict(eventWorkPresent(actor));
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      mounted.current = false;
    };
  }, []);
  const own = !!saved && sameSimulationActor(saved.actor, actor),
    foreign = loaded && (saved === undefined || (saved && !own));
  function matches(value: PolicySetCreation) {
    try {
      return (
        JSON.stringify(readPolicySetCreation()) === JSON.stringify(policySetCreation.parse(value))
      );
    } catch {
      return false;
    }
  }
  function save(value: PolicySetCreation) {
    const checked = policySetCreation.parse(value);
    localStorage.setItem(policySetCreationKey, JSON.stringify(checked));
    if (!matches(checked)) throw Error('Original not retained');
    if (mounted.current) setSaved(checked);
  }
  async function current() {
    if (!mounted.current || !lease.isHeld()) throw Error('Workspace changed');
    await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000));
    if (!mounted.current || !lease.isHeld()) throw Error('Workspace changed');
  }
  function edit(field: 'name' | 'reason', value: string) {
    try {
      if (
        !lease.isHeld() ||
        foreign ||
        eventWorkPresent(actor) ||
        (saved && (!own || saved.phase !== 'DRAFT' || !matches(saved)))
      )
        throw Error('Draft changed');
      const next: PolicySetCreation = {
        actor,
        name: field === 'name' ? value : (saved?.name ?? ''),
        reason: field === 'reason' ? value : (saved?.reason ?? ''),
        phase: 'DRAFT',
      };
      save(next);
    } catch {
      setMessage('The draft could not be saved safely. Existing work remains unchanged.');
    }
  }
  function clearDraft() {
    try {
      if (!saved || !own || saved.phase !== 'DRAFT' || !lease.isHeld() || !matches(saved))
        throw Error('Draft changed');
      localStorage.removeItem(policySetCreationKey);
      if (readPolicySetCreation() !== null) throw Error('Draft retained');
      setSaved(null);
      setMessage('Draft cleared.');
    } catch {
      setMessage('The draft could not be cleared safely.');
    }
  }
  async function confirm(original: PolicySetCreation) {
    if (
      !original.policySetId ||
      !original.operationId ||
      !original.request ||
      !matches(original) ||
      !lease.isHeld()
    )
      throw Error('Original unavailable');
    const response = await fetch(
      `/api/v1/ui/policy-sets?${new URLSearchParams({ policySetId: original.policySetId })}`,
      { cache: 'no-store', signal: AbortSignal.timeout(15000) },
    );
    const policy = policySetSchema.parse(response.ok ? await response.json() : undefined);
    await current();
    if (
      !matches(original) ||
      policy.policySetId !== original.policySetId ||
      policy.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      policy.name !== original.request.name
    )
      throw Error('Owner record changed');
    const confirmed = { ...original, phase: 'CONFIRMED' as const };
    save(confirmed);
    setMessage(
      'The policy set was created and confirmed by its owner. Authoring a version is a separate step.',
    );
  }
  async function create() {
    if (
      running.current ||
      busy ||
      !lease.isHeld() ||
      !saved ||
      !own ||
      saved.phase !== 'DRAFT' ||
      !matches(saved) ||
      eventWorkPresent(actor)
    )
      return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original: PolicySetCreation | undefined;
    let dispatched = false;
    try {
      await current();
      const request = policySetCreateDraftSchema.parse({
        requestKey: crypto.randomUUID(),
        name: saved.name.trim(),
        reason: saved.reason.trim(),
      });
      if (!matches(saved) || eventWorkPresent(actor)) throw Error('Draft changed');
      original = { actor, name: request.name, reason: request.reason, phase: 'UNKNOWN', request };
      save(original);
      dispatched = true;
      const response = await fetch('/api/v1/ui/policy-sets', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(request),
        signal: AbortSignal.timeout(30000),
      });
      const result = z
        .object({ operation: operationResponseSchema })
        .parse(response.ok ? await response.json() : undefined).operation;
      if (
        !lease.isHeld() ||
        !matches(original) ||
        result.actionIntentId !== policySetDraftOperation.actionIntentId ||
        result.intentDigest !== (await actionDigest()) ||
        result.idempotencyKey !== `policy-set-${request.requestKey}` ||
        result.state !== 'SUCCEEDED' ||
        result.truthState !== 'SUCCESS' ||
        !result.resourceRef
      )
        throw Error('Operation unconfirmed');
      const policySetId = `urn:openpc:policy-set:${result.resourceRef.slice(-36)}`;
      original = policySetCreation.parse({
        ...original,
        operationId: result.operationId,
        policySetId,
      });
      save(original);
      await current();
      await confirm(original);
    } catch {
      if (mounted.current)
        setMessage(
          dispatched
            ? 'The original creation is unconfirmed. Keep it saved and check its owner record before another request.'
            : 'The request could not be prepared. No creation was sent; check the saved draft before continuing.',
        );
    } finally {
      running.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  async function check() {
    if (running.current || busy || !lease.isHeld() || !saved || !own || saved.phase !== 'UNKNOWN')
      return;
    if (!saved.policySetId || !saved.operationId) {
      setMessage(
        'The owner did not return an operation and policy-set ID. The original request is preserved; its exact outcome cannot be identified here.',
      );
      return;
    }
    running.current = true;
    setBusy(true);
    try {
      await current();
      await confirm(saved);
    } catch {
      setMessage('The original owner record could not be confirmed. It remains saved.');
    } finally {
      running.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  async function finish() {
    if (
      running.current ||
      busy ||
      !lease.isHeld() ||
      !saved ||
      !own ||
      saved.phase !== 'CONFIRMED' ||
      !saved.policySetId ||
      !saved.request ||
      !matches(saved)
    )
      return;
    running.current = true;
    setBusy(true);
    try {
      await current();
      const key = policySetCreationHistoryPrefix + saved.request.requestKey,
        raw = JSON.stringify(saved),
        prior = localStorage.getItem(key);
      if (prior !== null && prior !== raw) throw Error('History changed');
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw || !matches(saved) || !lease.isHeld())
        throw Error('History not retained');
      localStorage.removeItem(policySetCreationKey);
      if (readPolicySetCreation() !== null) throw Error('Original retained');
      router.push(`/policies/sets/${saved.policySetId.slice(-36)}/author`);
    } catch {
      setMessage('The original could not be safely retained. It remains saved.');
    } finally {
      running.current = false;
      if (mounted.current) setBusy(false);
    }
  }
  const disabled = busy || lease.state !== 'held' || !loaded || !!foreign || eventConflict,
    name = saved?.name ?? '',
    reason = saved?.reason ?? '';
  return (
    <Box className="max-w-[1100px]">
      <BackLink href="/policies/sets">Policy sets</BackLink>
      <h1>Create policy set</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Create the policy identity first. An immutable version, simulation, review and activation
        follow separately.
      </Text>
      {lease.state === 'unavailable' && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          This browser cannot safely coordinate policy creation.
        </Text>
      )}
      {lease.state === 'busy' && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          Another policy composer is open in a new-UI tab.
        </Text>
      )}
      {foreign && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved request needs attention in its original workspace. It remains unchanged.
        </Text>
      )}
      {eventConflict && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          An event policy creation needs attention before creating another policy set.{' '}
          <Link href="/events/author" className="font-semibold underline">
            Review saved event work
          </Link>
        </Text>
      )}
      {message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {loaded && !foreign && (!saved || saved.phase === 'DRAFT') && (
        <form
          className="mt-7"
          onSubmit={(e) => {
            e.preventDefault();
            void create();
          }}
        >
          <h2 className="text-base font-semibold">Policy identity</h2>
          <FloatingInput
            label="Policy set name"
            required
            maxLength={160}
            value={name}
            disabled={disabled}
            onChange={(e) => edit('name', e.target.value)}
          />
          <FloatingTextarea
            label="Reason"
            required
            maxLength={1024}
            value={reason}
            disabled={disabled}
            onChange={(e) => edit('reason', e.target.value)}
          />
          <Flex className="justify-end gap-2">
            {saved && (
              <Button
                variant="outline"
                type="button"
                disabled={busy || lease.state !== 'held' || !loaded || !!foreign}
                onClick={clearDraft}
              >
                Clear draft
              </Button>
            )}
            <Button
              className="primary"
              type="submit"
              disabled={disabled || !name.trim() || !reason.trim()}
            >
              Create policy set
            </Button>
          </Flex>
        </form>
      )}
      {saved && own && saved.phase !== 'DRAFT' && (
        <section className="mt-7 border-t border-[var(--ui-border)] pt-5">
          <h2 className="text-base font-semibold">Original creation</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Policy set" help="The name submitted to the owner.">
              {saved.name}
            </DetailRow>
            <DetailRow label="Status" help="The confirmed state of this original request.">
              {saved.phase === 'CONFIRMED' ? 'Owner confirmed' : 'Outcome unconfirmed'}
            </DetailRow>
            <DetailRow label="Reason" help="The reason submitted to the owner.">
              <span className="whitespace-pre-wrap break-words">{saved.reason}</span>
            </DetailRow>
          </dl>
          {saved.phase === 'UNKNOWN' && (
            <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
              The original may still be running. Do not submit another creation.
            </Text>
          )}
          <Flex className="mt-4 justify-end">
            {saved.phase === 'UNKNOWN' ? (
              <Button
                variant="outline"
                disabled={busy || lease.state !== 'held'}
                onClick={() => void check()}
              >
                Check original
              </Button>
            ) : (
              <Button
                className="primary"
                disabled={busy || lease.state !== 'held'}
                onClick={() => void finish()}
              >
                Continue to authoring
              </Button>
            )}
          </Flex>
        </section>
      )}
    </Box>
  );
}
