'use client';
import { BackLink } from './back-link';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { z } from 'zod';
import {
  createBody,
  savedPolicyAuthorState,
  policyAuthorStateConflict,
  readSavedPolicy,
  writeSavedPolicy,
  type SavedPolicyAuthorState,
} from '../lib/policy-workbench-custody';
import { usePolicyComposerLease } from '../lib/use-workflow-lease';
import { policyAuthorStorageKey } from '../lib/workbench-shared/components/policy-workflow-storage';
import {
  invokePolicyCommand,
  RejectedPolicyDocument,
} from '../lib/workbench-shared/lib/policy-command';
import { policySetSchema } from '../lib/workbench-shared/lib/policy-set-contract';
import { loadEventVersionAction } from '../lib/event-authoring-data';
import { simulationActor, uuidV7, type SimulationActor } from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { actorKey, useSession } from './session';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailsSkeleton } from './details-skeleton';
import { CopyValue } from './copy-value';
import {
  archiveConfirmedPolicyAuthor,
  confirmPolicyAuthorVersion,
  readPolicyAuthorOperation,
  validatePolicyAuthorOperation,
  type PolicyAuthorOperation,
} from '../lib/policy-author-operation';

async function policyRead(actor: SimulationActor, policySetId: string, signal: AbortSignal) {
  const response = await fetch(`/api/v1/ui/policy-sets?${new URLSearchParams({ policySetId })}`, {
    cache: 'no-store',
    signal,
  });
  const policy = policySetSchema.parse(response.ok ? await response.json() : undefined);
  if (
    policy.policySetId !== policySetId ||
    policy.participantId !== `urn:openpc:participant:${actor.participantId}`
  )
    throw Error('Policy context changed');
  await verifySessionActor(actor, 'PARTICIPANT', signal);
  return policy;
}
export function PolicyAuthoring({ id }: { id: string }) {
  const session = useSession();
  const actor = useMemo(() => {
    const parsed = simulationActor.safeParse(session.data);
    return parsed.success &&
      session.data?.authenticated &&
      session.data.contextMode === 'PARTICIPANT' &&
      !session.isError
      ? parsed.data
      : undefined;
  }, [
    session.data?.sessionId,
    session.data?.principalId,
    session.data?.participantId,
    session.data?.privacyDomainId,
    session.data?.contextEpoch,
    session.data?.authenticated,
    session.data?.contextMode,
    session.isError,
  ]);
  if (!actor || !z.uuidv7().safeParse(id).success)
    return (
      <Box className="state">
        <h2>Policy context unavailable</h2>
        <p>Open an authorized policy set and try again.</p>
      </Box>
    );
  return (
    <PolicyAuthoringScoped key={actorKey(session.data).join(':') + id} actor={actor} id={id} />
  );
}
function PolicyAuthoringScoped({ actor, id }: { actor: SimulationActor; id: string }) {
  const lease = usePolicyComposerLease(),
    policySetId = `urn:openpc:policy-set:${id}`,
    scope = [
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ];
  const [revision, setRevision] = useState(0),
    [loaded, setLoaded] = useState(false),
    [conflict, setConflict] = useState(false),
    [saved, setSaved] = useState<SavedPolicyAuthorState>(),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState(''),
    [correcting, setCorrecting] = useState(false);
  const [semanticVersion, setSemanticVersion] = useState('1.0.0'),
    [mode, setMode] = useState<'DIGESTS' | 'DOCUMENT'>('DIGESTS'),
    [normalized, setNormalized] = useState(''),
    [closure, setClosure] = useState(''),
    [documentText, setDocumentText] = useState('');
  const active = useRef(true),
    running = useRef(false);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  const available = useCallback(
    () => lease.isHeld() && !policyAuthorStateConflict(actor),
    [actor, lease.isHeld],
  );
  useEffect(() => {
    if (lease.state !== 'held') {
      setLoaded(false);
      return;
    }
    const blocked = policyAuthorStateConflict(actor);
    setConflict(blocked);
    const current = blocked ? undefined : readSavedPolicy(actor);
    setSaved(current);
    if (current) {
      setSemanticVersion(current.semanticVersion);
      setNormalized(current.normalizedPolicyDigest);
      setClosure(current.dependencyClosureDigest);
      setDocumentText(current.semanticDocument ?? '');
      setMode(current.semanticDocument === undefined ? 'DIGESTS' : 'DOCUMENT');
    }
    setLoaded(true);
  }, [actor, lease.state, revision]);
  const authority = useQuery({
    queryKey: ['policy-composer-authority', ...scope],
    queryFn: ({ signal }) => loadEventVersionAction(actor, signal),
    retry: false,
  });
  const policy = useQuery({
    queryKey: ['policy-composer-set', ...scope, policySetId],
    queryFn: ({ signal }) => policyRead(actor, policySetId, signal),
    retry: false,
  });
  async function advanceOriginal(
    original: SavedPolicyAuthorState,
    operation: PolicyAuthorOperation,
  ) {
    validatePolicyAuthorOperation(operation, original);
    if (
      operation.state !== 'SUCCEEDED' ||
      operation.truthState !== 'SUCCESS' ||
      !operation.resourceRef
    ) {
      setMessage(
        `The original operation is ${operation.state}. Check it again before creating another version.`,
      );
      return;
    }
    const versionId = await confirmPolicyAuthorVersion(
      actor,
      original,
      operation,
      AbortSignal.timeout(15_000),
    );
    if (!available() || !archiveConfirmedPolicyAuthor(actor, original, versionId))
      throw Error('Original confirmation could not be retained');
    setMessage('The original version is confirmed. It is not active.');
    setRevision((v) => v + 1);
  }
  async function checkOriginal() {
    if (running.current || !saved?.createOperationId || !available()) return;
    running.current = true;
    setBusy(true);
    setMessage('Checking the original operation…');
    try {
      const operation = await readPolicyAuthorOperation(actor, saved, AbortSignal.timeout(15_000));
      if (!available() || JSON.stringify(readSavedPolicy(actor)) !== JSON.stringify(saved))
        throw Error('Original changed');
      await advanceOriginal(saved, operation);
    } catch {
      setMessage(
        'The original operation or its version could not be confirmed. The saved request remains unchanged.',
      );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function submit() {
    if (
      running.current ||
      !available() ||
      !authority.data ||
      !policy.data ||
      (saved?.createIdempotencyKey && !(saved.createRejectionTraceId && correcting)) ||
      (saved && saved.policySetId !== policySetId)
    )
      return;
    let draft: SavedPolicyAuthorState;
    try {
      const rejectedCreates = [...(saved?.rejectedCreates ?? [])];
      if (saved?.createRejectionTraceId && saved.createIdempotencyKey && correcting) {
        if (rejectedCreates.length >= 16) throw Error('Retained rejection history is full');
        rejectedCreates.push({
          key: saved.createIdempotencyKey,
          body: createBody(saved),
          traceId: saved.createRejectionTraceId,
        });
      }
      draft = {
        policySetId,
        semanticVersion,
        normalizedPolicyDigest: normalized,
        dependencyClosureDigest: closure,
        policyVersionId: '',
        createIdempotencyKey: `policy-create-version-${uuidV7()}`,
        ...(rejectedCreates.length ? { rejectedCreates } : {}),
        ...(mode === 'DOCUMENT' ? { semanticDocument: documentText } : {}),
      };
      if (!savedPolicyAuthorState(draft)) throw Error('Invalid draft');
      const input = JSON.parse(createBody(draft));
      if (mode === 'DOCUMENT') z.record(z.string(), z.unknown()).parse(input.semanticDocument);
      if (saved?.policyVersionId && createBody(saved) === createBody(draft))
        throw Error('This exact version was already saved');
      if (saved?.createRejectionTraceId && createBody(saved) === createBody(draft))
        throw Error('Correct the rejected input first');
    } catch {
      setMessage('Enter a valid version and source. The document must be a JSON object.');
      return;
    }
    running.current = true;
    setBusy(true);
    setMessage('Checking current authoring authority…');
    let persisted = false;
    try {
      const previousRaw = localStorage.getItem(policyAuthorStorageKey);
      if (JSON.stringify(readSavedPolicy(actor)) !== JSON.stringify(saved))
        throw Error('Saved work changed');
      const [freshAuthority, freshPolicy] = await Promise.all([
        authority.refetch(),
        policy.refetch(),
      ]);
      if (
        freshAuthority.isError ||
        freshPolicy.isError ||
        !freshAuthority.data ||
        freshAuthority.data.actionIntentDigest !== authority.data.actionIntentDigest ||
        !freshPolicy.data ||
        !available() ||
        localStorage.getItem(policyAuthorStorageKey) !== previousRaw
      )
        throw Error('Authority or saved work changed');
      draft = { ...draft, createActionDigest: freshAuthority.data.actionIntentDigest };
      if (!writeSavedPolicy(actor, draft, previousRaw))
        throw Error('Original request could not be saved');
      persisted = true;
      setCorrecting(false);
      setSaved(draft);
      const body = createBody(draft),
        original = JSON.stringify(draft);
      const rawOperation = await invokePolicyCommand(
        'create-version',
        freshAuthority.data,
        JSON.parse(body),
        `urn:openpc:participant:${actor.participantId}`,
        draft.createIdempotencyKey!,
        async () => {
          await verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15_000));
          if (!available() || JSON.stringify(readSavedPolicy(actor)) !== original)
            throw Error('Original changed');
        },
      );
      const operation = validatePolicyAuthorOperation(rawOperation, draft);
      if (!available() || JSON.stringify(readSavedPolicy(actor)) !== original)
        throw Error('Original changed');
      const retained = { ...draft, createOperationId: operation.operationId };
      if (
        !writeSavedPolicy(actor, retained, JSON.stringify({ actor, value: draft })) ||
        JSON.stringify(readSavedPolicy(actor)) !== JSON.stringify(retained)
      )
        throw Error('Original operation could not be saved');
      setSaved(retained);
      await advanceOriginal(retained, operation);
    } catch (error) {
      if (
        persisted &&
        error instanceof RejectedPolicyDocument &&
        available() &&
        JSON.stringify(readSavedPolicy(actor)) === JSON.stringify(draft) &&
        writeSavedPolicy(
          actor,
          { ...draft, createRejectionTraceId: error.traceId },
          JSON.stringify({ actor, value: draft }),
        )
      ) {
        setSaved({ ...draft, createRejectionTraceId: error.traceId });
        setMessage(
          'The original policy document was rejected before creation. Its rejection remains saved.',
        );
      } else
        setMessage(
          persisted
            ? 'The result is unknown. Keep the original request and reconcile it with the owner before trying again.'
            : 'Authoring readiness or the saved work changed. Nothing new was submitted.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  if (
    lease.state === 'checking' ||
    authority.isLoading ||
    policy.isLoading ||
    (!loaded && lease.state === 'held')
  )
    return (
      <DetailsSkeleton
        labels={['Policy set', 'Authoring authority', 'Original request']}
        status="Checking policy authoring…"
      />
    );
  if (lease.state !== 'held')
    return (
      <Box className="state">
        <h2>Authoring is unavailable in this tab</h2>
        <p>Close another policy authoring tab or check browser coordination.</p>
        <Button className="secondary" onClick={lease.retry}>
          Check again
        </Button>
      </Box>
    );
  if (policy.isError)
    return (
      <Box className="state">
        <h2>Policy authoring is not ready here</h2>
        <p>The policy set could not be read. Saved work has not changed.</p>
        <Button
          className="secondary"
          onClick={() => {
            void policy.refetch();
          }}
        >
          Check again
        </Button>
      </Box>
    );
  if (conflict)
    return (
      <Box className="rounded-lg border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-5">
        <h2>Saved policy work needs attention</h2>
        <p className="mt-2 text-sm">
          The existing record belongs to another context or could not be read. It remains unchanged.
        </p>
        {message ? (
          <Text role="status" className="mt-3 text-sm">
            {message}
          </Text>
        ) : null}
      </Box>
    );
  const pending = Boolean(
      saved?.createIdempotencyKey && !(saved.createRejectionTraceId && correcting),
    ),
    wrongSet = Boolean(saved && saved.policySetId !== policySetId);
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/policies/sets/${id}`}>Policy set</BackLink>
      <h1>Author policy version</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Prepare an immutable composed policy version. Simulation, approval and activation happen
        separately.
      </Text>
      <Box className="my-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        The source defines the complete policy; it is not automatically merged with existing event
        or RPC contributions.
      </Box>
      <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <h2>{policy.data?.name ?? 'Policy set'}</h2>
        <div className="mt-3 text-sm">
          <CopyValue value={policySetId} label="policy set" />
        </div>
        {pending || wrongSet ? (
          <Box className="mt-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm">
            <Text>
              {wrongSet
                ? 'Saved policy work belongs to another policy set. Continue or reconcile it before starting this version.'
                : saved?.createRejectionTraceId
                  ? 'A rejected original is retained. Correct the input to prepare a new request; its rejection history will be preserved.'
                  : 'An original request is pending. Reconcile it with the owner before creating another.'}
            </Text>
            {pending && !saved?.createRejectionTraceId && !saved?.createOperationId ? (
              <Text className="mt-3">
                The existing service cannot look up this original by request key. Keep the saved
                request and reconcile it with the owner before submitting again.
              </Text>
            ) : null}
            {pending && !wrongSet && (saved?.createOperationId || saved?.createRejectionTraceId) ? (
              <Flex className="mt-3 flex-wrap justify-end gap-2">
                {saved.createOperationId ? (
                  <Button
                    className="secondary"
                    disabled={busy}
                    onClick={() => void checkOriginal()}
                  >
                    Check original request
                  </Button>
                ) : null}
                {saved.createRejectionTraceId ? (
                  <Button className="secondary" disabled={busy} onClick={() => setCorrecting(true)}>
                    Correct details
                  </Button>
                ) : null}
              </Flex>
            ) : null}
          </Box>
        ) : null}
        <div className="grid gap-x-4 md:grid-cols-2">
          <FloatingInput
            label="Semantic version"
            required
            value={semanticVersion}
            disabled={busy || pending || wrongSet}
            onChange={(e) => setSemanticVersion(e.target.value)}
          />
          <div className="my-4">
            <FloatingChakraSelect
              label="Policy source"
              placeholder="Choose a policy source"
              required
              value={mode}
              disabled={busy || pending || wrongSet}
              options={[
                { value: 'DIGESTS', label: 'Admitted artifact digests' },
                { value: 'DOCUMENT', label: 'Typed semantic document' },
              ]}
              onChange={(value) => setMode(value as typeof mode)}
            />
          </div>
        </div>
        {mode === 'DIGESTS' ? (
          <>
            <Text className="mt-3 text-sm text-[var(--ui-muted)]">
              The artifact must already be admitted for this exact policy set and semantic version.
            </Text>
            <FloatingInput
              label="Normalized policy digest"
              required
              value={normalized}
              disabled={busy || pending || wrongSet}
              onChange={(e) => setNormalized(e.target.value)}
            />
            <FloatingInput
              label="Dependency closure digest"
              required
              value={closure}
              disabled={busy || pending || wrongSet}
              onChange={(e) => setClosure(e.target.value)}
            />
          </>
        ) : (
          <div className="[&_textarea]:min-h-56 [&_textarea]:font-mono">
            <FloatingTextarea
              label="Typed semantic document"
              required
              value={documentText}
              disabled={busy || pending || wrongSet}
              onChange={(e) => setDocumentText(e.target.value)}
            />
          </div>
        )}
        {!authority.data ? (
          <Text className="text-sm text-[var(--ui-warning)]">
            Version creation authority is unavailable.
          </Text>
        ) : null}
        {saved?.policyVersionId ? (
          <Text className="mt-3 text-sm text-[var(--ui-muted)]">
            Saved version:{' '}
            <Link href={`/policies/versions/${saved.policyVersionId}`}>
              {saved.policyVersionId}
            </Link>
          </Text>
        ) : null}
        {message ? (
          <Text role="status" className="mt-3 text-sm">
            {message}
          </Text>
        ) : null}
        <Flex className="mt-6 justify-end">
          <Button
            className="primary"
            disabled={busy || pending || wrongSet || !authority.data}
            onClick={() => void submit()}
          >
            Create immutable version
          </Button>
        </Flex>
      </Box>
    </Box>
  );
}
