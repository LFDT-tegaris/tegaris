'use client';
import { Box, Button, Collapsible, Flex, Heading, Text } from '@chakra-ui/react';
import { ChevronDown } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import {
  endpointCommand,
  endpointMutation,
  endpointOperationMatches,
  endpointView,
  notificationEndpointWorkbench,
  type EndpointView,
} from '../lib/workbench-shared/lib/notification-endpoint-workflow';
import { canonicalJson } from '../../../services/module-registry/src/domain/canonical-json';
import {
  governedMakerVerificationPresent,
  performGovernedMakerStepUp,
} from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useEndpointLease } from '../lib/use-workflow-lease';
import { endpointCustodyKey as key } from '../lib/endpoint-custody';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';

const savedSchema = z.strictObject({
  actor: simulationActor,
  request: endpointMutation,
  operationId: z.uuidv7().optional(),
});
type Saved = z.infer<typeof savedSchema>;
type Binding = Extract<EndpointView, { kind: 'LIST' | 'DETAIL' }>;
type Review = Extract<EndpointView, { kind: 'CREATE_REVIEW' | 'UPDATE_REVIEW' }>;
type Choices = Extract<EndpointView, { kind: 'REPLACEMENTS' }>;
const legacyKey = 'openpc:notification-endpoint-request:v1';
function stored() {
  const raw = localStorage.getItem(key);
  return raw !== null ? savedSchema.parse(JSON.parse(raw)) : null;
}
function exact(value: Saved) {
  const found = stored();
  return found !== null && JSON.stringify(found) === JSON.stringify(value);
}
function bound(value: EndpointView, actor: SimulationActor, actorKey: string) {
  return (
    value.actorKey === actorKey &&
    value.actor.participantId === actor.participantId &&
    value.actor.privacyDomainId === actor.privacyDomainId
  );
}
async function hash(value: unknown) {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalJson(value)),
  );
  return (
    'sha256:' +
    Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  );
}
async function validReview(review: Review, actor: SimulationActor) {
  const request = review.request;
  const body =
    request.command === 'CREATE'
      ? {
          actionIntentId: review.stepUp.actionIntentId,
          actionIntentDigest: review.stepUp.actionIntentDigest,
          participantId: `urn:openpc:participant:${actor.participantId}`,
          channel: request.channel,
          destinationRef: request.destinationRef,
          arbitraryEgress: false,
          reason: request.reason,
        }
      : {
          actionIntentId: review.stepUp.actionIntentId,
          actionIntentDigest: review.stepUp.actionIntentDigest,
          expectedRevision: request.expectedRevision,
          replacementDigest: request.replacementDigest,
          reason: request.reason,
        };
  return (
    bound(review, actor, request.actorKey) &&
    review.stepUp.resourceId ===
      (request.command === 'CREATE' ? request.requestKey : request.endpointRef.slice(-36)) &&
    review.stepUp.resourceDigest === request.candidateDigest &&
    (await hash(body)) === request.candidateDigest
  );
}
export function EndpointMutation({
  actor,
  binding,
  createPage,
  showForm,
  refresh,
}: {
  actor: SimulationActor;
  binding: Binding;
  createPage: boolean;
  showForm: boolean;
  refresh: () => void;
}) {
  const verificationBlocked = useGovernedMakerVerification();
  const lease = useEndpointLease();
  const active = useRef(false),
    running = useRef(false),
    noticeTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const [saved, setSaved] = useState<Saved | null | undefined>(undefined),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [showBusy, setShowBusy] = useState(false),
    [message, setMessage] = useState('');
  const [channel, setChannel] = useState('WEBHOOK'),
    [destination, setDestination] = useState(''),
    [reason, setReason] = useState(''),
    [replacementReason, setReplacementReason] = useState(''),
    [replacement, setReplacement] = useState(''),
    [operationId, setOperationId] = useState('');
  const [review, setReview] = useState<Review>(),
    [choices, setChoices] = useState<Choices>();
  useEffect(() => {
    active.current = true;
    try {
      setSaved(stored());
    } catch {
      setSaved(undefined);
    }
    setLoaded(true);
    return () => {
      active.current = false;
    };
  }, []);
  useEffect(() => {
    if (lease.state === 'held' || lease.state === 'unavailable') {
      if (noticeTimer.current) clearTimeout(noticeTimer.current);
      noticeTimer.current = undefined;
      setShowBusy(false);
    } else if (lease.state === 'busy' && !noticeTimer.current)
      noticeTimer.current = setTimeout(() => setShowBusy(true), 1500);
  }, [lease.state]);
  useEffect(
    () => () => {
      if (noticeTimer.current) clearTimeout(noticeTimer.current);
    },
    [],
  );
  const own =
    !!saved &&
    sameSimulationActor(saved.actor, actor) &&
    saved.request.actorKey === binding.actorKey;
  async function get(params: URLSearchParams) {
    const response = await fetch(`${notificationEndpointWorkbench}?${params}`, {
      cache: 'no-store',
    });
    const value = endpointView.parse(response.ok ? await response.json() : undefined);
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    return value;
  }
  async function post(input: unknown, retainOperationFirst = false) {
    const response = await fetch(notificationEndpointWorkbench, {
      method: 'POST',
      cache: 'no-store',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    });
    const value = endpointView.parse(response.ok ? await response.json() : undefined);
    if (!retainOperationFirst)
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    return value;
  }
  async function currentDetail() {
    if (binding.kind !== 'DETAIL') throw Error('No selected endpoint');
    const value = await get(
      new URLSearchParams({
        view: 'DETAIL',
        actorKey: binding.actorKey,
        endpointRef: binding.endpoint.notificationEndpointId,
      }),
    );
    if (
      value.kind !== 'DETAIL' ||
      !bound(value, actor, binding.actorKey) ||
      value.endpoint.notificationEndpointId !== binding.endpoint.notificationEndpointId ||
      value.endpoint.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      value.endpoint.revision !== binding.endpoint.revision ||
      value.etag !== binding.etag
    )
      throw Error('Endpoint changed');
    return value;
  }
  async function reconcile(original: Saved, id: string) {
    if (!lease.isHeld() || !sameSimulationActor(original.actor, actor) || !exact(original))
      throw Error('Original changed');
    const result = await get(
      new URLSearchParams({
        view: 'OPERATION',
        actorKey: original.request.actorKey,
        operationId: id,
      }),
    );
    if (
      result.kind !== 'OPERATION' ||
      result.operation.operationId !== id ||
      !bound(result, actor, original.request.actorKey) ||
      !endpointOperationMatches(result.operation, original.request) ||
      !exact(original) ||
      !lease.isHeld()
    )
      throw Error('Operation mismatch');
    if (!original.operationId) {
      original = { ...original, operationId: id };
      localStorage.setItem(key, JSON.stringify(original));
      if (!exact(original)) throw Error('Original not saved');
      if (active.current) setSaved(original);
    }
    if (result.operation.state !== 'SUCCEEDED' || result.operation.truthState !== 'SUCCESS') {
      if (active.current)
        setMessage(
          `The original operation is ${result.operation.state}; its current result is ${result.operation.truthState}. No new request was sent.`,
        );
      return;
    }
    if (!result.operation.resourceRef) throw Error('No endpoint reference');
    const detail = await get(
      new URLSearchParams({
        view: 'DETAIL',
        actorKey: original.request.actorKey,
        endpointRef: result.operation.resourceRef,
      }),
    );
    if (
      detail.kind !== 'DETAIL' ||
      !bound(detail, actor, original.request.actorKey) ||
      detail.endpoint.notificationEndpointId !== result.operation.resourceRef ||
      detail.endpoint.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      BigInt(detail.endpoint.revision) < BigInt(result.operation.revision) ||
      !exact(original) ||
      !lease.isHeld()
    )
      throw Error('Endpoint not confirmed');
    if (
      original.request.command === 'CREATE' &&
      detail.endpoint.revision === '1' &&
      (detail.endpoint.state !== 'DISABLED' ||
        detail.endpoint.channel !== original.request.channel ||
        detail.endpoint.destinationRef !== original.request.destinationRef)
    )
      throw Error('Created endpoint mismatch');
    if (
      original.request.command === 'UPDATE' &&
      detail.endpoint.revision === result.operation.revision &&
      !['DISABLED', 'QUARANTINED'].includes(detail.endpoint.state)
    )
      throw Error('Replacement state mismatch');
    localStorage.removeItem(key);
    if (localStorage.getItem(key) !== null) throw Error('Original not cleared');
    if (active.current) {
      setSaved(null);
      setReview(undefined);
      setChoices(undefined);
      setReason('');
      setReplacementReason('');
      setDestination('');
      setReplacement('');
      setMessage(
        'The original operation succeeded and its endpoint was read back. Recorded state alone does not establish delivery.',
      );
      refresh();
    }
  }
  async function check() {
    if (running.current || !own || !saved || !lease.isHeld() || governedMakerVerificationPresent())
      return;
    const id = saved.operationId ?? operationId.trim();
    if (!z.uuidv7().safeParse(id).success) {
      setMessage(
        'Enter the original operation ID. If it was not returned, preserve the request and do not submit a replacement.',
      );
      return;
    }
    running.current = true;
    setBusy(true);
    try {
      await reconcile(saved, id);
    } catch {
      if (active.current)
        setMessage(
          'The original operation could not be confirmed. Its saved request remains unchanged.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function replacements() {
    if (binding.kind !== 'DETAIL' || running.current || saved !== null || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    try {
      await currentDetail();
      const value = await get(
        new URLSearchParams({
          view: 'REPLACEMENTS',
          actorKey: binding.actorKey,
          endpointRef: binding.endpoint.notificationEndpointId,
        }),
      );
      if (
        value.kind !== 'REPLACEMENTS' ||
        !bound(value, actor, binding.actorKey) ||
        value.choices.notificationEndpointId !== binding.endpoint.notificationEndpointId ||
        value.choices.revision !== binding.endpoint.revision ||
        !lease.isHeld()
      )
        throw Error('Replacement changed');
      setChoices(value);
      setMessage(
        value.choices.items.length
          ? 'Select a replacement for the displayed revision.'
          : 'No replacements are available for this revision.',
      );
    } catch {
      if (active.current)
        setMessage('Replacement choices could not be confirmed for this endpoint.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function prepare(event: FormEvent) {
    event.preventDefault();
    if (running.current || saved !== null || !lease.isHeld()) return;
    const common = {
      actorKey: binding.actorKey,
      requestKey: crypto.randomUUID(),
      reason: (createPage ? reason : replacementReason).trim(),
    };
    const candidate = createPage
      ? {
          ...common,
          command: 'REVIEW_CREATE',
          channel,
          destinationRef: destination.trim(),
          arbitraryEgress: false,
        }
      : binding.kind === 'DETAIL'
        ? {
            ...common,
            command: 'REVIEW_UPDATE',
            endpointRef: binding.endpoint.notificationEndpointId,
            expectedRevision: binding.endpoint.revision,
            etag: binding.etag,
            replacementDigest: replacement,
          }
        : null;
    const parsed = endpointCommand.safeParse(candidate);
    if (
      !parsed.success ||
      (parsed.data.command !== 'REVIEW_CREATE' && parsed.data.command !== 'REVIEW_UPDATE')
    ) {
      setMessage('Check the required fields and select an available replacement.');
      return;
    }
    const input = parsed.data;
    if (
      input.command === 'REVIEW_UPDATE' &&
      (!choices ||
        !choices.choices.items.some((item) => item.replacementDigest === input.replacementDigest))
    ) {
      setMessage('Select a current replacement.');
      return;
    }
    running.current = true;
    setBusy(true);
    setMessage('');
    setReview(undefined);
    try {
      if (stored() || sessionStorage.getItem(legacyKey) !== null) throw Error('Original exists');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (binding.kind === 'DETAIL') await currentDetail();
      const value = await post(input);
      if (
        !active.current ||
        !lease.isHeld() ||
        (value.kind !== 'CREATE_REVIEW' && value.kind !== 'UPDATE_REVIEW') ||
        value.request.requestKey !== input.requestKey ||
        value.request.actorKey !== input.actorKey ||
        value.request.reason !== input.reason ||
        !(await validReview(value, actor))
      )
        throw Error('Review changed');
      if (
        input.command === 'REVIEW_CREATE' &&
        (value.kind !== 'CREATE_REVIEW' ||
          value.request.channel !== input.channel ||
          value.request.destinationRef !== input.destinationRef)
      )
        throw Error('Create changed');
      if (
        input.command === 'REVIEW_UPDATE' &&
        (value.kind !== 'UPDATE_REVIEW' ||
          value.request.endpointRef !== input.endpointRef ||
          value.request.expectedRevision !== input.expectedRevision ||
          value.request.etag !== input.etag ||
          value.request.replacementDigest !== input.replacementDigest ||
          !choices?.choices.items.some(
            (item) =>
              item.replacementDigest === value.choice.replacementDigest &&
              item.channel === value.choice.channel &&
              item.destinationRef === value.choice.destinationRef,
          ))
      )
        throw Error('Replacement changed');
      setReview(value);
    } catch {
      if (active.current) setMessage('The exact endpoint review could not be confirmed.');
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function submitReview() {
    if (!review || running.current || saved !== null || !lease.isHeld()) return;
    running.current = true;
    setBusy(true);
    setMessage('');
    let original: Saved | undefined;
    let dispatched = false;
    try {
      if (
        stored() ||
        sessionStorage.getItem(legacyKey) !== null ||
        !(await validReview(review, actor))
      )
        throw Error('Original or review changed');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (binding.kind === 'DETAIL') await currentDetail();
      if (
        !active.current ||
        !lease.isHeld() ||
        stored() ||
        sessionStorage.getItem(legacyKey) !== null
      )
        throw Error('Context changed');
      original = { actor, request: review.request };
      localStorage.setItem(key, JSON.stringify(original));
      if (!exact(original)) throw Error('Original not saved');
      setSaved(original);
      const proofOriginal = original;
      await performGovernedMakerStepUp({
        actor,
        originalRef: review.request.requestKey,
        candidateDigest: review.request.candidateDigest,
        step: review.stepUp,
        isCurrent: () => active.current && lease.isHeld() && exact(proofOriginal),
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000)),
      });
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (binding.kind === 'DETAIL') await currentDetail();
      if (
        !active.current ||
        !lease.isHeld() ||
        !exact(original) ||
        !(await validReview(review, actor))
      )
        throw Error('Review changed');
      dispatched = true;
      const result = await post(review.request, true);
      if (
        result.kind !== 'OPERATION' ||
        !bound(result, actor, original.request.actorKey) ||
        !endpointOperationMatches(result.operation, original.request) ||
        !lease.isHeld() ||
        !exact(original)
      )
        throw Error('Unconfirmed operation');
      original = { ...original, operationId: result.operation.operationId };
      localStorage.setItem(key, JSON.stringify(original));
      if (!exact(original)) throw Error('Original changed');
      setSaved(original);
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      await reconcile(original, result.operation.operationId);
    } catch {
      if (original && !dispatched && !governedMakerVerificationPresent() && lease.isHeld()) {
        try {
          if (!exact(original)) throw Error('Original changed');
          localStorage.removeItem(key);
          if (localStorage.getItem(key) !== null) throw Error('Original retained');
          if (active.current) {
            setSaved(null);
            setMessage('The endpoint change was not sent. Review it before continuing.');
          }
        } catch {
          if (active.current) setMessage('The saved endpoint request could not be cleared safely.');
        }
      } else if (active.current)
        setMessage(
          original
            ? 'The original request is unconfirmed. Check the same operation before another action.'
            : 'The endpoint request could not be prepared in the current workspace.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  async function verify(event: FormEvent) {
    event.preventDefault();
    if (binding.kind !== 'DETAIL' || running.current || saved !== null || !lease.isHeld()) return;
    const parsed = endpointMutation.safeParse({
      command: 'VERIFY',
      actorKey: binding.actorKey,
      requestKey: crypto.randomUUID(),
      endpointRef: binding.endpoint.notificationEndpointId,
      expectedRevision: binding.endpoint.revision,
      etag: binding.etag,
      reason: reason.trim(),
    });
    if (!parsed.success) {
      setMessage('Provide a verification reason.');
      return;
    }
    running.current = true;
    setBusy(true);
    setMessage('');
    let original: Saved | undefined;
    try {
      if (stored() || sessionStorage.getItem(legacyKey) !== null) throw Error('Original exists');
      const current = await currentDetail();
      if (
        !['ACTIVE', 'DISABLED'].includes(current.endpoint.state) ||
        !active.current ||
        !lease.isHeld() ||
        stored() ||
        sessionStorage.getItem(legacyKey) !== null
      )
        throw Error('Endpoint changed');
      original = { actor, request: parsed.data };
      localStorage.setItem(key, JSON.stringify(original));
      if (!exact(original)) throw Error('Original not saved');
      setSaved(original);
      const result = await post(parsed.data, true);
      if (
        result.kind !== 'OPERATION' ||
        !bound(result, actor, original.request.actorKey) ||
        !endpointOperationMatches(result.operation, original.request) ||
        !exact(original) ||
        !lease.isHeld()
      )
        throw Error('Unconfirmed');
      original = { ...original, operationId: result.operation.operationId };
      localStorage.setItem(key, JSON.stringify(original));
      if (!exact(original)) throw Error('Original changed');
      setSaved(original);
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      await reconcile(original, result.operation.operationId);
    } catch {
      if (active.current)
        setMessage(
          original
            ? 'The original verification is unconfirmed. Check the same operation before another action.'
            : 'The verification could not be prepared for this endpoint.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  const disabled =
    !loaded || saved !== null || busy || verificationBlocked || lease.state !== 'held';
  if (!showForm && (!loaded || (saved === null && !message))) return null;
  return (
    <Box className="mt-7 border-t border-[var(--ui-border)] pt-5">
      {saved && (
        <Box
          role="status"
          className="mb-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]"
        >
          <Text>
            {own
              ? 'An original endpoint request remains saved. Check its operation before another action.'
              : 'An original endpoint request belongs to another context and remains saved.'}
          </Text>
          <Box className="mt-2">
            <CopyValue value={saved.request.requestKey} label="original request ID" />
          </Box>
          {own && (
            <>
              <FloatingInput
                label="Original operation ID"
                value={saved.operationId ?? operationId}
                disabled={!!saved.operationId}
                onChange={(event) => setOperationId(event.target.value)}
              />
              <Flex className="justify-end">
                <Button
                  variant="outline"
                  className="cursor-pointer"
                  disabled={busy || verificationBlocked || lease.state !== 'held'}
                  onClick={() => void check()}
                >
                  Check original operation
                </Button>
              </Flex>
            </>
          )}
        </Box>
      )}
      {loaded && saved === undefined && (
        <Text className="mb-4 text-sm text-[var(--ui-warning)]">
          Saved work could not be read safely. Preserve it before continuing.
        </Text>
      )}
      {(lease.state === 'unavailable' || (lease.state !== 'held' && showBusy)) && (
        <Text className="mb-4 text-sm text-[var(--ui-warning)]">
          {lease.state === 'unavailable'
            ? 'This browser cannot safely coordinate endpoint actions.'
            : 'Endpoint actions are open in another new-UI tab.'}
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {message && (
        <Text role="status" className="mb-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {showForm &&
        (review ? (
          <Box className="max-w-[1000px]">
            <Heading as="h2" className="mb-3 text-lg font-medium">
              Review endpoint candidate
            </Heading>
            <dl className="m-0">
              <DetailRow label="Channel" help="The channel in this exact candidate.">
                {review.kind === 'CREATE_REVIEW' ? review.request.channel : review.choice.channel}
              </DetailRow>
              <DetailRow label="Destination" help="The owner reference in this exact candidate.">
                <CopyValue
                  value={
                    review.kind === 'CREATE_REVIEW'
                      ? review.request.destinationRef
                      : review.choice.destinationRef
                  }
                  label="destination"
                />
              </DetailRow>
              <DetailRow label="Reason" help="The reason recorded in this exact candidate.">
                {review.request.reason}
              </DetailRow>
              <DetailRow
                label="Candidate digest"
                help="The exact candidate bound to authentication."
              >
                <CopyValue value={review.request.candidateDigest} label="candidate digest" />
              </DetailRow>
            </dl>
            <Text className="mt-4 text-sm text-[var(--ui-muted)]">
              Fresh authentication is required. Endpoint metadata does not establish delivery.
            </Text>
            <Flex className="mt-4 justify-end gap-2">
              <Button
                variant="outline"
                className="cursor-pointer"
                disabled={busy || !!saved}
                onClick={() => setReview(undefined)}
              >
                Back
              </Button>
              <Button
                className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                disabled={disabled}
                onClick={() => void submitReview()}
              >
                Authenticate and {review.kind === 'CREATE_REVIEW' ? 'create' : 'update'}
              </Button>
            </Flex>
          </Box>
        ) : createPage ? (
          <form className="w-full" onSubmit={(event) => void prepare(event)}>
            <Box className="pt-4">
              <FloatingChakraSelect
                label="Channel"
                placeholder="Select channel"
                required
                value={channel}
                onChange={setChannel}
                options={['WEBHOOK', 'EMAIL', 'OPERATIONS_QUEUE'].map((value) => ({
                  value,
                  label: value.replaceAll('_', ' '),
                }))}
              />
            </Box>
            <FloatingInput
              label="Destination reference"
              required
              value={destination}
              onChange={(event) => setDestination(event.target.value)}
            />
            <FloatingTextarea
              label="Reason"
              required
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            />
            <Flex className="justify-end">
              <Button
                type="submit"
                className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                disabled={disabled}
              >
                Review endpoint
              </Button>
            </Flex>
          </form>
        ) : binding.kind === 'DETAIL' ? (
          <Box className="max-w-[760px]">
            <Heading as="h2" className="mb-3 text-lg font-medium">
              Endpoint actions
            </Heading>
            <Text className="text-sm text-[var(--ui-muted)]">
              Verification and replacement use the displayed revision. A replacement requires fresh
              authentication.
            </Text>
            <form onSubmit={(event) => void verify(event)}>
              <FloatingTextarea
                label="Reason"
                required
                value={reason}
                onChange={(event) => setReason(event.target.value)}
              />
              <Flex className="justify-end">
                <Button
                  type="submit"
                  variant="outline"
                  className="cursor-pointer"
                  disabled={disabled || !['ACTIVE', 'DISABLED'].includes(binding.endpoint.state)}
                >
                  Verify endpoint
                </Button>
              </Flex>
            </form>
            <Collapsible.Root className="mt-4">
              <Collapsible.Trigger asChild>
                <Button variant="ghost" className="cursor-pointer text-[var(--ui-link)]">
                  Replace destination <ChevronDown size={15} />
                </Button>
              </Collapsible.Trigger>
              <Collapsible.Content className="-mx-1.5 px-1.5">
                <Text className="mb-3 text-sm text-[var(--ui-muted)]">
                  Choices are informational and do not authorize the change.
                </Text>
                <Button
                  variant="outline"
                  className="cursor-pointer"
                  disabled={disabled || binding.endpoint.state === 'RETIRED'}
                  onClick={() => void replacements()}
                >
                  Load replacement choices
                </Button>
                {choices && (
                  <form onSubmit={(event) => void prepare(event)} className="mt-4">
                    <FloatingChakraSelect
                      label="Replacement"
                      placeholder="Select replacement"
                      required
                      value={replacement}
                      onChange={setReplacement}
                      options={choices.choices.items.map((item) => ({
                        value: item.replacementDigest,
                        label: `${item.channel} · ${item.destinationRef}`,
                      }))}
                    />
                    <FloatingTextarea
                      label="Replacement reason"
                      required
                      value={replacementReason}
                      onChange={(event) => setReplacementReason(event.target.value)}
                    />
                    <Flex className="justify-end">
                      <Button
                        type="submit"
                        className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                        disabled={disabled || !replacement}
                      >
                        Review replacement
                      </Button>
                    </Flex>
                  </form>
                )}
              </Collapsible.Content>
            </Collapsible.Root>
          </Box>
        ) : null)}
      <Text className="mt-4 text-sm text-[var(--ui-muted)]">
        Close older Workbench tabs for this work before continuing; they do not share this screen’s
        coordination.
      </Text>
    </Box>
  );
}
