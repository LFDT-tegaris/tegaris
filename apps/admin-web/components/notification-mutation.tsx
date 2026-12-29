'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import {
  notificationCommand,
  notificationEndpoint,
  notificationView,
  type NotificationView,
} from '../lib/workbench-shared/lib/notification-workflow';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useNotificationLease } from '../lib/use-workflow-lease';
import { notificationCustodyKey as key } from '../lib/notification-custody';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { CopyValue } from './copy-value';

const actions = {
  CREATE: 'ACT-NOTIFICATIONS_CREATE_RESOURCE-V1',
  ACKNOWLEDGE: 'ACT-NOTIFICATION_UPDATE_ACKNOWLEDGE-V1',
} as const;
const legacyKey = 'openpc:notification-request:v1';
const originalSchema = z.strictObject({
  actor: simulationActor,
  request: notificationCommand,
  operationId: z.uuidv7().optional(),
});
type Original = z.infer<typeof originalSchema>;
type Binding = Extract<NotificationView, { kind: 'LIST' | 'DETAIL' }>;
function stored() {
  const raw = localStorage.getItem(key);
  return raw !== null ? originalSchema.parse(JSON.parse(raw)) : null;
}
function exact(original: Original) {
  const found = stored();
  return found !== null && JSON.stringify(found) === JSON.stringify(original);
}
function bound(view: NotificationView, actor: SimulationActor, actorKey: string) {
  return (
    view.actorKey === actorKey &&
    view.actor.participantId === actor.participantId &&
    view.actor.privacyDomainId === actor.privacyDomainId
  );
}
function operationMatches(view: Extract<NotificationView, { kind: 'OPERATION' }>, saved: Original) {
  return (
    bound(view, saved.actor, saved.request.actorKey) &&
    view.operation.idempotencyKey === `workbench-notification-${saved.request.requestKey}` &&
    view.operation.actionIntentId === actions[saved.request.command] &&
    !!view.operation.resourceRef?.startsWith('urn:openpc:resource:') &&
    (saved.request.command === 'CREATE' ||
      view.operation.resourceRef === saved.request.notificationRef)
  );
}

export function NotificationMutation({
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
  const lease = useNotificationLease();
  const active = useRef(false),
    running = useRef(false),
    noticeTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const [saved, setSaved] = useState<Original | null | undefined>(undefined),
    [loaded, setLoaded] = useState(false),
    [busy, setBusy] = useState(false),
    [showBusy, setShowBusy] = useState(false),
    [message, setMessage] = useState('');
  const [severity, setSeverity] = useState('INFO'),
    [resource, setResource] = useState(''),
    [messageKey, setMessageKey] = useState(''),
    [reason, setReason] = useState(''),
    [operationId, setOperationId] = useState('');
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
  async function read(params: URLSearchParams) {
    const response = await fetch(`${notificationEndpoint}?${params}`, { cache: 'no-store' });
    const value = notificationView.parse(response.ok ? await response.json() : undefined);
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    return value;
  }
  async function reconcile(original: Original, id: string) {
    if (!lease.isHeld() || !sameSimulationActor(actor, original.actor) || !exact(original))
      throw Error('Original changed');
    const result = await read(
      new URLSearchParams({
        view: 'OPERATION',
        actorKey: original.request.actorKey,
        operationId: id,
      }),
    );
    if (
      result.kind !== 'OPERATION' ||
      result.operation.operationId !== id ||
      !operationMatches(result, original) ||
      !exact(original) ||
      !lease.isHeld()
    )
      throw Error('Operation mismatch');
    if (!original.operationId) {
      original = { ...original, operationId: id };
      localStorage.setItem(key, JSON.stringify(original));
      if (!exact(original)) throw Error('Original not retained');
      if (active.current) setSaved(original);
    }
    if (result.operation.state !== 'SUCCEEDED' || result.operation.truthState !== 'SUCCESS') {
      if (active.current)
        setMessage(
          `The original operation is ${result.operation.state}; its current result is ${result.operation.truthState}. No new request was sent.`,
        );
      return;
    }
    const detail = await read(
      new URLSearchParams({
        view: 'DETAIL',
        actorKey: original.request.actorKey,
        notificationRef: result.operation.resourceRef!,
      }),
    );
    if (
      detail.kind !== 'DETAIL' ||
      !bound(detail, actor, original.request.actorKey) ||
      detail.notification.notificationId !== result.operation.resourceRef ||
      detail.notification.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      BigInt(detail.notification.revision) < BigInt(result.operation.revision) ||
      (original.request.command === 'CREATE' &&
        (detail.notification.severity !== original.request.severity ||
          detail.notification.resourceRef !== original.request.resourceRef ||
          detail.notification.messageKey !== original.request.messageKey)) ||
      (original.request.command === 'ACKNOWLEDGE' &&
        detail.notification.state !== 'ACKNOWLEDGED') ||
      !exact(original) ||
      !lease.isHeld()
    )
      throw Error('Notification not confirmed');
    localStorage.removeItem(key);
    if (localStorage.getItem(key) !== null) throw Error('Original not cleared');
    if (active.current) {
      setSaved(null);
      setResource('');
      setMessageKey('');
      setReason('');
      setMessage(
        'The original operation succeeded and its notification was read back. Recorded metadata does not establish delivery.',
      );
      refresh();
    }
  }
  async function check() {
    if (running.current || !own || !saved || !lease.isHeld()) return;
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
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (running.current || saved !== null || !lease.isHeld() || !showForm) return;
    const common = {
      actorKey: binding.actorKey,
      requestKey: crypto.randomUUID(),
      reason: reason.trim(),
    };
    const candidate =
      binding.kind === 'LIST'
        ? {
            ...common,
            command: 'CREATE',
            severity,
            resourceRef: resource.trim() || null,
            messageKey: messageKey.trim(),
          }
        : {
            ...common,
            command: 'ACKNOWLEDGE',
            notificationRef: binding.notification.notificationId,
            expectedRevision: binding.notification.revision,
            etag: binding.etag,
          };
    const parsed = notificationCommand.safeParse(candidate);
    if (!parsed.success) {
      setMessage('Check the required fields and use a valid resource reference.');
      return;
    }
    running.current = true;
    setBusy(true);
    setMessage('');
    let original: Original | undefined;
    try {
      if (stored() || sessionStorage.getItem(legacyKey) !== null) throw Error('Original exists');
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      if (binding.kind === 'DETAIL') {
        const current = await read(
          new URLSearchParams({
            view: 'DETAIL',
            actorKey: binding.actorKey,
            notificationRef: binding.notification.notificationId,
          }),
        );
        if (
          current.kind !== 'DETAIL' ||
          !bound(current, actor, binding.actorKey) ||
          current.notification.notificationId !== binding.notification.notificationId ||
          current.notification.participantId !== `urn:openpc:participant:${actor.participantId}` ||
          current.notification.revision !== binding.notification.revision ||
          current.notification.state === 'ACKNOWLEDGED' ||
          current.etag !== binding.etag
        )
          throw Error('Record changed');
      }
      if (
        !active.current ||
        !lease.isHeld() ||
        stored() ||
        sessionStorage.getItem(legacyKey) !== null
      )
        throw Error('Context changed');
      original = { actor, request: parsed.data };
      localStorage.setItem(key, JSON.stringify(original));
      if (!exact(original)) throw Error('Original not saved');
      setSaved(original);
      const response = await fetch(notificationEndpoint, {
        method: 'POST',
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(parsed.data),
      });
      const result = notificationView.parse(response.ok ? await response.json() : undefined);
      if (
        !lease.isHeld() ||
        !exact(original) ||
        result.kind !== 'OPERATION' ||
        !operationMatches(result, original)
      )
        throw Error('Unconfirmed operation');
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
            ? 'The original request is unconfirmed. Check the same operation before another action.'
            : 'The request could not be prepared in the current workspace.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  const disabled = !loaded || saved !== null || busy || lease.state !== 'held';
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
              ? 'An original notification request remains saved. Check its operation before another action.'
              : 'An original notification request belongs to another context and remains saved.'}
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
                  disabled={busy || lease.state !== 'held'}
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
            ? 'This browser cannot safely coordinate notification actions.'
            : 'Notification actions are open in another new-UI tab.'}
        </Text>
      )}
      {message && (
        <Text role="status" className="mb-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {showForm && (
        <form
          onSubmit={(event) => void submit(event)}
          className={createPage ? 'w-full' : 'max-w-[760px]'}
        >
          {createPage ? (
            <>
              <div className="grid grid-cols-1 gap-x-4 sm:grid-cols-2">
                <Box className="pt-4">
                  <FloatingChakraSelect
                    label="Severity"
                    placeholder="Select severity"
                    required
                    value={severity}
                    onChange={setSeverity}
                    options={['INFO', 'WARNING', 'ERROR', 'CRITICAL'].map((value) => ({
                      value,
                      label: value,
                    }))}
                  />
                </Box>
                <FloatingInput
                  label="Message key"
                  required
                  value={messageKey}
                  onChange={(event) => setMessageKey(event.target.value)}
                />
              </div>
              <FloatingInput
                label="Resource reference"
                value={resource}
                onChange={(event) => setResource(event.target.value)}
              />
            </>
          ) : (
            <Text className="text-sm text-[var(--ui-muted)]">
              Acknowledgement changes the recorded state. It does not establish delivery.
            </Text>
          )}
          <FloatingTextarea
            label={createPage ? 'Reason' : 'Acknowledgement reason'}
            required
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
          <Flex className="justify-end">
            <Button
              type="submit"
              className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
              disabled={
                disabled ||
                (binding.kind === 'DETAIL' && binding.notification.state === 'ACKNOWLEDGED')
              }
            >
              {createPage ? 'Create notification' : 'Acknowledge'}
            </Button>
          </Flex>
        </form>
      )}
      <Text className="mt-4 text-sm text-[var(--ui-muted)]">
        Close older Workbench tabs for this work before continuing; they do not share this screen’s
        coordination.
      </Text>
    </Box>
  );
}
