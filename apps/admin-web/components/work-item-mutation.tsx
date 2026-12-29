'use client';

import { Box, Button, Collapsible, Flex, Heading, Text } from '@chakra-ui/react';
import { ChevronDown } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import {
  workItemActions,
  workItemCommand,
  workItemEndpoint,
  workItemView,
  type WorkItemView,
} from '../lib/workbench-shared/lib/work-item-workflow';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useWorkItemLease } from '../lib/use-workflow-lease';
import { workItemCustodyKey as custodyKey } from '../lib/work-item-custody';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { CopyValue } from './copy-value';

const legacyKey = 'openpc:work-item-request:v1';
const originalSchema = z.strictObject({
  actor: simulationActor,
  request: workItemCommand,
  operationId: z.uuidv7().optional(),
});
type Original = z.infer<typeof originalSchema>;
type Binding = Extract<WorkItemView, { kind: 'LIST' | 'DETAIL' }>;
function stored() {
  const raw = localStorage.getItem(custodyKey);
  return raw !== null ? originalSchema.parse(JSON.parse(raw)) : null;
}
function sameOriginal(value: Original) {
  const next = stored();
  return next !== null && JSON.stringify(next) === JSON.stringify(value);
}
function matchesActor(value: WorkItemView, actor: SimulationActor, key: string) {
  return (
    value.actorKey === key &&
    value.actor.participantId === actor.participantId &&
    value.actor.privacyDomainId === actor.privacyDomainId &&
    value.actor.principalRef === `urn:openpc:resource:${actor.principalId}`
  );
}
function matchesOperation(value: Extract<WorkItemView, { kind: 'OPERATION' }>, saved: Original) {
  return (
    matchesActor(value, saved.actor, saved.request.actorKey) &&
    value.operation.idempotencyKey === `workbench-work-item-${saved.request.requestKey}` &&
    value.operation.actionIntentId === workItemActions[saved.request.command] &&
    !!value.operation.resourceRef?.startsWith('urn:openpc:resource:') &&
    (saved.request.command === 'CREATE' ||
      value.operation.resourceRef === saved.request.workItemRef)
  );
}
export function WorkItemMutation({
  actor,
  binding,
  refresh,
  showForm,
  createPage,
}: {
  actor: SimulationActor;
  binding: Binding;
  refresh: () => void;
  showForm: boolean;
  createPage: boolean;
}) {
  const lease = useWorkItemLease();
  const active = useRef(false),
    running = useRef(false),
    noticeTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const [saved, setSaved] = useState<Original | null | undefined>(undefined);
  const [loaded, setLoaded] = useState(false);
  const [busy, setBusy] = useState(false),
    [message, setMessage] = useState('');
  const [showBusyNotice, setShowBusyNotice] = useState(false);
  const [kind, setKind] = useState('REMEDIATION'),
    [resource, setResource] = useState(''),
    [assignee, setAssignee] = useState(''),
    [reason, setReason] = useState(''),
    [replacement, setReplacement] = useState(''),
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
      setShowBusyNotice(false);
    } else if (lease.state === 'busy' && !noticeTimer.current) {
      noticeTimer.current = setTimeout(() => setShowBusyNotice(true), 1500);
    }
  }, [lease.state]);
  useEffect(
    () => () => {
      if (noticeTimer.current) clearTimeout(noticeTimer.current);
    },
    [],
  );
  const own =
    saved && sameSimulationActor(saved.actor, actor) && saved.request.actorKey === binding.actorKey;
  async function get(params: URLSearchParams) {
    const response = await fetch(`${workItemEndpoint}?${params}`, { cache: 'no-store' });
    const view = workItemView.parse(response.ok ? await response.json() : undefined);
    await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
    return view;
  }
  async function reconcile(value: Original, id: string) {
    if (!lease.isHeld() || !sameSimulationActor(actor, value.actor) || !sameOriginal(value))
      throw Error('Original changed');
    const view = await get(
      new URLSearchParams({ view: 'OPERATION', actorKey: value.request.actorKey, operationId: id }),
    );
    if (
      view.kind !== 'OPERATION' ||
      view.operation.operationId !== id ||
      !matchesOperation(view, value) ||
      !sameOriginal(value) ||
      !lease.isHeld()
    )
      throw Error('Operation mismatch');
    if (!value.operationId) {
      value = { ...value, operationId: id };
      localStorage.setItem(custodyKey, JSON.stringify(value));
      if (!sameOriginal(value)) throw Error('Original not saved');
      setSaved(value);
    }
    if (view.operation.state !== 'SUCCEEDED' || view.operation.truthState !== 'SUCCESS') {
      setMessage(
        `The original operation is ${view.operation.state}; its current result is ${view.operation.truthState}. No new request was sent.`,
      );
      return;
    }
    const detail = await get(
      new URLSearchParams({
        view: 'DETAIL',
        actorKey: value.request.actorKey,
        workItemRef: view.operation.resourceRef!,
      }),
    );
    if (
      detail.kind !== 'DETAIL' ||
      !matchesActor(detail, actor, value.request.actorKey) ||
      detail.workItem.workItemId !== view.operation.resourceRef ||
      detail.workItem.participantId !== `urn:openpc:participant:${actor.participantId}` ||
      BigInt(detail.workItem.revision) < BigInt(view.operation.revision) ||
      (value.request.command === 'CREATE' &&
        (detail.workItem.kind !== value.request.kind ||
          detail.workItem.resourceRef !== value.request.resourceRef ||
          ((detail.workItem.revision === '1' || value.request.assigneeRef !== null) &&
            detail.workItem.assigneeRef !== value.request.assigneeRef))) ||
      (value.request.command === 'COMPLETE' && detail.workItem.state !== 'COMPLETED') ||
      (value.request.command === 'CLAIM' &&
        !['CLAIMED', 'COMPLETED'].includes(detail.workItem.state)) ||
      !sameOriginal(value) ||
      !lease.isHeld()
    )
      throw Error('Work item not confirmed');
    localStorage.removeItem(custodyKey);
    if (localStorage.getItem(custodyKey) !== null) throw Error('Original not cleared');
    if (active.current) {
      setSaved(null);
      setResource('');
      setAssignee('');
      setReason('');
      setReplacement('');
      setMessage('The original operation succeeded and its work item was read back.');
      refresh();
    }
  }
  async function checkOriginal() {
    if (running.current || !own || !lease.isHeld()) return;
    const id = saved.operationId ?? operationId.trim();
    if (!z.uuidv7().safeParse(id).success) {
      setMessage(
        'Enter the original operation ID to check it. If it was not returned, preserve the original request and do not submit a replacement.',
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
  async function submit(event: FormEvent, command: 'CREATE' | 'UPDATE' | 'CLAIM' | 'COMPLETE') {
    event.preventDefault();
    if (running.current || saved !== null || !lease.isHeld()) return;
    if (
      (command === 'CLAIM' && !canClaim) ||
      (command === 'COMPLETE' && !canComplete) ||
      (command === 'UPDATE' && !canUpdate)
    )
      return;
    const common = {
      actorKey: binding.actorKey,
      requestKey: crypto.randomUUID(),
      reason: reason.trim(),
    };
    const candidate =
      command === 'CREATE'
        ? {
            ...common,
            command,
            kind,
            resourceRef: resource.trim(),
            assigneeRef: assignee.trim() || null,
          }
        : binding.kind === 'DETAIL'
          ? {
              ...common,
              command,
              workItemRef: binding.workItem.workItemId,
              expectedRevision: binding.workItem.revision,
              etag: binding.etag,
              ...(command === 'UPDATE' ? { replacementDigest: replacement.trim() } : {}),
            }
          : null;
    const parsed = workItemCommand.safeParse(candidate);
    if (!parsed.success) {
      setMessage('Check the required fields and use valid owner references.');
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
        const latest = await get(
          new URLSearchParams({
            view: 'DETAIL',
            actorKey: binding.actorKey,
            workItemRef: binding.workItem.workItemId,
          }),
        );
        if (
          latest.kind !== 'DETAIL' ||
          !matchesActor(latest, actor, binding.actorKey) ||
          latest.workItem.workItemId !== binding.workItem.workItemId ||
          latest.workItem.participantId !== `urn:openpc:participant:${actor.participantId}` ||
          latest.workItem.revision !== binding.workItem.revision ||
          latest.etag !== binding.etag
        )
          throw Error('Work item changed');
      }
      if (
        !active.current ||
        !lease.isHeld() ||
        stored() ||
        sessionStorage.getItem(legacyKey) !== null
      )
        throw Error('Context changed');
      original = { actor, request: parsed.data };
      localStorage.setItem(custodyKey, JSON.stringify(original));
      if (!sameOriginal(original)) throw Error('Original not saved');
      setSaved(original);
      const response = await fetch(workItemEndpoint, {
        method: 'POST',
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(parsed.data),
      });
      const result = workItemView.parse(response.ok ? await response.json() : undefined);
      if (
        !lease.isHeld() ||
        !sameOriginal(original) ||
        result.kind !== 'OPERATION' ||
        !matchesOperation(result, original)
      )
        throw Error('Unconfirmed operation');
      original = { ...original, operationId: result.operation.operationId };
      localStorage.setItem(custodyKey, JSON.stringify(original));
      if (!sameOriginal(original)) throw Error('Original changed');
      setSaved(original);
      await verifySessionActor(actor, 'PARTICIPANT', new AbortController().signal);
      await reconcile(original, result.operation.operationId);
    } catch {
      if (active.current)
        setMessage(
          original
            ? 'The original request is unconfirmed. Check that same operation before another action.'
            : 'The request could not be prepared in the current workspace.',
        );
    } finally {
      running.current = false;
      if (active.current) setBusy(false);
    }
  }
  const disabled = saved !== null || busy || lease.state !== 'held';
  const item = binding.kind === 'DETAIL' ? binding.workItem : undefined;
  const currentPrincipal = `urn:openpc:resource:${actor.principalId}`;
  const canClaim =
    item?.state === 'OPEN' && (!item.assigneeRef || item.assigneeRef === currentPrincipal);
  const canComplete = item?.state === 'CLAIMED' && item.assigneeRef === currentPrincipal;
  const canUpdate = item?.state === 'OPEN';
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
              ? 'An original work-item request remains saved. Check its operation before another action.'
              : 'An original work-item request belongs to another context and remains saved.'}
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
                  onClick={() => void checkOriginal()}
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
      {(lease.state === 'unavailable' || (lease.state !== 'held' && showBusyNotice)) && (
        <Text className="mb-4 text-sm text-[var(--ui-warning)]">
          {lease.state !== 'unavailable'
            ? 'Work-item actions are open in another new-UI tab.'
            : 'This browser cannot safely coordinate work-item actions.'}
        </Text>
      )}
      {message && (
        <Text role="status" className="mb-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {showForm && (
        <Collapsible.Root defaultOpen={createPage}>
          {!createPage && (
            <Collapsible.Trigger asChild>
              <Button variant="ghost" className="cursor-pointer text-[var(--ui-link)]">
                {binding.kind === 'LIST' ? 'Create work item' : 'Work item actions'}{' '}
                <ChevronDown size={15} />
              </Button>
            </Collapsible.Trigger>
          )}
          <Collapsible.Content className="-mx-1.5 px-1.5">
            <form
              onSubmit={(event) =>
                void submit(event, binding.kind === 'LIST' ? 'CREATE' : 'UPDATE')
              }
              className={createPage ? 'w-full' : 'max-w-[760px]'}
            >
              {binding.kind === 'LIST' ? (
                <>
                  <div className="grid grid-cols-1 gap-x-4 sm:grid-cols-2">
                    <Box className="pt-4">
                      <FloatingChakraSelect
                        label="Kind"
                        placeholder="Select kind"
                        required
                        value={kind}
                        onChange={setKind}
                        options={[
                          'APPROVAL',
                          'REMEDIATION',
                          'DELIVERY_FAILURE',
                          'FLEET_FAILURE',
                          'EVIDENCE_BACKLOG',
                        ].map((value) => ({ value, label: value.replaceAll('_', ' ') }))}
                      />
                    </Box>
                    <FloatingInput
                      label="Assignee reference"
                      value={assignee}
                      onChange={(event) => setAssignee(event.target.value)}
                    />
                  </div>
                  <FloatingInput
                    label="Resource reference"
                    required
                    value={resource}
                    onChange={(event) => setResource(event.target.value)}
                  />
                </>
              ) : (
                <>
                  <Text className="mt-3 text-sm text-[var(--ui-muted)]">
                    Actions use the exact revision currently displayed. Claiming requires an open
                    item assigned to you or unassigned. Completion requires your claimed item; the
                    owner also checks the claimant. Metadata updates require an open item.
                  </Text>
                  {canUpdate && (
                    <FloatingInput
                      label="Replacement digest for metadata update"
                      value={replacement}
                      onChange={(event) => setReplacement(event.target.value)}
                    />
                  )}
                </>
              )}
              <FloatingTextarea
                label="Reason"
                required
                value={reason}
                onChange={(event) => setReason(event.target.value)}
              />
              <Flex className="flex-wrap justify-end gap-2">
                {binding.kind === 'DETAIL' && (
                  <>
                    <Button
                      type="button"
                      variant="outline"
                      className="cursor-pointer"
                      disabled={disabled || !canClaim}
                      onClick={(event) => void submit(event, 'CLAIM')}
                    >
                      Claim
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      className="cursor-pointer"
                      disabled={disabled || !canComplete}
                      onClick={(event) => void submit(event, 'COMPLETE')}
                    >
                      Complete
                    </Button>
                  </>
                )}
                <Button
                  type="submit"
                  className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                  disabled={disabled || (binding.kind === 'DETAIL' && !canUpdate)}
                >
                  {binding.kind === 'LIST' ? 'Create work item' : 'Update metadata'}
                </Button>
              </Flex>
            </form>
          </Collapsible.Content>
        </Collapsible.Root>
      )}
      <Text className="mt-4 text-sm text-[var(--ui-muted)]">
        Close older Workbench tabs for this work before continuing; they do not share this screen’s
        coordination.
      </Text>
    </Box>
  );
}
