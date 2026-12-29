'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import type { AuthorizedAction } from '@openpc/ui-shell';
import { eventPolicyVersionSubmissionSchema as eventPolicyVersionDraftSchema } from '../../../services/module-registry/src/event-policy-contract';
import { invokePolicyCommand, RejectedPolicyDocument } from './workbench-shared/lib/policy-command';
import { uuidV7 } from './workbench-shared/lib/uuid-v7';
import { eventActorKey, eventActorSchema } from './workbench-shared/lib/event-contracts';
import {
  eventVersionOperationSchema,
  eventVersionReferenceSchema as versionRef,
  EventVersionReadUnavailable,
  assertOriginalEventVersionOperation,
  readEventVersionOperation,
  verifySavedEventVersion,
} from './workbench-shared/components/event-policy/version-readback';
import {
  eventPolicyAuthorStorageKey,
  policyWorkflowPrivacyRevision,
  eventPolicyStateConflict,
  readBoundPolicyState,
  writeBoundPolicyState,
  clearBoundPolicyState,
  type PolicyWorkflowActorBinding,
} from './event-authoring-storage';

const summarySchema = z.strictObject({
  policyName: z.string(),
  roleName: z.string(),
  contractName: z.string(),
  address: z.string(),
  chainId: z.string(),
  events: z.array(z.string()),
});
export type EventVersionSummary = z.infer<typeof summarySchema>;
const maximumIntentBytes = 1_048_576;
const intentSchema = z.strictObject({
  body: z.string().max(maximumIntentBytes),
  key: z.string().regex(/^event-policy-version-[0-9a-f-]{36}$/u),
  outcome: z.enum(['UNKNOWN', 'ACCEPTED', 'REJECTED']),
  summary: summarySchema,
  operationId: z.uuidv7().optional(),
  versionRef: versionRef.optional(),
  rejectionTraceId: z.uuid().optional(),
});
type Intent = z.infer<typeof intentSchema>;
export function validEventVersionIntent(value: unknown): value is Intent {
  const result = intentSchema.safeParse(value);
  if (!result.success || (result.data.outcome === 'ACCEPTED' && !result.data.versionRef))
    return false;
  try {
    return eventPolicyVersionDraftSchema.safeParse(JSON.parse(result.data.body)).success;
  } catch {
    return false;
  }
}

/** One original intent at a time. Unknown outcomes retain their exact body/key;
 * accepted/rejected work must be acknowledged before the next version begins. */
export function useEventVersionCommand(
  actor: PolicyWorkflowActorBinding,
  action?: AuthorizedAction,
  isCustodyHeld: () => boolean = () => false,
  custodyState: string = 'unavailable',
) {
  const [intent, setIntent] = useState<Intent>();
  const [busy, setBusy] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [custodyConflict, setCustodyConflict] = useState(false);
  const [storageRevision, setStorageRevision] = useState(0);
  const [status, setStatus] = useState('');
  const running = useRef(false);
  const generation = useRef(0);
  const savedRaw = useRef<string | null>(null);
  const actorKey = eventActorKey(actor);
  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key === eventPolicyAuthorStorageKey || event.key === null)
        setStorageRevision((value) => value + 1);
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, []);
  useEffect(() => {
    generation.current += 1;
    setLoaded(false);
    const conflict = eventPolicyStateConflict(
      eventPolicyAuthorStorageKey,
      actor,
      validEventVersionIntent,
    );
    let raw: string | null = null;
    let stable = true;
    try {
      raw = localStorage.getItem(eventPolicyAuthorStorageKey);
    } catch {
      stable = false;
    }
    const saved = readBoundPolicyState(eventPolicyAuthorStorageKey, actor, validEventVersionIntent);
    try {
      stable &&= localStorage.getItem(eventPolicyAuthorStorageKey) === raw;
    } catch {
      stable = false;
    }
    savedRaw.current = raw;
    setCustodyConflict(conflict || !stable);
    setIntent(saved);
    setLoaded(isCustodyHeld() && !conflict && stable);
    return () => {
      generation.current += 1;
    };
  }, [actorKey, custodyState, isCustodyHeld, storageRevision]);
  function persist(value: Intent) {
    const saved = writeBoundPolicyState(
      eventPolicyAuthorStorageKey,
      actor,
      value,
      validEventVersionIntent,
      savedRaw.current,
    );
    if (saved) {
      savedRaw.current = JSON.stringify({ actor, value });
      setIntent(value);
    }
    return saved;
  }
  async function send(
    draft?: z.infer<typeof eventPolicyVersionDraftSchema>,
    summary?: EventVersionSummary,
    retryRejected = false,
  ) {
    if (eventPolicyStateConflict(eventPolicyAuthorStorageKey, actor, validEventVersionIntent)) {
      setCustodyConflict(true);
      setLoaded(false);
      setStatus(
        'The saved event request belongs to another context or could not be read. It has been preserved.',
      );
      return;
    }
    if (
      (!action && (!intent || retryRejected)) ||
      !isCustodyHeld() ||
      running.current ||
      (intent && intent.outcome !== 'UNKNOWN' && !(retryRejected && intent.outcome === 'REJECTED'))
    )
      return;
    const capturedGeneration = generation.current;
    const privacy = policyWorkflowPrivacyRevision();
    const current = () =>
      generation.current === capturedGeneration &&
      policyWorkflowPrivacyRevision() === privacy &&
      isCustodyHeld();
    let original = intent;
    const checkingSavedAttempt = Boolean(original && !retryRejected);
    if (retryRejected) {
      // Only the confirmed precommit rejection permits this explicit retry.
      // Preserve the original serialized intent/key and rejection correlation.
      if (
        !original ||
        original.outcome !== 'REJECTED' ||
        !original.rejectionTraceId ||
        original.operationId
      )
        return;
      original = { ...original, outcome: 'UNKNOWN' };
    }
    if (!original) {
      const parsed = eventPolicyVersionDraftSchema.safeParse(draft);
      if (!parsed.success || !summary) {
        setStatus('Complete the event policy and review its inputs first.');
        return;
      }
      const body = JSON.stringify(parsed.data);
      if (new TextEncoder().encode(body).length > maximumIntentBytes) {
        setStatus('The event policy exceeds the command size limit.');
        return;
      }
      original = {
        body,
        key: `event-policy-version-${uuidV7()}`,
        outcome: 'UNKNOWN',
        summary: summarySchema.parse(summary),
      };
    }
    if (!persist(original)) {
      setStatus(
        checkingSavedAttempt
          ? 'The saved event request changed or could not be stored. No new request was sent; reconcile the original with its owner.'
          : 'The original intent could not be stored in this browser. No version request was sent. Restore browser storage before continuing.',
      );
      return;
    }
    running.current = true;
    setBusy(true);
    setStatus('Reconciling the original version at its policy owner…');
    try {
      const body = eventPolicyVersionDraftSchema.parse(JSON.parse(original.body));
      const recheck = async () => {
        const response = await fetch('/api/v1/ui/local-session', {
          cache: 'no-store',
          credentials: 'same-origin',
        });
        const session = eventActorSchema
          .extend({
            authenticated: z.literal(true),
            contextMode: z.literal('PARTICIPANT'),
          })
          .parse(response.ok ? await response.json() : undefined);
        if (!current() || eventActorKey(session) !== actorKey)
          throw new Error('Original context changed');
        const selected = await fetch(
          `/api/v1/ui/policy-sets?${new URLSearchParams({ policySetId: body.policySetId })}`,
          { cache: 'no-store' },
        );
        const resource = z
          .object({
            policySetId: z.literal(body.policySetId),
            participantId: z.literal(`urn:openpc:participant:${actor.participantId}`),
          })
          .safeParse(selected.ok ? await selected.json() : undefined);
        if (!current() || !resource.success) throw new Error('Original policy set unavailable');
      };
      await recheck();
      let result: unknown;
      if (checkingSavedAttempt) {
        if (!original.operationId) {
          setStatus(
            'The existing service cannot identify this original by request key. Keep it saved and reconcile it with the owner before another submission.',
          );
          return;
        }
        result = await readEventVersionOperation(actor, original.operationId);
      } else {
        if (!action) throw new Error('Version creation authority unavailable');
        result = await invokePolicyCommand(
          'create-version',
          action,
          body,
          `urn:openpc:participant:${actor.participantId}`,
          original.key,
          recheck,
        );
      }
      if (!current()) return;
      let operation = eventVersionOperationSchema.parse(result);
      assertOriginalEventVersionOperation(operation, original.key, original.operationId);
      original = { ...original, operationId: operation.operationId };
      if (!persist(original)) throw new Error('Original operation checkpoint unavailable');
      // A committed version command initially acknowledges ACCEPTED. Follow its
      // recorded operation once; later continuation reads this same ID only.
      if (operation.state === 'ACCEPTED' || operation.state === 'RUNNING') {
        operation = await readEventVersionOperation(actor, operation.operationId);
        if (!current()) return;
        assertOriginalEventVersionOperation(operation, original.key, original.operationId);
      }
      if (operation.resourceRef && operation.state === 'SUCCEEDED') {
        try {
          await verifySavedEventVersion(actor, operation.resourceRef, body);
        } catch (error) {
          if (!(error instanceof EventVersionReadUnavailable)) throw error;
          if (!current()) return;
          if (
            !persist({
              ...original,
              outcome: 'ACCEPTED',
              versionRef: operation.resourceRef,
            })
          )
            throw new Error('Original operation checkpoint unavailable');
          setStatus(
            'Version creation is confirmed at its owner. Current event details are unavailable; reload the saved version before simulation or release.',
          );
          return;
        }
        if (!current()) return;
        if (
          !persist({
            ...original,
            outcome: 'ACCEPTED',
            versionRef: operation.resourceRef,
          })
        )
          throw new Error('Original operation checkpoint unavailable');
        setStatus(
          'Immutable event policy version created. Simulate the actual reader, then request independent approval and activate its release.',
        );
      } else {
        if (!persist(original)) throw new Error('Original operation checkpoint unavailable');
        setStatus(
          `The original operation is recorded as ${operation.state}. Review it before submitting another version.`,
        );
      }
    } catch (error) {
      if (!current()) return;
      if (error instanceof RejectedPolicyDocument) {
        if (
          !persist({
            ...original,
            outcome: 'REJECTED',
            rejectionTraceId: error.traceId,
          })
        ) {
          setStatus(
            'The saved event request changed or could not be stored. Keep this window open and reconcile the original with its owner.',
          );
          return;
        }
        setStatus(
          'The owner confirmed rejection before version creation. Review the inputs before preparing a corrected version.',
        );
      } else if (
        error instanceof Error &&
        error.message === 'Original operation checkpoint unavailable'
      )
        setStatus(
          'The saved event request changed or could not be stored. Keep this window open and reconcile the original with its owner.',
        );
      else
        setStatus(
          'The original outcome remains unresolved. Its exact input and key are retained; reconcile it without creating replacement work.',
        );
    } finally {
      running.current = false;
      if (current()) setBusy(false);
    }
  }
  function beginNext() {
    if (!isCustodyHeld() || !intent || intent.outcome === 'UNKNOWN' || running.current)
      return false;
    if (!clearBoundPolicyState(eventPolicyAuthorStorageKey, actor, intent)) {
      setStatus(
        'The saved request changed or could not be read. Review its original state before continuing.',
      );
      return false;
    }
    savedRaw.current = null;
    setIntent(undefined);
    setStatus(
      'Prepare the next immutable version. Previously accepted versions remain at their owner.',
    );
    return true;
  }
  return {
    intent,
    loaded,
    custodyConflict,
    busy,
    status,
    send,
    beginNext,
    refreshCustody: () => setStorageRevision((value) => value + 1),
  };
}
