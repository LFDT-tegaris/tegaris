'use client';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { policySetCreationPresent } from './policy-set-custody';
import { usePolicyComposerLease } from './use-workflow-lease';
import { policySetDraftOperation } from '../../../packages/security-kernel/src/configuration-operations';
import { policySetSchema } from './workbench-shared/lib/policy-set-contract';
import { operationResponseSchema } from '../../../services/control-api/src/configuration/resource-contracts';
import type { PolicyWorkflowActorBinding } from './event-authoring-storage';
import { eventActorKey, eventActorSchema } from './workbench-shared/lib/event-contracts';
import {
  eventPolicyIdentityRequestSchema,
  type EventEditorDraft,
} from './workbench-shared/components/event-policy/editor-draft';

/** Identity creation and version creation remain separate owner operations.
 * The existing event draft custodies the one original identity request. */
export function useEventPolicyIdentity(
  actor: PolicyWorkflowActorBinding,
  draft: EventEditorDraft,
  loaded: boolean,
  update: (change: Partial<EventEditorDraft>) => boolean,
) {
  const composerLease = usePolicyComposerLease();
  const actorKey = eventActorKey(actor);
  const selectedId = draft.policySetId || draft.policySetCreation?.policySetId;
  const [read, setRead] = useState<{
    key: string;
    policy?: { id: string; name: string };
    error?: string;
  }>();
  const [attempt, setAttempt] = useState(0);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const current = useRef(draft);
  current.current = draft;
  const running = useRef(false);
  const epoch = useRef(0);
  useEffect(() => {
    epoch.current++;
    return () => {
      epoch.current++;
    };
  }, [actorKey]);
  const readKey = JSON.stringify([actorKey, selectedId, attempt]);
  useEffect(() => {
    if (!loaded || !selectedId) return;
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await fetch(
          `/api/v1/ui/policy-sets?${new URLSearchParams({ policySetId: selectedId })}`,
          { cache: 'no-store', signal: controller.signal },
        );
        if (!response.ok) throw Error();
        const policy = policySetSchema.parse(await response.json());
        if (controller.signal.aborted) return;
        if (
          policy.policySetId !== selectedId ||
          policy.participantId !== `urn:openpc:participant:${actor.participantId}`
        )
          throw Error();
        const latest = current.current;
        const creation = latest.policySetCreation;
        if (creation?.outcome === 'UNKNOWN' && creation.policySetId === selectedId) {
          if (
            !creation.operationId ||
            policy.name !== creation.request.name ||
            (latest.seed?.mode === 'CLONE' && selectedId === latest.seed.source.policySetId)
          )
            throw Error();
          // The POST receipt was retained before this independent owner read.
          if (
            !update({
              policySetId: selectedId,
              policyName: policy.name,
              policySetCreation: { ...creation, outcome: 'ACCEPTED' },
              ...(latest.seed?.mode === 'CLONE' ? { cloneTargetId: selectedId } : {}),
              stage: 'contract',
            })
          ) {
            setStatus(
              'Creation was confirmed, but browser storage could not save the result. Keep this window open.',
            );
          } else
            setStatus(
              'Policy identity created and confirmed. Its version is saved separately at Review.',
            );
        }
        setRead({
          key: readKey,
          policy: { id: selectedId, name: policy.name },
        });
      } catch {
        if (!controller.signal.aborted)
          setRead({
            key: readKey,
            error: 'The policy identity could not be confirmed. Retry the original owner read.',
          });
      }
    })();
    return () => controller.abort();
  }, [actorKey, actor.participantId, selectedId, readKey, loaded, update]);

  async function createOrReconcile() {
    if (running.current || !loaded) return;
    if (!composerLease.isHeld()) {
      setStatus('Policy creation is open in another tab or cannot be safely coordinated.');
      return;
    }
    if (policySetCreationPresent()) {
      setStatus(
        'A saved policy-set request needs attention before creating another policy identity.',
      );
      return;
    }
    const latest = current.current;
    if (latest.policySetId || latest.policySetCreation?.policySetId) {
      setStatus('Confirming the original policy identity…');
      setAttempt((value) => value + 1);
      return;
    }
    const original = latest.policySetCreation;
    const parsed = original
      ? eventPolicyIdentityRequestSchema.safeParse(original.request)
      : eventPolicyIdentityRequestSchema.safeParse({
          name: latest.policyName ?? '',
          reason: latest.reason,
          requestKey: crypto.randomUUID(),
        });
    if (!parsed.success) {
      setStatus('Enter a policy name and reason before continuing.');
      return;
    }
    const intent = original ?? {
      request: parsed.data,
      outcome: 'UNKNOWN' as const,
    };
    // Do not dispatch when the original intent cannot be durably saved locally.
    if (!update({ policySetCreation: intent })) {
      setStatus('Save the original creation request in browser storage before dispatch.');
      return;
    }
    const generation = epoch.current;
    running.current = true;
    setBusy(true);
    setStatus(
      original ? 'Reconciling the original policy creation…' : 'Creating the policy identity…',
    );
    try {
      const sessionResponse = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        credentials: 'same-origin',
        signal: AbortSignal.timeout(15_000),
      });
      const session = eventActorSchema
        .extend({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .parse(sessionResponse.ok ? await sessionResponse.json() : undefined);
      if (generation !== epoch.current || eventActorKey(session) !== actorKey) throw Error();
      if (!composerLease.isHeld() || !update({})) throw Error();
      if (policySetCreationPresent()) throw Error();
      if (original) {
        setStatus(
          'The existing service cannot identify this original by request key. Keep it saved and reconcile it with the owner before another submission.',
        );
        return;
      }
      const response = await fetch('/api/v1/ui/policy-sets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(30_000),
        body: JSON.stringify(intent.request),
      });
      if (!response.ok) throw Error();
      const operation = z
        .object({ operation: operationResponseSchema })
        .parse(await response.json()).operation;
      const currentResponse = await fetch('/api/v1/ui/local-session', {
        cache: 'no-store',
        credentials: 'same-origin',
        signal: AbortSignal.timeout(15_000),
      });
      const currentSession = eventActorSchema
        .extend({
          authenticated: z.literal(true),
          contextMode: z.literal('PARTICIPANT'),
        })
        .parse(currentResponse.ok ? await currentResponse.json() : undefined);
      if (generation !== epoch.current || eventActorKey(currentSession) !== actorKey) return;
      if (
        operation.actionIntentId !== policySetDraftOperation.actionIntentId ||
        operation.idempotencyKey !== `policy-set-${intent.request.requestKey}` ||
        (intent.operationId && operation.operationId !== intent.operationId)
      )
        throw Error();
      if (operation.state !== 'SUCCEEDED' || !operation.resourceRef) {
        if (
          !update({
            policySetCreation: {
              ...intent,
              operationId: operation.operationId,
            },
          })
        )
          throw Error();
        setStatus(
          `The original policy creation is recorded as ${operation.state}. It has not established a policy identity; review it without resubmitting.`,
        );
        return;
      }
      const policySetId = `urn:openpc:policy-set:${operation.resourceRef.slice(-36)}`;
      if (
        !update({
          policySetCreation: {
            ...intent,
            operationId: operation.operationId,
            policySetId,
          },
        })
      )
        throw Error();
      setStatus('Creation recorded. Confirming the policy identity with its owner…');
    } catch {
      if (generation === epoch.current)
        setStatus(
          'Creation is unconfirmed. Reconcile the original request; its name, reason and key are preserved.',
        );
    } finally {
      running.current = false;
      if (generation === epoch.current) setBusy(false);
    }
  }
  const projection = read?.key === readKey ? read : undefined;
  return {
    policy: projection?.policy,
    pending: Boolean(loaded && selectedId && !projection),
    error: projection?.error,
    busy,
    status,
    unconfirmed: draft.policySetCreation?.outcome === 'UNKNOWN',
    createOrReconcile,
  };
}
