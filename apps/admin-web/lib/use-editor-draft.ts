'use client';
import { useCallback, useEffect, useRef, useState } from 'react';
import { eventActorKey } from './workbench-shared/lib/event-contracts';
import {
  eventPolicyEditorStorageKey,
  readBoundPolicyState,
  writeBoundPolicyState,
  type PolicyWorkflowActorBinding,
} from './event-authoring-storage';
import {
  eventEditorDraftMaximumBytes,
  emptyEventEditorDraft,
  eventEditorDraftSchema,
  type EventEditorDraft,
} from './workbench-shared/components/event-policy/editor-draft';
import type { EventAuthoringSeed } from './workbench-shared/components/event-policy/authoring-seed';
import { nextEventVersion } from './workbench-shared/components/event-policy/authoring-seed';
export const validEventEditorDraft = (value: unknown): value is EventEditorDraft =>
  new TextEncoder().encode(JSON.stringify(value)).byteLength <= eventEditorDraftMaximumBytes &&
  eventEditorDraftSchema.safeParse(value).success;
export function useEventEditorDraft(
  actor: PolicyWorkflowActorBinding,
  seed?: EventAuthoringSeed,
  resume = false,
  isCustodyHeld: () => boolean = () => false,
) {
  const [value, setValue] = useState(emptyEventEditorDraft);
  const [loaded, setLoaded] = useState(false);
  const [custodyReady, setCustodyReady] = useState(false);
  const [warning, setWarning] = useState('');
  const current = useRef(value);
  const savedRaw = useRef<string | null>(null);
  const update = useCallback(
    (change: Partial<EventEditorDraft>) => {
      if (!isCustodyHeld()) {
        setWarning('Event authoring is open elsewhere or browser coordination is unavailable.');
        return false;
      }
      const next = { ...current.current, ...change };
      const persisted =
        new TextEncoder().encode(JSON.stringify(next)).byteLength <= eventEditorDraftMaximumBytes &&
        writeBoundPolicyState(
          eventPolicyEditorStorageKey,
          actor,
          next,
          validEventEditorDraft,
          savedRaw.current,
        );
      if (persisted) {
        savedRaw.current = JSON.stringify({ actor, value: next });
        current.current = next;
        setValue(next);
      }
      setCustodyReady(persisted);
      setWarning(
        persisted
          ? ''
          : 'The saved draft changed or could not be stored. It remains preserved; reopen the original work before continuing.',
      );
      return persisted;
    },
    [actor, isCustodyHeld],
  );
  useEffect(() => {
    let raw: string | null = null;
    let readable = true;
    try {
      raw = localStorage.getItem(eventPolicyEditorStorageKey);
    } catch {
      readable = false;
      setWarning('The saved draft could not be read. It remains preserved.');
    }
    const restored = readBoundPolicyState(
      eventPolicyEditorStorageKey,
      actor,
      validEventEditorDraft,
    );
    const next = seed
      ? {
          ...emptyEventEditorDraft(),
          seed,
          policySetId: seed.mode === 'EDIT' ? seed.source.policySetId : '',
          semanticVersion:
            seed.mode === 'EDIT' ? nextEventVersion(seed.source.semanticVersion) : '1.0.0',
          reason:
            seed.mode === 'EDIT'
              ? 'Revise the selected event contribution.'
              : 'Clone the selected event intent into a new policy.',
          definition: {
            rules: seed.rules,
            role: {
              id: seed.source.roleId.slice(-36),
              roleId: seed.source.roleId,
              label: seed.source.roleName ?? seed.source.roleId,
            },
          },
        }
      : resume
        ? (restored ?? emptyEventEditorDraft())
        : emptyEventEditorDraft();
    current.current = next;
    setValue(next);
    setLoaded(true);
    savedRaw.current = raw;
    try {
      readable &&= localStorage.getItem(eventPolicyEditorStorageKey) === raw;
    } catch {
      readable = false;
    }
    const persisted =
      isCustodyHeld() &&
      readable &&
      (resume && !seed && restored
        ? true
        : raw === null &&
          writeBoundPolicyState(
            eventPolicyEditorStorageKey,
            actor,
            next,
            validEventEditorDraft,
            null,
          ));
    if (persisted && !(resume && !seed && restored))
      savedRaw.current = JSON.stringify({ actor, value: next });
    setCustodyReady(Boolean(persisted));
    if (isCustodyHeld() && !persisted)
      setWarning(
        'The saved browser record belongs to another context or could not be read. It has been preserved; no new draft was stored.',
      );
  }, [eventActorKey(actor), seed, resume]);
  return { value, loaded, custodyReady, warning, update };
}
