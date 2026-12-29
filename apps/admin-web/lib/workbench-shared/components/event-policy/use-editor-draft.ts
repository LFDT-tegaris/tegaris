'use client';
import { useCallback, useEffect, useRef, useState } from 'react';
import { eventActorKey } from '../../lib/event-contracts';
import {
  eventPolicyEditorStorageKey,
  readBoundPolicyState,
  writeBoundPolicyState,
  type PolicyWorkflowActorBinding,
} from '../policy-workflow-storage';
import {
  eventEditorDraftMaximumBytes,
  emptyEventEditorDraft,
  eventEditorDraftSchema,
  type EventEditorDraft,
} from './editor-draft';
import type { EventAuthoringSeed } from './authoring-seed';
import { nextEventVersion } from './authoring-seed';
export const validEventEditorDraft = (value: unknown): value is EventEditorDraft =>
  new TextEncoder().encode(JSON.stringify(value)).byteLength <= eventEditorDraftMaximumBytes &&
  eventEditorDraftSchema.safeParse(value).success;
export function useEventEditorDraft(
  actor: PolicyWorkflowActorBinding,
  seed?: EventAuthoringSeed,
  resume = false,
) {
  const [value, setValue] = useState(emptyEventEditorDraft);
  const [loaded, setLoaded] = useState(false);
  const [warning, setWarning] = useState('');
  const current = useRef(value);
  const update = useCallback(
    (change: Partial<EventEditorDraft>) => {
      const next = { ...current.current, ...change };
      current.current = next;
      setValue(next);
      const persisted =
        new TextEncoder().encode(JSON.stringify(next)).byteLength <= eventEditorDraftMaximumBytes &&
        writeBoundPolicyState(eventPolicyEditorStorageKey, actor, next);
      setWarning(
        persisted
          ? ''
          : 'This draft is available in this window, but browser storage could not save it. Keep this window open.',
      );
      return persisted;
    },
    [actor],
  );
  useEffect(() => {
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
    if (!resume || seed) writeBoundPolicyState(eventPolicyEditorStorageKey, actor, next);
  }, [eventActorKey(actor), seed, resume]);
  return { value, loaded, warning, update };
}
