'use client';
import { useEffect, useRef, useState, type SetStateAction } from 'react';
import {
  contractDraft,
  contractDraftKey,
  type ContractDraft,
  type ContractDraftKind,
} from './contract-draft';
import { sameSimulationActor, type SimulationActor } from './event-simulation';

/** Drafts remain bound to their author; never delete or replace a foreign or malformed draft. */
export function useContractDraft(
  actor: SimulationActor,
  kind: ContractDraftKind,
  held: () => boolean,
) {
  const key = contractDraftKey(kind),
    current = useRef<ContractDraft | null>(null),
    lastRaw = useRef<string | null | undefined>(undefined);
  const [draft, setDraft] = useState<ContractDraft | null>(null);
  const [loaded, setLoaded] = useState(false),
    [error, setError] = useState(''),
    [resetCount, setResetCount] = useState(0);
  useEffect(() => {
    try {
      const raw = localStorage.getItem(key);
      const value =
        raw === null ? { actor, values: {}, reason: '' } : contractDraft.parse(JSON.parse(raw));
      if (!sameSimulationActor(value.actor, actor))
        throw Error('Draft belongs to another workspace');
      lastRaw.current = raw;
      current.current = value;
      setDraft(value);
    } catch {
      setError(
        'A saved contract draft could not be opened in this workspace. Preserve it and return to its original session.',
      );
    }
    setLoaded(true);
  }, [key]);
  function write(next: ContractDraft) {
    if (!current.current || !held() || !sameSimulationActor(current.current.actor, actor)) return;
    try {
      const existing = localStorage.getItem(key);
      if (existing !== lastRaw.current) throw Error('Draft changed');
      const raw = JSON.stringify(next);
      localStorage.setItem(key, raw);
      if (localStorage.getItem(key) !== raw) throw Error('Draft was not saved');
      lastRaw.current = raw;
      current.current = next;
      setDraft(next);
      setError('');
    } catch {
      setError(
        'The draft could not be saved safely. Keep this page open and resolve the saved original.',
      );
    }
  }
  function setValues(update: SetStateAction<Record<string, string>>) {
    const value = current.current;
    if (!value) return;
    write({ ...value, values: typeof update === 'function' ? update(value.values) : update });
  }
  function setReason(reason: string) {
    if (current.current) write({ ...current.current, reason });
  }
  function clear() {
    const value = current.current;
    if (!value || !held() || !sameSimulationActor(value.actor, actor)) return false;
    try {
      const raw = localStorage.getItem(key);
      if (raw !== lastRaw.current) throw Error('Draft changed');
      localStorage.removeItem(key);
      if (localStorage.getItem(key) !== null) throw Error('Draft retained');
      lastRaw.current = null;
      const empty = { actor, values: {}, reason: '' };
      current.current = empty;
      setDraft(empty);
      setResetCount((value) => value + 1);
      setError('');
      return true;
    } catch {
      setError('The draft could not be cleared safely.');
      return false;
    }
  }
  return { draft, loaded, error, resetCount, setValues, setReason, clear };
}
