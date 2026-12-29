'use client';
import { useEffect, useRef, useState } from 'react';
import { Combobox, Portal, Skeleton, createListCollection } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ChevronDown, Check } from 'lucide-react';
import Link from 'next/link';
import { z } from 'zod';
import {
  loadSimulationAction,
  loadReaderPage,
  sameSimulationActor,
  simulationActor,
  type ReaderChoice,
  type SimulationResult,
} from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { Info } from './info';
import { FloatingInput } from './floating-field';
import { executeSimulation, UnknownSimulationAttempt } from '../lib/simulation-command';
import { FloatingChakraSelect } from './chakra-select';
import { visibilitySimulationRequestSchema } from '../../../services/module-registry/src/event-simulation-contract';
import {
  eventBlockNumberSchema,
  eventPolicyLimits,
} from '../../../services/module-registry/src/event-policy-contract';

type Input = {
  inputIndex: number;
  name: string;
  type: string;
  indexed: boolean;
  hashed: boolean;
  encodings: string[];
};
type Rule = {
  policyId: string;
  signature: string;
  descriptor: { inputs: Input[]; unsupportedReason: string | null } | null;
  filter: { fromBlock?: string };
};
type Sample = { inputIndex: number; encoding: string; value: string };
export function EventSimulation({
  versionId,
  kind,
  events,
  historyStatus,
}: {
  versionId: string;
  kind: 'UPSERT' | 'WITHDRAW';
  events: Rule[];
  historyStatus: string;
}) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const actorScope = actor ? Object.values(actor).join(':') : '';
  const attemptKey = actor
    ? `openpc-simulation-attempt:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}:${versionId}`
    : '';
  const [ruleId, setRuleId] = useState('');
  const [block, setBlock] = useState('0');
  const [values, setValues] = useState<Sample[]>([]);
  const [reader, setReader] = useState<ReaderChoice>();
  const [search, setSearch] = useState('');
  const [readerInput, setReaderInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const readerInputRef = useRef<HTMLInputElement>(null);
  const [readerPlacement, setReaderPlacement] = useState<'top-start' | 'bottom-start'>(
    'bottom-start',
  );
  const [readerMenuHeight, setReaderMenuHeight] = useState(300);
  const [readerOpen, setReaderOpen] = useState(false);
  const [result, setResult] = useState<SimulationResult>();
  const [resultContext, setResultContext] = useState<{
    reader: string;
    event: string;
  }>();
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const [unknown, setUnknown] = useState(false);
  const [showValidation, setShowValidation] = useState(false);
  const [attempt, setAttempt] = useState<{
    requestId: string;
    correlation: string;
  }>();
  const generation = useRef(0);
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(search), 250);
    return () => clearTimeout(timer);
  }, [search]);
  const readersQuery = useQuery({
    queryKey: ['simulation-readers', ...actorKey(session.data), debouncedSearch],
    enabled: Boolean(
      actor && session.data?.authenticated && session.data.contextMode === 'PARTICIPANT',
    ),
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Reader context is unavailable.');
      return loadReaderPage(actor, debouncedSearch, 10, signal);
    },
  });
  const authorityQuery = useQuery({
    queryKey: ['simulation-action-authority', ...actorKey(session.data)],
    enabled: Boolean(
      actor && session.data?.authenticated && session.data.contextMode === 'PARTICIPANT',
    ),
    staleTime: 0,
    queryFn: ({ signal }) => {
      if (!actor) throw Error('Simulation context is unavailable.');
      return loadSimulationAction(actor, signal);
    },
  });
  const action = authorityQuery.isError ? undefined : authorityQuery.data;
  const waitingForSearch = search !== debouncedSearch;
  const readerData = waitingForSearch || readersQuery.isError ? undefined : readersQuery.data;
  const readers = readerData?.items ?? [];
  const hasMoreReaders = Boolean(readerData?.nextCursor);
  const readStatus =
    waitingForSearch || readersQuery.isPending
      ? 'Loading readers…'
      : readersQuery.isError
        ? 'Readers unavailable. Change the search or reload the page.'
        : readers.length
          ? ''
          : 'No current matching reader assignments.';
  const readerKey = (choice: ReaderChoice) =>
    `${choice.assignmentId}:${choice.walletBindingId ?? ''}`;
  const readerLabel = (choice: ReaderChoice) => `${choice.displayLabel} · ${choice.roleName}`;
  const readerItems = readers.map((choice) => ({
    value: readerKey(choice),
    label: readerLabel(choice),
    choice,
  }));
  const readerCollection = createListCollection({
    items:
      reader && !readerItems.some((item) => item.value === readerKey(reader))
        ? [
            ...readerItems,
            {
              value: readerKey(reader),
              label: readerLabel(reader),
              choice: reader,
            },
          ]
        : readerItems,
  });
  const selected = events.find((e) => e.policyId === ruleId);
  const inputs = selected?.descriptor?.inputs.filter((i) => i.indexed) ?? [];
  const invalidBlock = !eventBlockNumberSchema.safeParse(block).success;
  const invalidValue = (value: Sample | undefined, input: Input) =>
    !value ||
    !value.value ||
    new TextEncoder().encode(value.value).length > eventPolicyLimits.inputBytes ||
    !input.encodings.includes(value.encoding) ||
    (['WORD', 'PREHASHED'].includes(value.encoding) && !/^0x[0-9a-f]{64}$/.test(value.value));
  const invalidate = () => {
    generation.current++;
    setResult(undefined);
    setResultContext(undefined);
    setStatus('');
  };
  useEffect(() => {
    generation.current++;
    setResult(undefined);
    setReader(undefined);
    setReaderInput('');
    setSearch('');
    setRuleId('');
    setValues([]);
    setBusy(false);
    setUnknown(false);
    setAttempt(undefined);
    return () => {
      generation.current++;
    };
  }, [actorScope, versionId]);
  async function submit() {
    if (!attemptKey || busy || unknown) return;
    if (!navigator.locks) {
      setStatus(
        'This browser cannot safely coordinate simulation attempts. Use a browser that supports Web Locks.',
      );
      return;
    }
    try {
      await navigator.locks.request(
        `openpc:simulation:${attemptKey}`,
        { ifAvailable: true },
        async (lock) => {
          if (!lock) {
            setStatus(
              'Another tab is processing this simulation. Wait for its result before continuing.',
            );
            return;
          }
          const saved = localStorage.getItem(attemptKey);
          if (saved !== null) {
            setUnknown(true);
            try {
              setAttempt(
                z
                  .object({ requestId: z.string(), correlation: z.string() })
                  .parse(JSON.parse(saved)),
              );
            } catch {
              setAttempt(undefined);
            }
            setStatus(
              'A previous simulation outcome is unknown. Reconcile the original attempt before submitting again.',
            );
            return;
          }
          await submitLocked();
        },
      );
    } catch {
      setStatus(
        'Simulation attempt coordination is unavailable. Your saved attempts have been preserved.',
      );
    }
  }
  async function submitLocked() {
    if (!actor || !action || !selected?.descriptor || !reader || busy || unknown) return;
    if (
      invalidBlock ||
      inputs.some((input) =>
        invalidValue(
          values.find((v) => v.inputIndex === input.inputIndex),
          input,
        ),
      )
    ) {
      setShowValidation(true);
      setStatus('Review the highlighted sample fields.');
      return;
    }
    invalidate();
    const turn = generation.current;
    setBusy(true);
    try {
      const requestBody = {
        policyVersionId: versionId,
        visibilityPolicyId: selected.policyId,
        purpose: 'EVENT_READ',
        dimensions: ['EXISTENCE', 'METADATA', 'PAYLOAD'],
        fields: selected.descriptor.inputs.map((_, index) => `inputs[${index}]`),
        humanIdentitySubjectId: reader.identitySubjectId,
        assignmentId: reader.assignmentId,
        eventSample: { blockNumber: block, values },
      };
      const value = await executeSimulation({
        actor,
        action,
        versionId,
        attemptKey,
        requestBody,
        isCurrent: () => generation.current === turn,
      });
      if (generation.current !== turn) return;
      setResult(value);
      setResultContext({
        reader: reader.displayLabel,
        event: selected.signature,
      });
      setStatus('Simulation completed. It does not grant access.');
    } catch (error) {
      if (generation.current === turn) {
        if (error instanceof UnknownSimulationAttempt) {
          setUnknown(true);
          setAttempt({
            requestId: error.requestId,
            correlation: error.correlation,
          });
          setStatus(
            `Outcome unknown. The original simulation may have completed. Request ${error.requestId}; do not resubmit until reconciled.`,
          );
        } else setStatus(error instanceof Error ? error.message : 'Simulation unavailable.');
      }
    } finally {
      if (generation.current === turn) setBusy(false);
    }
  }
  useEffect(() => {
    if (!actorScope) return;
    try {
      const saved = localStorage.getItem(attemptKey);
      if (saved !== null) {
        setUnknown(true);
        try {
          const value = z
            .object({ requestId: z.string(), correlation: z.string() })
            .parse(JSON.parse(saved));
          setAttempt(value);
        } catch {
          setAttempt(undefined);
        }
        setStatus(
          'A previous simulation outcome is unknown. Reconcile the original attempt before submitting again.',
        );
      }
    } catch {
      setUnknown(true);
      setStatus('Browser storage is unavailable. Preserve existing attempts before continuing.');
    }
  }, [actorScope, versionId]);
  return (
    <div className="block max-w-[1100px]">
      <div>
        <h2>Simulate event visibility</h2>
        <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
          Preview a prospective event for a reader. This saves a simulation; it does not send a
          transaction or grant access.
        </p>
        {kind === 'WITHDRAW' && (
          <p className="my-[18px] border-l-[3px] border-[var(--ui-emphasis-border)] bg-[var(--ui-subtle)] px-4 py-[14px] leading-[1.6] text-[var(--ui-muted)]">
            Select a historical event. Remaining candidate grants determine the prediction.
          </p>
        )}
        {kind === 'WITHDRAW' && historyStatus !== 'AVAILABLE' && (
          <p className="my-[18px] border-l-[3px] border-[var(--ui-emphasis-border)] bg-[var(--ui-subtle)] px-4 py-[14px] leading-[1.6] text-[var(--ui-muted)]">
            Historical event rules are unavailable for simulation.
          </p>
        )}
        <FloatingChakraSelect
          label="Saved event rule"
          placeholder="Choose a saved event"
          required
          value={ruleId}
          disabled={busy || unknown}
          options={events.map((e) => ({
            value: e.policyId,
            label: e.signature + (e.descriptor?.unsupportedReason ? ' · Unsupported' : ''),
            disabled: !e.descriptor || !!e.descriptor.unsupportedReason,
          }))}
          onChange={(id) => {
            invalidate();
            setShowValidation(false);
            setRuleId(id);
            const rule = events.find((x) => x.policyId === id);
            setBlock(rule?.filter.fromBlock ?? '0');
            setValues(
              rule?.descriptor?.inputs
                .filter((x) => x.indexed)
                .map((x) => ({
                  inputIndex: x.inputIndex,
                  encoding: x.encodings[0] ?? 'SCALAR',
                  value: '',
                })) ?? [],
            );
          }}
        />
        {selected?.descriptor && (
          <>
            <section
              className="mt-8 border-t border-[var(--ui-border)] pt-6"
              aria-label="Sample event"
            >
              <h3 className="text-base font-semibold">
                Sample event{' '}
                <Info
                  label="sample event"
                  text="Values describe a prospective log. Indexed values may be hashed or encoded."
                />
              </h3>
              <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
                Enter a prospective block and indexed values to evaluate.
              </p>
              <div className="max-w-[280px]">
                <FloatingInput
                  label="Prospective block"
                  required
                  value={block}
                  inputMode="numeric"
                  maxLength={20}
                  aria-invalid={showValidation && invalidBlock}
                  disabled={busy || unknown}
                  onChange={(e) => {
                    invalidate();
                    setBlock(e.target.value);
                  }}
                />
                {showValidation && invalidBlock && (
                  <p className="-mt-2.5 text-xs text-[var(--ui-error)]">
                    Enter a valid non-negative block number.
                  </p>
                )}
              </div>
              {inputs.map((input) => {
                const value = values.find((v) => v.inputIndex === input.inputIndex);
                const update = (next: Partial<Sample>) => {
                  invalidate();
                  setValues((current) =>
                    current.map((v) => (v.inputIndex === input.inputIndex ? { ...v, ...next } : v)),
                  );
                };
                return (
                  <div
                    className="grid grid-cols-[minmax(0,2fr)_minmax(0,1fr)] gap-3.5"
                    key={input.inputIndex}
                  >
                    <div>
                      <FloatingInput
                        label={`Sample ${input.name || `input ${input.inputIndex + 1}`} (${input.type})`}
                        required
                        value={value?.value ?? ''}
                        maxLength={4096}
                        aria-invalid={showValidation && invalidValue(value, input)}
                        disabled={busy || unknown}
                        onChange={(e) => update({ value: e.target.value })}
                      />
                      {showValidation && invalidValue(value, input) && (
                        <p className="-mt-2.5 text-xs text-[var(--ui-error)]">
                          Enter a valid value for the selected format.
                        </p>
                      )}
                    </div>
                    <div className="my-4">
                      <FloatingChakraSelect
                        label="Value format"
                        placeholder="Choose a format"
                        required
                        value={value?.encoding ?? ''}
                        disabled={busy || unknown}
                        options={input.encodings.map((encoding) => ({
                          value: encoding,
                          label:
                            encoding === 'SCALAR'
                              ? 'ABI value'
                              : encoding === 'WORD'
                                ? 'Encoded ABI topic word'
                                : 'Prehashed indexed value',
                        }))}
                        onChange={(encoding) => update({ encoding })}
                      />
                    </div>
                  </div>
                );
              })}
            </section>
            <h3 className="mt-8 text-base font-semibold">
              Reader{' '}
              <span className="text-[var(--ui-error)]" aria-label="required">
                *
              </span>
            </h3>
            <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
              Select a current human assignment. A wallet is not required.{' '}
              <Link href="/readers" className="text-[var(--ui-link)] hover:underline">
                Browse simulation readers
              </Link>
            </p>
            <Combobox.Root
              collection={readerCollection}
              value={reader ? [readerKey(reader)] : []}
              inputValue={readerInput}
              open={readerOpen}
              disabled={busy || unknown}
              openOnClick
              positioning={{
                sameWidth: true,
                placement: readerPlacement,
                flip: false,
              }}
              onOpenChange={({ open }) => {
                if (open && readerInputRef.current) {
                  const bounds = readerInputRef.current.getBoundingClientRect();
                  const above = bounds.top;
                  const below = window.innerHeight - bounds.bottom;
                  const useTop = below < 300 && above > below;
                  setReaderPlacement(useTop ? 'top-start' : 'bottom-start');
                  setReaderMenuHeight(Math.max(80, Math.min(300, (useTop ? above : below) - 24)));
                }
                setReaderOpen(open);
              }}
              onInputValueChange={({ inputValue }) => setReaderInput(inputValue)}
              onValueChange={({ items }) => {
                const choice = items[0]?.choice;
                if (!choice) return;
                invalidate();
                setReader(choice);
                setReaderInput(readerLabel(choice));
                setSearch('');
              }}
            >
              <Combobox.Control className="relative my-4 flex min-h-[56px] w-full min-w-0 items-end rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] px-3 pt-5 pb-2 text-sm text-[var(--ui-text)] focus-within:outline-3 focus-within:outline-[var(--ui-link)] data-[disabled]:opacity-60">
                <label
                  htmlFor="simulation-reader"
                  className="pointer-events-none absolute top-1.5 left-3 text-xs leading-4 text-[var(--ui-muted)]"
                >
                  Reader <span className="text-[var(--ui-error)]">*</span>
                </label>
                <Combobox.Input
                  ref={readerInputRef}
                  id="simulation-reader"
                  aria-label="Reader"
                  aria-required="true"
                  placeholder="Search reader, role or identity"
                  maxLength={160}
                  onChange={(event) => {
                    const value = event.currentTarget.value;
                    setReaderInput(value);
                    invalidate();
                    setReader(undefined);
                    setSearch(value);
                  }}
                  className="min-w-0 flex-1 border-0 bg-transparent p-0 text-sm outline-none disabled:cursor-not-allowed"
                />
                <Combobox.Trigger
                  aria-label="Show readers"
                  className="cursor-pointer border-0 bg-transparent p-0 text-[var(--ui-muted)] disabled:cursor-not-allowed"
                >
                  <ChevronDown size={17} aria-hidden="true" />
                </Combobox.Trigger>
              </Combobox.Control>
              <Portal>
                <Combobox.Positioner>
                  <Combobox.Content
                    style={{ maxHeight: readerMenuHeight }}
                    className="z-[1000] overflow-auto rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-1.5 shadow-lg"
                  >
                    {readerItems.map((item) => (
                      <Combobox.Item
                        key={item.value}
                        item={item}
                        className="flex cursor-pointer items-center gap-3 rounded px-2.5 py-2.5 text-sm outline-none data-[highlighted]:bg-[var(--ui-subtle)]"
                      >
                        <Combobox.ItemText className="grid min-w-0 gap-0.5">
                          <strong className="truncate" title={item.choice.displayLabel}>
                            {item.choice.displayLabel}
                          </strong>
                          <span
                            className="truncate text-[var(--ui-muted)]"
                            title={item.choice.roleName}
                          >
                            {item.choice.roleName}
                          </span>
                        </Combobox.ItemText>
                        <span
                          className="ml-auto shrink-0 font-mono text-[11px] text-[var(--ui-muted)]"
                          title={item.choice.assignmentId}
                        >
                          …{item.choice.assignmentId.slice(-6)}
                        </span>
                        <Combobox.ItemIndicator>
                          <Check size={16} aria-hidden="true" />
                        </Combobox.ItemIndicator>
                      </Combobox.Item>
                    ))}
                    {readStatus === 'Loading readers…' ? (
                      <div
                        aria-busy="true"
                        aria-label="Loading readers"
                        className="grid gap-3 p-2.5"
                      >
                        <span className="sr-only" role="status">
                          Loading readers…
                        </span>
                        {[0, 1, 2].map((row) => (
                          <Skeleton key={row} aria-hidden="true" className="h-8 w-full rounded" />
                        ))}
                      </div>
                    ) : (
                      readStatus && (
                        <p
                          className="mt-[14px] px-2.5 text-[12px] leading-[1.6] text-[var(--ui-muted)]"
                          role="status"
                        >
                          {readStatus}
                        </p>
                      )
                    )}
                    {hasMoreReaders && (
                      <p className="border-t border-[var(--ui-border)] px-2.5 pt-2 text-xs text-[var(--ui-muted)]">
                        More matches available. Refine your search.
                      </p>
                    )}
                  </Combobox.Content>
                </Combobox.Positioner>
              </Portal>
            </Combobox.Root>
            <div className="flex justify-end">
              <button
                className="primary"
                disabled={!reader || !action || busy || unknown}
                onClick={() => void submit()}
              >
                {busy ? 'Simulating…' : 'Simulate event visibility'}
              </button>
            </div>
          </>
        )}
        {authorityQuery.isError && (
          <p
            className="my-[18px] border-l-[3px] border-[var(--ui-emphasis-border)] bg-[var(--ui-subtle)] px-4 py-[14px] leading-[1.6] text-[var(--ui-muted)]"
            role="status"
          >
            Simulation authority could not be loaded.{' '}
            <button
              type="button"
              className="secondary"
              onClick={() => void authorityQuery.refetch()}
            >
              Retry
            </button>
          </p>
        )}
        {status && (
          <p
            className="my-[18px] border-l-[3px] border-[var(--ui-emphasis-border)] bg-[var(--ui-subtle)] px-4 py-[14px] leading-[1.6] text-[var(--ui-muted)]"
            role="status"
          >
            {status}
          </p>
        )}
        {unknown && (
          <p className="mt-4 text-sm text-[var(--ui-warning)]">
            The existing service cannot look up this simulation by request ID. Keep the original
            references and reconcile the outcome with the owner before submitting again.
          </p>
        )}
        {unknown && attempt && (
          <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
            <summary>Original attempt details</summary>
            <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
              Keep these references to reconcile the original request. The saved attempt stays in
              this browser.
            </p>
            <p>
              <CopyValue label="request ID" value={attempt.requestId} />
            </p>
            <p>
              <CopyValue label="correlation ID" value={attempt.correlation} />
            </p>
          </details>
        )}
        {result && (
          <section
            className="mt-6 rounded-lg border border-[var(--ui-border)] p-5"
            aria-live="polite"
          >
            <h3>Simulation result</h3>
            <p className="mt-3 font-semibold">
              {result.evaluation.truthState === 'SUCCESS' &&
              result.evaluation.permissions.includes('VISIBILITY')
                ? 'Predicted allowed'
                : result.evaluation.truthState === 'DENIED'
                  ? 'Predicted denied'
                  : `Prediction: ${result.evaluation.truthState}`}
            </p>
            <dl className="my-4 grid gap-2 [&>div]:grid [&>div]:grid-cols-[100px_minmax(0,1fr)] [&>div]:gap-3 [&_dt]:text-[var(--ui-muted)] [&_dd]:m-0 [&_dd]:truncate">
              <div>
                <dt>Reader</dt>
                <dd title={resultContext?.reader}>{resultContext?.reader}</dd>
              </div>
              <div>
                <dt>Event</dt>
                <dd title={resultContext?.event}>{resultContext?.event}</dd>
              </div>
              <div>
                <dt>Completed</dt>
                <dd>{result.completedAt}</dd>
              </div>
            </dl>
            <p className="mt-[14px] text-[12px] leading-[1.6] text-[var(--ui-muted)]">
              Simulation only. Approval and installation are separate checks.
            </p>
            <details className="group mt-[20px] mb-[28px] text-[13px] text-[var(--ui-muted)] [&>summary]:w-fit [&>summary]:cursor-pointer [&>summary]:text-[var(--ui-link)] [&>summary]:underline [&>summary]:decoration-dashed [&>summary]:underline-offset-[3px] [&_.metadata]:my-[18px]">
              <summary>View details</summary>
              <p>
                <CopyValue label="simulation ID" value={result.simulationId} />
              </p>
            </details>
          </section>
        )}
      </div>
    </div>
  );
}
