'use client';
import { BackLink } from './back-link';
import { DetailTabs } from './detail-tabs';
import { Box, Button, Flex, Skeleton, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { Plus, Trash2 } from 'lucide-react';
import Link from 'next/link';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { humanContractSimulationRequest } from '../../../services/module-registry/src/human-simulation-contract';
import {
  loadSimulationAction,
  readerPage,
  sameSimulationActor,
  simulationActor,
  type ReaderChoice,
  type SimulationResult,
} from '../lib/event-simulation';
import { executeSimulation, UnknownSimulationAttempt } from '../lib/simulation-command';
import { verifySessionActor } from '../lib/verify-session-actor';
import { simulationMethodLabel } from '../lib/interaction';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { BoundedReferences } from './bounded-references';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { StatusBadge } from './status-badge';
import { SearchCombobox } from './search-combobox';
import { DetailsSkeleton } from './details-skeleton';
const ref = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/);
const methodRecord = z.object({
  contractMethodPolicyId: ref,
  canonicalSignature: z.string(),
  effect: z.enum(['READ', 'WRITE']),
  state: z.string(),
});
type Viewer = { kind: 'HUMAN' | 'WORKLOAD'; value: string };
export function PtvSimulation({
  versionId,
  initialRpc,
}: {
  versionId: string;
  initialRpc: 'eth_call' | 'eth_sendRawTransaction';
}) {
  const s = useSession();
  return (
    <Scoped
      key={`${actorKey(s.data).join(':')}:${versionId}`}
      versionId={versionId}
      initialRpc={initialRpc}
    />
  );
}
function Scoped({
  versionId,
  initialRpc,
}: {
  versionId: string;
  initialRpc: 'eth_call' | 'eth_sendRawTransaction';
}) {
  const session = useSession(),
    parsed = simulationActor.safeParse(session.data),
    actor = parsed.success ? parsed.data : null;
  const [rpc, setRpc] = useState<'eth_call' | 'eth_sendRawTransaction'>(initialRpc),
    [methodSearch, setMethodSearch] = useState(''),
    [callerSearch, setCallerSearch] = useState(''),
    [debouncedMethod, setDebouncedMethod] = useState(''),
    [debouncedCaller, setDebouncedCaller] = useState(''),
    [selectedMethod, setSelectedMethod] = useState<z.infer<typeof methodRecord>>(),
    [caller, setCaller] = useState<ReaderChoice>(),
    [calldata, setCalldata] = useState(''),
    [unsigned, setUnsigned] = useState(''),
    [viewers, setViewers] = useState<Viewer[]>([]),
    [busy, setBusy] = useState(false),
    [unknown, setUnknown] = useState(false),
    [loaded, setLoaded] = useState(false),
    [status, setStatus] = useState(''),
    [result, setResult] = useState<SimulationResult>(),
    [resultRpc, setResultRpc] = useState<'eth_call' | 'eth_sendRawTransaction'>(),
    [attempt, setAttempt] = useState<{
      requestId: string;
      correlation: string;
    }>();
  const generation = useRef(0);
  const attemptKey = actor
    ? `openpc-simulation-attempt:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}:${versionId}`
    : '';
  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedMethod(methodSearch);
      setDebouncedCaller(callerSearch);
    }, 250);
    return () => clearTimeout(t);
  }, [methodSearch, callerSearch]);
  useEffect(() => {
    generation.current++;
    setLoaded(false);
    try {
      const saved = localStorage.getItem(attemptKey);
      if (saved !== null) {
        setUnknown(true);
        setStatus(
          'A previous simulation outcome is unknown. Reconcile the original attempt before submitting again.',
        );
        try {
          setAttempt(
            z.object({ requestId: z.string(), correlation: z.string() }).parse(JSON.parse(saved)),
          );
        } catch {
          setAttempt(undefined);
        }
      }
    } catch {
      setUnknown(true);
      setStatus(
        'Browser storage is unavailable. Existing attempts must be preserved before continuing.',
      );
    }
    setLoaded(true);
    return () => {
      generation.current++;
    };
  }, [attemptKey]);
  const version = useQuery({
    queryKey: ['ptv-simulation-version', ...actorKey(session.data), versionId],
    enabled: !!actor,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      const r = await fetch(
        `/api/v1/ui/policy-release-workbench?${new URLSearchParams({ policyVersionId: versionId })}`,
        { cache: 'no-store', signal },
      );
      if (!r.ok) throw Error('Version unavailable');
      const v = z
        .object({
          version: z.object({
            policyVersionId: z.string(),
            semanticVersion: z.string(),
          }),
        })
        .parse(await r.json()).version;
      if (v.policyVersionId !== `urn:openpc:policy-version:${versionId}`)
        throw Error('Version changed');
      await verifySessionActor(actor, session.data?.contextMode, signal);
      return v;
    },
  });
  const methods = useQuery({
    queryKey: ['ptv-simulation-methods', ...actorKey(session.data), debouncedMethod],
    enabled: !!actor && methodSearch === debouncedMethod,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      const params = new URLSearchParams({
        category: 'methods',
        view: 'simulation',
        limit: '10',
        ...(debouncedMethod ? { field: 'canonicalSignature', value: debouncedMethod } : {}),
      });
      const r = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!r.ok) throw Error('Methods unavailable');
      const page = z
        .object({
          actor: simulationActor,
          items: z
            .array(
              z.object({
                category: z.literal('methods'),
                record: methodRecord,
              }),
            )
            .max(10),
          nextCursor: z.string().nullable(),
        })
        .parse(await r.json());
      if (!sameSimulationActor(actor, page.actor)) throw Error('Context changed');
      await verifySessionActor(actor, session.data?.contextMode, signal);
      return page;
    },
  });
  const callers = useQuery({
    queryKey: ['ptv-simulation-callers', ...actorKey(session.data), rpc, debouncedCaller],
    enabled: !!actor && callerSearch === debouncedCaller,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      const params = new URLSearchParams({
        method: rpc,
        search: debouncedCaller,
        limit: '10',
      });
      const r = await fetch(`/api/v1/ui/human-simulation-authorities?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!r.ok) throw Error('Callers unavailable');
      const page = readerPage.parse(await r.json());
      if (!sameSimulationActor(actor, page.actor)) throw Error('Context changed');
      await verifySessionActor(actor, session.data?.contextMode, signal);
      return page;
    },
  });
  const authority = useQuery({
    queryKey: ['simulation-action', ...actorKey(session.data)],
    enabled: !!actor,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      return loadSimulationAction(actor, signal);
    },
  });
  function invalidate() {
    generation.current++;
    setResult(undefined);
    setResultRpc(undefined);
    setStatus('');
  }
  async function submit() {
    if (
      !actor ||
      !authority.data ||
      !selectedMethod ||
      !caller ||
      busy ||
      unknown ||
      !loaded ||
      version.isError
    )
      return;
    const candidate = {
      contractMethodPolicyId: selectedMethod.contractMethodPolicyId.slice(-36),
      humanIdentitySubjectId: caller.identitySubjectId,
      assignmentId: caller.assignmentId,
      calldata,
      method: rpc,
      ...(rpc === 'eth_sendRawTransaction'
        ? {
            walletBindingId: caller.walletBindingId,
            unsignedTransaction: unsigned,
            ...(viewers.length
              ? {
                  privateFor: viewers.map((v) =>
                    v.kind === 'HUMAN'
                      ? { kind: 'HUMAN', identitySubjectId: v.value }
                      : { kind: 'WORKLOAD', workloadId: v.value },
                  ),
                }
              : {}),
          }
        : {}),
    };
    if (viewers.some((viewer) => viewer.kind === 'WORKLOAD')) {
      setStatus('Workload viewers are not yet supported by the simulation owner.');
      return;
    }
    const valid = humanContractSimulationRequest.safeParse(candidate);
    if (!valid.success) {
      setStatus(
        'Check the caller, lowercase calldata, unsigned transaction and additional viewer references.',
      );
      return;
    }
    if (!navigator.locks) {
      setStatus('This browser cannot safely coordinate simulation attempts.');
      return;
    }
    try {
      await navigator.locks.request(
        `openpc:simulation:${attemptKey}`,
        { ifAvailable: true },
        async (lock) => {
          if (!lock) {
            setStatus('Another tab is processing this simulation. Wait before continuing.');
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
          const turn = generation.current;
          setBusy(true);
          setStatus('');
          setResult(undefined);
          try {
            const value = await executeSimulation({
              actor,
              action: authority.data!,
              versionId,
              attemptKey,
              requestBody: { policyVersionId: versionId, ...valid.data },
              isCurrent: () => generation.current === turn,
              keyPrefix: 'ptv-policy-simulate',
            });
            if (generation.current === turn) {
              setResult(value);
              setResultRpc(rpc);
              setStatus('Simulation completed. It does not submit a transaction or grant access.');
            }
          } catch (error) {
            if (generation.current === turn) {
              if (error instanceof UnknownSimulationAttempt) {
                setUnknown(true);
                setAttempt({
                  requestId: error.requestId,
                  correlation: error.correlation,
                });
                setStatus(
                  'Outcome unknown. The original simulation may have completed; do not resubmit.',
                );
              } else setStatus(error instanceof Error ? error.message : 'Simulation unavailable.');
            }
          } finally {
            if (generation.current === turn) setBusy(false);
          }
        },
      );
    } catch {
      setStatus('Simulation coordination is unavailable. Saved attempts are preserved.');
    }
  }
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Simulation']} status="Loading workspace…" />;
  if (!actor)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the session before simulating.</p>
      </Box>
    );
  const methodOptions = (methods.isError ? [] : (methods.data?.items ?? [])).map(({ record }) => ({
    value: record.contractMethodPolicyId,
    label: simulationMethodLabel(record),
  }));
  if (
    !methods.isError &&
    selectedMethod &&
    !methodOptions.some((m) => m.value === selectedMethod.contractMethodPolicyId)
  )
    methodOptions.unshift({
      value: selectedMethod.contractMethodPolicyId,
      label: simulationMethodLabel(selectedMethod),
    });
  const choices = callers.isError ? [] : (callers.data?.items ?? []),
    callerKey = (c: ReaderChoice) => `${c.assignmentId}:${c.walletBindingId ?? 'none'}`,
    callerOptions = choices.map((c) => ({
      value: callerKey(c),
      label: `${c.displayLabel} · ${c.roleName}${c.walletAddress ? ` · ${c.walletAddress.slice(0, 10)}…` : ''}`,
      disabled: rpc === 'eth_sendRawTransaction' && !c.walletBindingId,
    }));
  if (!callers.isError && caller && !callerOptions.some((c) => c.value === callerKey(caller)))
    callerOptions.unshift({
      value: callerKey(caller),
      label: `${caller.displayLabel} · ${caller.roleName}`,
      disabled: false,
    });
  const disabled = busy || unknown || !loaded;
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/policies/versions/${versionId}`}>Policy version</BackLink>
      <h1>Simulate method access</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Preview this composed version for a human caller. Simulation does not send a transaction or
        grant access.
      </Text>
      <DetailTabs
        label="Caller type"
        items={[
          {
            href: `/policies/versions/${versionId}/simulate-ptv`,
            label: 'Human caller',
            selected: true,
          },
          {
            href: `/policies/versions/${versionId}/simulate-ptv?caller=workload&method=${rpc}`,
            label: 'Workload caller',
            selected: false,
          },
        ]}
      />
      {version.isError ? (
        <Box className="state mt-5">
          <h2>Policy version unavailable</h2>
          <p>Confirm this exact version in the current workspace.</p>
          {unknown && (
            <p>A saved simulation attempt needs reconciliation; preserve the original.</p>
          )}
        </Box>
      ) : (
        <>
          {version.data ? (
            <Text className="mt-5 text-sm text-[var(--ui-muted)]">
              Policy version {version.data.semanticVersion}
            </Text>
          ) : (
            <Skeleton aria-label="Loading policy version" className="mt-5 h-4 w-40" />
          )}
          <Flex className="mt-5 flex-wrap gap-4">
            <Box className="w-full max-w-[360px]">
              <FloatingChakraSelect
                label="RPC method"
                required
                placeholder="Choose an RPC method"
                value={rpc}
                disabled={disabled}
                options={[
                  { value: 'eth_call', label: 'eth_call · read' },
                  {
                    value: 'eth_sendRawTransaction',
                    label: 'eth_sendRawTransaction · prospective write',
                  },
                ]}
                onChange={(v) => {
                  invalidate();
                  setRpc(v as typeof rpc);
                  setCaller(undefined);
                  setCallerSearch('');
                }}
              />
            </Box>
          </Flex>
          <div className="mt-4 grid gap-3 md:grid-cols-2">
            <SearchCombobox
              label="Method policy"
              placeholder="Search method signature"
              value={selectedMethod?.contractMethodPolicyId ?? ''}
              disabled={disabled}
              loading={methods.isFetching || methodSearch !== debouncedMethod}
              items={methodOptions}
              onSearch={(value) => {
                invalidate();
                setSelectedMethod(undefined);
                setMethodSearch(value);
              }}
              onSelect={(value) => {
                invalidate();
                setSelectedMethod(
                  methods.data?.items.find((i) => i.record.contractMethodPolicyId === value)
                    ?.record,
                );
                setMethodSearch('');
              }}
            />
            <SearchCombobox
              key={rpc}
              label="Human caller"
              placeholder="Search caller, role or wallet"
              value={caller ? callerKey(caller) : ''}
              disabled={disabled}
              loading={callers.isFetching || callerSearch !== debouncedCaller}
              items={callerOptions}
              onSearch={(value) => {
                invalidate();
                setCaller(undefined);
                setCallerSearch(value);
              }}
              onSelect={(value) => {
                invalidate();
                setCaller(choices.find((c) => callerKey(c) === value));
                setCallerSearch('');
              }}
            />
          </div>
          <Text className="text-xs text-[var(--ui-muted)]">
            Search by method signature or caller for matches beyond the first 10.
          </Text>
          {(methods.isError || callers.isError) && (
            <Text className="mt-3 text-sm text-[var(--ui-error)]">
              {methods.isError && callers.isError
                ? 'The method and caller catalogues are unavailable.'
                : methods.isError
                  ? 'The method catalogue is unavailable.'
                  : 'The caller catalogue is unavailable.'}{' '}
              Retry by changing the search or reloading.
            </Text>
          )}
          {authority.isError && (
            <Box className="mt-3 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm">
              <p>Simulation authority is unavailable in this workspace.</p>
              <Button className="secondary mt-3" onClick={() => void authority.refetch()}>
                Retry authority check
              </Button>
            </Box>
          )}
          <FloatingInput
            label="Calldata"
            required
            value={calldata}
            disabled={disabled}
            onChange={(e) => {
              invalidate();
              setCalldata(e.target.value);
            }}
            placeholder="0x…"
          />
          {rpc === 'eth_sendRawTransaction' && (
            <>
              <div className="[&_textarea]:font-mono">
                <FloatingTextarea
                  label="Complete unsigned transaction"
                  required
                  value={unsigned}
                  disabled={disabled}
                  onChange={(e) => {
                    invalidate();
                    setUnsigned(e.target.value);
                  }}
                />
              </div>
              <h2 className="mt-6 text-base font-semibold">
                Additional viewers{' '}
                <span className="font-normal text-[var(--ui-muted)]">(optional)</span>
              </h2>
              <Text className="mt-2 text-sm text-[var(--ui-muted)]">
                The owner checks each human Identity subject’s current eligibility. Workload viewers
                are not yet supported in simulation or private submission. Named Set restrictions
                are not yet supported for private transactions.{' '}
                <Link href="/readers" className="text-[var(--ui-link)] hover:underline">
                  Find an Identity subject ID
                </Link>
              </Text>
              {viewers.map((v, i) => (
                <Flex key={i} className="mt-3 flex-wrap items-center gap-3">
                  <Box className="min-w-[200px] flex-1">
                    <FloatingChakraSelect
                      label="Viewer kind"
                      placeholder="Choose a viewer kind"
                      value={v.kind}
                      options={[
                        { value: 'HUMAN', label: 'Human Identity subject' },
                        {
                          value: 'WORKLOAD',
                          label: 'Workload · not yet supported',
                          disabled: true,
                        },
                      ]}
                      disabled={disabled}
                      onChange={(kind) => {
                        invalidate();
                        setViewers(
                          viewers.map((x, j) =>
                            j === i ? { kind: kind as Viewer['kind'], value: '' } : x,
                          ),
                        );
                      }}
                    />
                  </Box>
                  <Box className="min-w-[260px] flex-[2]">
                    <FloatingInput
                      label={v.kind === 'HUMAN' ? 'Identity subject ID' : 'Workload reference'}
                      required
                      value={v.value}
                      disabled={disabled}
                      onChange={(e) => {
                        invalidate();
                        setViewers(
                          viewers.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)),
                        );
                      }}
                    />
                  </Box>
                  <Button
                    className="secondary"
                    aria-label={`Remove viewer ${i + 1}`}
                    disabled={disabled}
                    onClick={() => {
                      invalidate();
                      setViewers(viewers.filter((_, j) => i !== j));
                    }}
                  >
                    <Trash2 size={16} />
                  </Button>
                </Flex>
              ))}
              <Button
                className="secondary mt-3"
                disabled={disabled || viewers.length >= 256}
                onClick={() => {
                  invalidate();
                  setViewers([...viewers, { kind: 'HUMAN', value: '' }]);
                }}
              >
                <Plus size={16} /> Add viewer
              </Button>
            </>
          )}
          <Flex className="mt-6 justify-end">
            <Button
              className="primary"
              disabled={
                disabled ||
                methods.isError ||
                callers.isError ||
                !authority.data ||
                !version.data ||
                !selectedMethod ||
                !caller
              }
              onClick={() => void submit()}
            >
              Simulate method access
            </Button>
          </Flex>
          {status && (
            <Box className="mt-4 rounded-md bg-[var(--ui-subtle)] p-4 text-sm" role="status">
              {status}
              {unknown && (
                <Text className="mt-3 text-sm text-[var(--ui-warning)]">
                  The existing service cannot look up this simulation by request ID. Keep the
                  original references and reconcile the outcome with the owner before submitting
                  again.
                </Text>
              )}
              {attempt && (
                <div className="mt-3">
                  <CopyValue value={attempt.requestId} label="request ID" />
                </div>
              )}
            </Box>
          )}
          {result && (
            <Box className="mt-5 rounded-md border border-[var(--ui-border)] p-5">
              <h2 className="text-base font-semibold">Simulation result</h2>
              <Text className="mt-3">
                {result.evaluation.truthState === 'SUCCESS' &&
                result.evaluation.permissions.includes(resultRpc ?? rpc)
                  ? 'Predicted allowed'
                  : result.evaluation.truthState === 'DENIED'
                    ? 'Predicted denied'
                    : 'Evaluation'}
                : <StatusBadge label={result.evaluation.truthState} />
              </Text>
              {result.evaluation.permissions.length > 0 && (
                <div className="mt-3 text-sm">
                  <span className="mr-2 text-[var(--ui-muted)]">Permissions:</span>
                  <BoundedReferences
                    values={result.evaluation.permissions}
                    label="simulated permissions"
                  />
                </div>
              )}
              <Text className="mt-2 text-sm text-[var(--ui-muted)]">
                Simulation only · {new Date(result.completedAt).toLocaleString()}
              </Text>
              <div className="mt-3">
                <CopyValue value={result.simulationId} label="simulation ID" />
              </div>
            </Box>
          )}
        </>
      )}
    </Box>
  );
}
