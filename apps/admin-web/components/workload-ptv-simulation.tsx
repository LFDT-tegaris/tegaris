'use client';
import { IdentityVerificationPanel } from './identity-verification-panel';
import { Box, Button, Flex, Skeleton, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import {
  loadSimulationAction,
  sameSimulationActor,
  simulationActor,
  type SimulationResult,
} from '../lib/event-simulation';
import { executeSimulation, UnknownSimulationAttempt } from '../lib/simulation-command';
import { loadSimulationWorkloadCatalogue } from '../lib/simulation-workload-catalogue';
import { verifySessionActor } from '../lib/verify-session-actor';
import { simulationMethodLabel } from '../lib/interaction';
import { BackLink } from './back-link';
import { DetailTabs } from './detail-tabs';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { SearchCombobox } from './search-combobox';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { SimulationAttemptNotice, useSimulationAttempt } from './simulation-attempt-notice';
import { actorKey, useSession } from './session';

const uuid = z.uuidv7();
const resourceRef = z
  .string()
  .regex(
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  );
const requestSchema = z.object({
  contractMethodPolicyId: uuid,
  method: z.enum(['eth_call', 'eth_sendRawTransaction']),
  workloadId: z
    .string()
    .regex(
      /^urn:openpc:workload:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    ),
  assignmentId: uuid,
  calldata: z
    .string()
    .regex(/^0x[0-9a-f]{8}(?:[0-9a-f]{2})*$/)
    .max(262146),
});
const methodPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        category: z.literal('methods'),
        record: z.object({
          contractMethodPolicyId: resourceRef,
          canonicalSignature: z.string(),
          effect: z.enum(['READ', 'WRITE']),
          state: z.string(),
        }),
      }),
    )
    .max(10),
  nextCursor: z.string().nullable(),
});
type Method = z.infer<typeof methodPage>['items'][number]['record'];
export function WorkloadPtvSimulation({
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
  const verificationBlocked = useGovernedMakerVerification();
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const [rpc, setRpc] = useState<'eth_call' | 'eth_sendRawTransaction'>(initialRpc),
    [method, setMethod] = useState<Method>(),
    [methodSearch, setMethodSearch] = useState(''),
    [debounced, setDebounced] = useState('');
  const [workload, setWorkload] = useState(''),
    [workloadSearch, setWorkloadSearch] = useState(''),
    [assignment, setAssignment] = useState(''),
    [assignmentSearch, setAssignmentSearch] = useState(''),
    [calldata, setCalldata] = useState('');
  const [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [result, setResult] = useState<SimulationResult>();
  const generation = useRef(0),
    active = useRef(true),
    controller = useRef<AbortController | undefined>(undefined);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
      generation.current++;
      controller.current?.abort();
    };
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => setDebounced(methodSearch), 250);
    return () => clearTimeout(timer);
  }, [methodSearch]);
  const attemptKey = actor
    ? `openpc-simulation-attempt:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}:${versionId}`
    : '';
  const attempt = useSimulationAttempt(attemptKey);
  const version = useQuery({
    queryKey: ['ptv-simulation-version', ...actorKey(session.data), versionId],
    enabled: !!actor,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      const response = await fetch(
        `/api/v1/ui/policy-release-workbench?${new URLSearchParams({ policyVersionId: versionId })}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw Error('Version unavailable');
      const value = z
        .object({ version: z.object({ policyVersionId: z.string(), semanticVersion: z.string() }) })
        .parse(await response.json()).version;
      if (value.policyVersionId !== `urn:openpc:policy-version:${versionId}`)
        throw Error('Version changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const methods = useQuery({
    queryKey: ['ptv-simulation-methods', ...actorKey(session.data), debounced],
    enabled: !!actor && methodSearch === debounced,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      const params = new URLSearchParams({
        category: 'methods',
        view: 'simulation',
        limit: '10',
        ...(debounced ? { field: 'canonicalSignature', value: debounced } : {}),
      });
      const response = await fetch(`/api/v1/ui/contract-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      if (!response.ok) throw Error('Methods unavailable');
      const value = methodPage.parse(await response.json());
      if (!sameSimulationActor(value.actor, actor)) throw Error('Workspace changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const authority = useQuery({
    queryKey: ['simulation-action-authority', ...actorKey(session.data)],
    enabled: !!actor,
    queryFn: ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      return loadSimulationAction(actor, signal);
    },
  });
  const workloads = useQuery({
    queryKey: ['deployment-simulation-workloads', ...actorKey(session.data)],
    enabled: !!actor,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      return loadSimulationWorkloadCatalogue(actor, signal);
    },
  });
  function invalidate() {
    generation.current++;
    setResult(undefined);
    setStatus('');
  }
  async function verify() {
    if (!actor || !workloads.data?.requiresStepUp || busy) return;
    const step = workloads.data.requiresStepUp,
      run = new AbortController();
    controller.current = run;
    setBusy(true);
    try {
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      await performGovernedMakerStepUp({
        actor,
        originalRef: step.resourceId ?? step.actionIntentId,
        candidateDigest: step.resourceDigest ?? step.actionIntentDigest,
        step,
        signal: run.signal,
        isCurrent: () => active.current && !run.signal.aborted,
        verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', run.signal),
      });
      await verifySessionActor(actor, 'PARTICIPANT', run.signal);
      const refreshed = await workloads.refetch();
      if (active.current)
        setStatus(
          refreshed.isError
            ? 'Identity was verified, but workloads could not be reloaded.'
            : refreshed.data?.requiresStepUp
              ? 'The owner still requires identity verification.'
              : 'Identity verified. Reloaded workload assignments.',
        );
    } catch {
      if (active.current) setStatus('Identity verification could not be confirmed.');
    } finally {
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function simulate() {
    if (!attempt.checked || attempt.blocked) return;
    if (!actor || !version.data || !authority.data || !method || busy) return;
    const request = requestSchema.safeParse({
      contractMethodPolicyId: method.contractMethodPolicyId.slice(-36),
      method: rpc,
      workloadId: workload,
      assignmentId: assignment,
      calldata,
    });
    if (!request.success) {
      setStatus('Select a method, workload and assignment, and enter valid lowercase calldata.');
      return;
    }
    if (!navigator.locks) {
      setStatus('Simulation coordination is unavailable; no request was sent.');
      return;
    }
    setBusy(true);
    setResult(undefined);
    const turn = generation.current;
    try {
      await navigator.locks.request(
        `openpc:simulation:${attemptKey}`,
        { ifAvailable: true },
        async (lock) => {
          if (!lock) {
            setStatus('Another tab is using this simulation.');
            return;
          }
          if (localStorage.getItem(attemptKey) !== null) {
            attempt.refresh();
            setStatus(
              'A previous simulation may have completed. Reconcile its original attempt before submitting again.',
            );
            return;
          }
          const current = await workloads.refetch();
          if (
            !active.current ||
            generation.current !== turn ||
            current.isError ||
            !current.data ||
            current.data.requiresStepUp ||
            !current.data.modules.simulationAuthorities.some(
              (x) =>
                x.workloadId === request.data.workloadId &&
                x.assignmentId === request.data.assignmentId,
            )
          ) {
            if (active.current && generation.current === turn)
              setStatus(
                'Current workload assignment could not be confirmed. No simulation was sent.',
              );
            return;
          }
          const value = await executeSimulation({
            actor,
            action: authority.data!,
            versionId,
            attemptKey,
            requestBody: { policyVersionId: versionId, ...request.data },
            isCurrent: () => active.current && generation.current === turn,
            keyPrefix: 'ptv-policy-simulate',
          });
          if (active.current && generation.current === turn) {
            setResult(value);
            setStatus('Simulation completed. It does not send a transaction or grant access.');
          }
        },
      );
    } catch (error) {
      if (active.current && generation.current === turn) {
        attempt.refresh();
        setStatus(
          error instanceof UnknownSimulationAttempt
            ? `Outcome unknown. Reconcile original request ${error.requestId} before retrying.`
            : 'Simulation unavailable. Check the original attempt before retrying.',
        );
      }
    } finally {
      if (active.current) setBusy(false);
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
  const all = workloads.data?.requiresStepUp
    ? []
    : (workloads.data?.modules.simulationAuthorities ?? []);
  const unavailable = [
    version.isError && 'Policy version',
    methods.isError && 'Method catalogue',
    authority.isError && 'Simulation authority',
    workloads.isError && 'Workload assignments',
  ].filter(Boolean);
  const methodsOptions = (methods.isError ? [] : (methods.data?.items ?? [])).map(({ record }) => ({
    value: record.contractMethodPolicyId,
    label: simulationMethodLabel(record),
  }));
  if (
    !methods.isError &&
    method &&
    !methodsOptions.some((item) => item.value === method.contractMethodPolicyId)
  )
    methodsOptions.unshift({
      value: method.contractMethodPolicyId,
      label: simulationMethodLabel(method),
    });
  const unique = [...new Map(all.map((item) => [item.workloadId, item])).values()];
  const workloadItems = unique
    .filter((item) =>
      `${item.workloadId} ${item.principalId}`.toLowerCase().includes(workloadSearch.toLowerCase()),
    )
    .slice(0, 10)
    .map((item) => ({ value: item.workloadId, label: `${item.workloadId} · ${item.principalId}` }));
  const chosenWorkload = unique.find((item) => item.workloadId === workload);
  if (chosenWorkload && !workloadItems.some((item) => item.value === workload))
    workloadItems.push({
      value: chosenWorkload.workloadId,
      label: `${chosenWorkload.workloadId} · ${chosenWorkload.principalId}`,
    });
  const assignmentItems = all
    .filter(
      (item) =>
        item.workloadId === workload &&
        `${item.assignmentId} ${item.roleId}`
          .toLowerCase()
          .includes(assignmentSearch.toLowerCase()),
    )
    .slice(0, 10)
    .map((item) => ({ value: item.assignmentId, label: `${item.roleId} · ${item.assignmentId}` }));
  const chosenAssignment = all.find(
    (item) => item.workloadId === workload && item.assignmentId === assignment,
  );
  if (chosenAssignment && !assignmentItems.some((item) => item.value === assignment))
    assignmentItems.push({
      value: chosenAssignment.assignmentId,
      label: `${chosenAssignment.roleId} · ${chosenAssignment.assignmentId}`,
    });
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/policies/versions/${versionId}`}>Policy version</BackLink>
      <h1>Simulate method access</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Preview this composed version for an assigned workload. Simulation does not send a
        transaction or grant access.
      </Text>
      {rpc === 'eth_sendRawTransaction' && (
        <Box
          role="status"
          className="mt-4 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm"
        >
          This checks method policy. For a private-transaction-enabled method, the current runtime
          requires a human sender; a workload preview does not establish private submission.
        </Box>
      )}
      <SimulationAttemptNotice attempt={attempt} />
      <DetailTabs
        label="Caller type"
        items={[
          {
            href: `/policies/versions/${versionId}/simulate-ptv?method=${rpc}`,
            label: 'Human caller',
            selected: false,
          },
          {
            href: `/policies/versions/${versionId}/simulate-ptv?caller=workload`,
            label: 'Workload caller',
            selected: true,
          },
        ]}
      />
      {version.data && !version.isError ? (
        <Text className="mt-5 text-sm text-[var(--ui-muted)]">
          Policy version {version.data.semanticVersion}
        </Text>
      ) : !version.isError ? (
        <Skeleton aria-label="Loading policy version" className="mt-5 h-4 w-40" />
      ) : null}
      {unavailable.length > 0 && (
        <Text role="alert" className="mt-5 text-sm text-[var(--ui-error)]">
          {unavailable.join(', ')} unavailable. Reload to try again.
        </Text>
      )}
      {workloads.data?.requiresStepUp && (
        <IdentityVerificationPanel
          description="Verify your authenticator to load current workload assignments."
          busy={busy}
          disabled={verificationBlocked}
          onVerify={() => void verify()}
        />
      )}
      {workloads.isLoading && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          Loading workload assignments…
        </Text>
      )}
      {workloads.data &&
        !workloads.isError &&
        !workloads.data.requiresStepUp &&
        all.length === 0 && (
          <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
            No eligible workload role assignments were returned for this workspace.
          </Text>
        )}
      <Box hidden={Boolean(workloads.data?.requiresStepUp) || workloads.isLoading}>
        <div className="mt-5 max-w-[360px]">
          <FloatingChakraSelect
            label="RPC method"
            required
            placeholder="Choose an RPC method"
            value={rpc}
            disabled={busy}
            options={[
              { value: 'eth_call', label: 'eth_call · read' },
              {
                value: 'eth_sendRawTransaction',
                label: 'eth_sendRawTransaction · prospective write',
              },
            ]}
            onChange={(value) => {
              invalidate();
              setRpc(value as typeof rpc);
            }}
          />
        </div>
        <div className="mt-4 grid gap-3 md:grid-cols-2">
          <div className="md:col-span-2">
            <SearchCombobox
              label="Method policy"
              placeholder="Search method signature"
              value={method?.contractMethodPolicyId ?? ''}
              disabled={busy}
              loading={methods.isFetching || methodSearch !== debounced}
              items={methodsOptions}
              onSearch={(value) => {
                invalidate();
                setMethod(undefined);
                setMethodSearch(value);
              }}
              onSelect={(value) => {
                invalidate();
                setMethod(
                  methods.data?.items.find((item) => item.record.contractMethodPolicyId === value)
                    ?.record,
                );
                setMethodSearch('');
              }}
            />
          </div>
          <SearchCombobox
            label="Workload caller"
            placeholder="Search workloads"
            value={workload}
            items={workloadItems}
            loading={workloads.isFetching}
            disabled={
              busy ||
              workloads.isError ||
              !workloads.data ||
              !!workloads.data.requiresStepUp ||
              all.length === 0
            }
            onSearch={(value) => {
              invalidate();
              setWorkload('');
              setAssignment('');
              setWorkloadSearch(value);
            }}
            onSelect={(value) => {
              invalidate();
              setWorkload(value);
              setAssignment('');
              setWorkloadSearch('');
            }}
          />
          <SearchCombobox
            label="Exact role assignment"
            placeholder="Search assignments"
            value={assignment}
            items={assignmentItems}
            disabled={busy || !workload}
            onSearch={(value) => {
              invalidate();
              setAssignment('');
              setAssignmentSearch(value);
            }}
            onSelect={(value) => {
              invalidate();
              setAssignment(value);
              setAssignmentSearch('');
            }}
          />
          <div className="md:col-span-2">
            <FloatingInput
              label="Calldata"
              required
              value={calldata}
              onChange={(event) => {
                invalidate();
                setCalldata(event.target.value);
              }}
            />
          </div>
        </div>
        <Text className="text-xs text-[var(--ui-muted)]">
          Search the method, workload or assignment catalogue for matches beyond the first 10.
        </Text>
        <Flex className="mt-5 justify-end">
          <Button
            className="primary cursor-pointer"
            disabled={
              busy ||
              !attempt.checked ||
              attempt.blocked ||
              methods.isError ||
              !method ||
              !workload ||
              !assignment ||
              !version.data ||
              !authority.data ||
              !workloads.data ||
              workloads.isError ||
              !!workloads.data.requiresStepUp
            }
            onClick={() => void simulate()}
          >
            Simulate
          </Button>
        </Flex>
      </Box>
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {status && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          {status}
        </Text>
      )}
      {result && (
        <Box className="mt-5">
          <h2>Simulation result</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow label="Result" help="The simulated evaluation; it does not grant access.">
              <StatusBadge label={result.evaluation.truthState} />
            </DetailRow>
            <DetailRow label="Permissions" help="Permissions returned by the simulation.">
              {result.evaluation.permissions.join(', ') || 'No permissions'}
            </DetailRow>
          </dl>
        </Box>
      )}
    </Box>
  );
}
