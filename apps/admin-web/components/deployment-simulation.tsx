'use client';
import { IdentityVerificationPanel } from './identity-verification-panel';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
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
  simulationActor,
  type SimulationResult,
} from '../lib/event-simulation';
import { executeSimulation, UnknownSimulationAttempt } from '../lib/simulation-command';
import { loadSimulationWorkloadCatalogue } from '../lib/simulation-workload-catalogue';
import { verifySessionActor } from '../lib/verify-session-actor';
import { BackLink } from './back-link';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { SearchCombobox } from './search-combobox';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { SimulationAttemptNotice, useSimulationAttempt } from './simulation-attempt-notice';
import { actorKey, useSession } from './session';
const uuid = z.uuidv7();
const requestSchema = z.object({
  deploymentPolicyId: uuid,
  workloadId: z
    .string()
    .regex(
      /^urn:openpc:workload:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    ),
  runtimeTargetId: z
    .string()
    .regex(
      /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    ),
  method: z.literal('eth_sendRawTransaction'),
  signedTransaction: z
    .string()
    .regex(/^0x(?:[0-9a-f]{2})+$/)
    .max(262146),
});
export function DeploymentSimulation({ versionId }: { versionId: string }) {
  const s = useSession();
  return <Scoped key={`${actorKey(s.data).join(':')}:${versionId}`} versionId={versionId} />;
}
function Scoped({ versionId }: { versionId: string }) {
  const verificationBlocked = useGovernedMakerVerification();
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const [policy, setPolicy] = useState(''),
    [target, setTarget] = useState(''),
    [workload, setWorkload] = useState(''),
    [search, setSearch] = useState(''),
    [signed, setSigned] = useState('');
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
  const attemptKey = actor
    ? `openpc-simulation-attempt:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}:${versionId}`
    : '';
  const attempt = useSimulationAttempt(attemptKey);
  const version = useQuery({
    queryKey: ['deployment-simulation-version', ...actorKey(session.data), versionId],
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
        .object({ version: z.object({ policyVersionId: z.string() }) })
        .parse(await response.json());
      if (value.version.policyVersionId !== `urn:openpc:policy-version:${versionId}`)
        throw Error('Version changed');
      await verifySessionActor(actor, session.data?.contextMode, signal);
      return value.version;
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
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      return loadSimulationWorkloadCatalogue(actor, signal);
    },
  });
  function change(setter: (value: string) => void, value: string) {
    generation.current++;
    setResult(undefined);
    setStatus('');
    setter(value);
  }
  async function verify() {
    if (!actor || !workloads.data?.requiresStepUp || busy) return;
    const step = workloads.data.requiresStepUp;
    const run = new AbortController();
    controller.current = run;
    setBusy(true);
    try {
      await verifySessionActor(actor, session.data?.contextMode, run.signal);
      await performGovernedMakerStepUp({
        actor,
        originalRef: step.resourceId ?? step.actionIntentId,
        candidateDigest: step.resourceDigest ?? step.actionIntentDigest,
        step,
        signal: run.signal,
        isCurrent: () => active.current && !run.signal.aborted,
        verifyCurrent: () => verifySessionActor(actor, session.data?.contextMode, run.signal),
      });
      await verifySessionActor(actor, session.data?.contextMode, run.signal);
      if (active.current) {
        const refreshed = await workloads.refetch();
        if (active.current)
          setStatus(
            refreshed.isError
              ? 'Identity was verified, but simulation workloads could not be reloaded.'
              : refreshed.data?.requiresStepUp
                ? 'The owner still requires identity verification.'
                : 'Identity verified. Reloaded simulation workloads.',
          );
      }
    } catch {
      if (active.current) setStatus('Identity verification could not be confirmed.');
    } finally {
      if (active.current) setBusy(false);
      if (controller.current === run) controller.current = undefined;
    }
  }
  async function simulate() {
    if (!attempt.checked || attempt.blocked) return;
    const request = requestSchema.safeParse({
      deploymentPolicyId: policy.trim(),
      workloadId: workload,
      runtimeTargetId: target.trim(),
      method: 'eth_sendRawTransaction',
      signedTransaction: signed.trim(),
    });
    if (!request.success) {
      setStatus(
        'Enter a valid policy, target and signed simulation transaction, and select a workload.',
      );
      return;
    }
    if (
      !actor ||
      !version.data ||
      !authority.data ||
      !workloads.data ||
      workloads.data.requiresStepUp ||
      !workloads.data.modules.simulationWorkloads.some((item) => item.workloadId === workload)
    ) {
      setStatus('A current policy, authority and workload selection are required.');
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
          const currentWorkloads = await workloads.refetch();
          if (
            !active.current ||
            generation.current !== turn ||
            currentWorkloads.isError ||
            !currentWorkloads.data ||
            currentWorkloads.data.requiresStepUp ||
            !currentWorkloads.data.modules.simulationWorkloads.some(
              (item) => item.workloadId === request.data.workloadId,
            )
          ) {
            if (active.current && generation.current === turn)
              setStatus(
                'Current workload authority could not be confirmed. No simulation was sent.',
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
            keyPrefix: 'policy-simulate',
          });
          if (active.current && generation.current === turn) {
            setResult(value);
            setStatus('Simulation completed. It does not authorize or broadcast a deployment.');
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
      if (active.current) {
        setSigned('');
        setBusy(false);
      }
    }
  }
  const items = (
    workloads.data?.requiresStepUp ? [] : (workloads.data?.modules.simulationWorkloads ?? [])
  )
    .filter((item) =>
      `${item.workloadId} ${item.principalId}`.toLowerCase().includes(search.toLowerCase()),
    )
    .slice(0, 10)
    .map((item) => ({ value: item.workloadId, label: `${item.workloadId} · ${item.principalId}` }));
  const selected = workloads.data?.modules.simulationWorkloads.find(
    (item) => item.workloadId === workload,
  );
  if (selected && !items.some((item) => item.value === workload))
    items.push({
      value: selected.workloadId,
      label: `${selected.workloadId} · ${selected.principalId}`,
    });
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/policies/versions/${versionId}`}>Policy version</BackLink>
      <h1>Simulate deployment</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Evaluate a privately signed simulation-only transaction against this exact version.
        Simulation does not authorize or broadcast a deployment.
      </Text>
      <SimulationAttemptNotice attempt={attempt} />
      {(version.isLoading || workloads.isLoading) && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          Loading policy and workloads…
        </Text>
      )}
      {(version.isError || authority.isError || workloads.isError) && (
        <Text role="alert" className="mt-5 text-sm text-[var(--ui-error)]">
          Policy version, simulation authority or workloads are unavailable in this workspace.
        </Text>
      )}
      {workloads.data?.requiresStepUp && (
        <IdentityVerificationPanel
          description="Verify your authenticator to load current simulation workloads."
          busy={busy}
          disabled={verificationBlocked}
          onVerify={() => void verify()}
        />
      )}
      <Box hidden={Boolean(workloads.data?.requiresStepUp) || workloads.isLoading}>
        <div className="mt-6 grid gap-x-4 md:grid-cols-2">
          <FloatingInput
            label="Deployment policy ID"
            required
            value={policy}
            onChange={(e) => change(setPolicy, e.target.value)}
          />
          <FloatingInput
            label="Runtime target reference"
            required
            value={target}
            onChange={(e) => change(setTarget, e.target.value)}
          />
          <div className="md:col-span-2">
            <SearchCombobox
              label="Execution workload"
              placeholder="Search workloads"
              value={workload}
              items={items}
              loading={workloads.isFetching}
              disabled={!workloads.data || !!workloads.data.requiresStepUp || busy}
              onSearch={setSearch}
              onSelect={(value) => {
                change(setWorkload, value);
                setSigned('');
              }}
            />
          </div>
          <div className="md:col-span-2">
            <FloatingTextarea
              label="Privately signed simulation-only transaction"
              required
              rows={5}
              maxLength={262146}
              spellCheck={false}
              value={signed}
              onChange={(e) => change(setSigned, e.target.value)}
            />
            <Text className="text-sm text-[var(--ui-muted)]">
              Use your private signing tool. Signed bytes stay in memory and are not stored in saved
              simulation attempts.
            </Text>
          </div>
        </div>
        <Flex className="mt-4 justify-end">
          <Button
            className="primary cursor-pointer"
            disabled={
              busy ||
              !attempt.checked ||
              attempt.blocked ||
              !version.data ||
              !authority.data ||
              !workloads.data ||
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
            <DetailRow
              label="Result"
              help="The simulated evaluation; it does not authorize deployment."
            >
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
