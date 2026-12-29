'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import {
  loadSimulationAction,
  sameSimulationActor,
  simulationActor,
  type SimulationResult,
} from '../lib/event-simulation';
import { executeSimulation, UnknownSimulationAttempt } from '../lib/simulation-command';
import { BackLink } from './back-link';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { SimulationAttemptNotice, useSimulationAttempt } from './simulation-attempt-notice';
import { actorKey, useSession } from './session';

const sourceRequest = z.object({
  indexerProfileId: z.uuidv7(),
  projectionPlanId: z.uuidv7(),
  dataClass: z.enum([
    'EVENT_LOG',
    'STATE_CALL',
    'RECEIPT',
    'BLOCK_HEADER',
    'FULL_BLOCK_TRANSACTIONS',
  ]),
  rangeStart: z.string().regex(/^[1-9][0-9]{0,19}$/),
  rangeEnd: z.string().regex(/^[1-9][0-9]{0,19}$/),
  maximumResponseBytes: z
    .number()
    .int()
    .min(1)
    .max(16 * 1024 * 1024),
});
export function SourceSimulation({ versionId }: { versionId: string }) {
  const session = useSession();
  return <Scoped key={`${actorKey(session.data).join(':')}:${versionId}`} versionId={versionId} />;
}
function Scoped({ versionId }: { versionId: string }) {
  const session = useSession();
  const parsed = simulationActor.safeParse(session.data);
  const actor = parsed.success ? parsed.data : null;
  const [profile, setProfile] = useState(''),
    [plan, setPlan] = useState(''),
    [dataClass, setDataClass] = useState('STATE_CALL'),
    [start, setStart] = useState(''),
    [end, setEnd] = useState(''),
    [bytes, setBytes] = useState('');
  const [busy, setBusy] = useState(false),
    [status, setStatus] = useState(''),
    [result, setResult] = useState<SimulationResult>();
  const generation = useRef(0);
  const attemptKey = actor
    ? `openpc-simulation-attempt:${actor.principalId}:${actor.participantId}:${actor.privacyDomainId}:${versionId}`
    : '';
  const attempt = useSimulationAttempt(attemptKey);
  useEffect(
    () => () => {
      generation.current++;
    },
    [],
  );
  const version = useQuery({
    queryKey: ['source-simulation-version', ...actorKey(session.data), versionId],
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
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
      if (!current.ok) throw Error('Workspace changed');
      const checked = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PARTICIPANT') })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(actor, checked)) throw Error('Workspace changed');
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
  function change(setter: (value: string) => void, value: string) {
    generation.current++;
    setResult(undefined);
    setStatus('');
    setter(value);
  }
  async function simulate() {
    if (!attempt.checked || attempt.blocked) return;
    const request = sourceRequest.safeParse({
      indexerProfileId: profile.trim(),
      projectionPlanId: plan.trim(),
      dataClass,
      rangeStart: start.trim(),
      rangeEnd: end.trim(),
      maximumResponseBytes: Number(bytes),
    });
    if (!request.success) {
      setStatus(
        'Enter valid source and projection IDs, block numbers and a response size between 1 and 16777216 bytes.',
      );
      return;
    }
    if (!actor || !version.data || !authority.data) {
      setStatus('Simulation authority or policy version is unavailable.');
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
          if (generation.current !== turn) return;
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
          const value = await executeSimulation({
            actor,
            action: authority.data!,
            versionId,
            attemptKey,
            requestBody: { policyVersionId: versionId, ...request.data },
            isCurrent: () => generation.current === turn,
            keyPrefix: 'policy-simulate',
          });
          if (generation.current === turn) {
            setResult(value);
            setStatus(
              'Simulation completed. It does not establish source readiness or grant access.',
            );
          }
        },
      );
    } catch (error) {
      if (generation.current === turn) {
        attempt.refresh();
        setStatus(
          error instanceof UnknownSimulationAttempt
            ? `Outcome unknown. Reconcile original request ${error.requestId} before retrying.`
            : 'Simulation is unavailable; check the original attempt before retrying.',
        );
      }
    } finally {
      setBusy(false);
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/policies/versions/${versionId}`}>Policy version</BackLink>
      <h1>Simulate source access</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Evaluate a source request against this exact policy version. This does not admit a reader or
        establish runtime access.
      </Text>
      <SimulationAttemptNotice attempt={attempt} />
      {version.isLoading && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          Loading policy version…
        </Text>
      )}
      {(version.isError || authority.isError) && (
        <Text role="alert" className="mt-5 text-sm text-[var(--ui-error)]">
          Policy version or simulation authority is unavailable in this workspace.
        </Text>
      )}
      <div className="mt-6 grid gap-x-4 md:grid-cols-2">
        <FloatingInput
          label="Indexer profile ID"
          required
          value={profile}
          onChange={(e) => change(setProfile, e.target.value)}
        />
        <FloatingInput
          label="Projection plan ID"
          required
          value={plan}
          onChange={(e) => change(setPlan, e.target.value)}
        />
        <div className="my-4">
          <FloatingChakraSelect
            label="Source data class"
            placeholder="Select a data class"
            required
            value={dataClass}
            onChange={(value) => change(setDataClass, value)}
            options={[
              { value: 'STATE_CALL', label: 'State call' },
              { value: 'EVENT_LOG', label: 'Event log' },
              { value: 'RECEIPT', label: 'Receipt' },
              { value: 'BLOCK_HEADER', label: 'Block header' },
              { value: 'FULL_BLOCK_TRANSACTIONS', label: 'Full block transactions' },
            ]}
          />
        </div>
        <FloatingInput
          label="Maximum response bytes"
          required
          inputMode="numeric"
          value={bytes}
          onChange={(e) => change(setBytes, e.target.value)}
        />
        <FloatingInput
          label="First block"
          required
          inputMode="numeric"
          value={start}
          onChange={(e) => change(setStart, e.target.value)}
        />
        <FloatingInput
          label="Last block"
          required
          inputMode="numeric"
          value={end}
          onChange={(e) => change(setEnd, e.target.value)}
        />
      </div>
      <Flex className="mt-4 justify-end">
        <Button
          className="primary cursor-pointer"
          disabled={busy || !version.data || !authority.data || !attempt.checked || attempt.blocked}
          onClick={() => void simulate()}
        >
          Simulate
        </Button>
      </Flex>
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
