'use client';
import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { visibilitySimulationRequestSchema } from '../../../services/module-registry/src/event-simulation-contract';
import {
  loadSimulationAction,
  sameSimulationActor,
  simulationActor,
  type SimulationResult,
} from '../lib/event-simulation';
import { executeSimulation, UnknownSimulationAttempt } from '../lib/simulation-command';
import { BackLink } from './back-link';
import { FloatingInput } from './floating-field';
import { actorKey, useSession } from './session';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { SimulationAttemptNotice, useSimulationAttempt } from './simulation-attempt-notice';

const projection = z.object({
  authoritative: z.literal(false),
  authorityGeneration: z.string().regex(/^sha256:[0-9a-f]{64}$/),
  truthState: z.enum(['SUCCESS', 'DENIED', 'UNKNOWN']),
  effects: z.array(z.enum(['ALLOW', 'DENY'])),
  subjectRef: z.string(),
  resourceRef: z.string(),
  explanationRefs: z.array(z.string()),
});
export function VisibilitySimulation({ versionId }: { versionId: string }) {
  const session = useSession();
  return (
    <ScopedVisibilitySimulation
      key={`${actorKey(session.data).join(':')}:${versionId}`}
      versionId={versionId}
    />
  );
}
function ScopedVisibilitySimulation({ versionId }: { versionId: string }) {
  const session = useSession();
  const parsedActor = simulationActor.safeParse(session.data);
  const actor = parsedActor.success ? parsedActor.data : null;
  const [policy, setPolicy] = useState('');
  const [purpose, setPurpose] = useState('STATE_READ');
  const [dimensions, setDimensions] = useState('EXISTENCE,METADATA,PAYLOAD');
  const [fields, setFields] = useState('');
  const [result, setResult] = useState<SimulationResult>();
  const [effective, setEffective] = useState<z.infer<typeof projection>>();
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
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
    queryKey: ['visibility-version', ...actorKey(session.data), versionId],
    enabled: !!actor,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      const response = await fetch(
        `/api/v1/ui/policy-release-workbench?${new URLSearchParams({ policyVersionId: versionId })}`,
        { cache: 'no-store', signal },
      );
      if (!response.ok) throw Error('Policy version unavailable');
      const value = z
        .object({ version: z.object({ policyVersionId: z.string(), policySetId: z.string() }) })
        .parse(await response.json()).version;
      if (value.policyVersionId !== `urn:openpc:policy-version:${versionId}`)
        throw Error('Version changed');
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store', signal });
      if (!current.ok) throw Error('Workspace changed');
      const checked = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PARTICIPANT') })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(actor, checked)) throw Error('Workspace changed');
      return value;
    },
    refetchOnWindowFocus: false,
  });
  const authority = useQuery({
    queryKey: ['simulation-action-authority', ...actorKey(session.data)],
    enabled: !!actor,
    queryFn: ({ signal }) => {
      if (!actor) throw Error('Workspace unavailable');
      return loadSimulationAction(actor, signal);
    },
  });
  const invalidate = () => {
    generation.current++;
    setResult(undefined);
    setEffective(undefined);
    setStatus('');
  };
  const input = () =>
    visibilitySimulationRequestSchema.safeParse({
      visibilityPolicyId: policy.trim(),
      purpose: purpose.trim(),
      dimensions: dimensions
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean),
      fields: fields
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean),
    });
  async function simulate() {
    if (!attempt.checked || attempt.blocked) return;
    const value = input();
    if (!actor || !authority.data || !version.data || !value.success) {
      setStatus('Enter a valid policy ID, purpose, dimensions and fields.');
      return;
    }
    if (!navigator.locks) {
      setStatus('Simulation coordination is unavailable; no request was sent.');
      return;
    }
    setBusy(true);
    setResult(undefined);
    setEffective(undefined);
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
          const response = await executeSimulation({
            actor,
            action: authority.data!,
            versionId,
            attemptKey,
            requestBody: { policyVersionId: versionId, ...value.data },
            isCurrent: () => generation.current === turn,
            keyPrefix: 'policy-simulate',
          });
          if (generation.current === turn) {
            setResult(response);
            setStatus('Simulation completed. It does not grant access.');
          }
        },
      );
    } catch (error) {
      if (generation.current === turn) {
        attempt.refresh();
        setStatus(
          error instanceof UnknownSimulationAttempt
            ? `Outcome unknown. Reconcile original request ${error.requestId} before retrying.`
            : 'Simulation unavailable. No new request should be submitted until any original is reconciled.',
        );
      }
    } finally {
      setBusy(false);
    }
  }
  async function readEffective() {
    const value = input();
    if (!actor || !version.data || !value.success) {
      setStatus('Enter a valid policy ID, purpose, dimensions and fields.');
      return;
    }
    setBusy(true);
    setEffective(undefined);
    setResult(undefined);
    const turn = generation.current;
    try {
      const params = new URLSearchParams({
        policySetId: version.data.policySetId,
        visibilityPolicyId: value.data.visibilityPolicyId,
        purpose: value.data.purpose,
        dimensions: value.data.dimensions.join(','),
        fields: value.data.fields.join(','),
      });
      const response = await fetch(`/api/v1/ui/effective-access?${params}`, { cache: 'no-store' });
      if (response.status === 404) {
        if (generation.current === turn)
          setStatus('No active policy is available for this request.');
        return;
      }
      if (!response.ok) throw Error('Unavailable');
      const data = projection.parse(await response.json());
      const current = await fetch('/api/v1/ui/local-session', { cache: 'no-store' });
      if (!current.ok) throw Error('Workspace changed');
      const checked = z
        .object({ authenticated: z.literal(true), contextMode: z.literal('PARTICIPANT') })
        .and(simulationActor)
        .parse(await current.json());
      if (!sameSimulationActor(actor, checked)) throw Error('Workspace changed');
      if (generation.current === turn) {
        setEffective(data);
        setStatus('Current owner preview; this does not grant access.');
      }
    } catch {
      if (generation.current === turn) setStatus('Effective access preview is unavailable.');
    } finally {
      setBusy(false);
    }
  }
  return (
    <Box className="max-w-[1100px]">
      <BackLink href={`/policies/versions/${versionId}`}>Policy version</BackLink>
      <h1>Simulate visibility</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Evaluate an exact policy version or inspect the current active policy preview. Neither
        grants access.
      </Text>
      <SimulationAttemptNotice attempt={attempt} />
      {version.isLoading && (
        <Text role="status" className="mt-5 text-sm text-[var(--ui-muted)]">
          Loading policy version…
        </Text>
      )}
      {version.isError && (
        <Text role="alert" className="mt-5 text-[var(--ui-error)]">
          Policy version is unavailable in this workspace.
        </Text>
      )}
      {authority.isError && (
        <Text role="alert" className="mt-5 text-sm text-[var(--ui-error)]">
          Simulation authority is unavailable. Refresh the workspace before simulating.
        </Text>
      )}
      <div className="mt-6 grid gap-x-4 md:grid-cols-2">
        <FloatingInput
          label="Visibility policy ID"
          required
          value={policy}
          onChange={(e) => {
            invalidate();
            setPolicy(e.target.value);
          }}
        />
        <FloatingInput
          label="Purpose"
          required
          value={purpose}
          onChange={(e) => {
            invalidate();
            setPurpose(e.target.value);
          }}
        />
        <FloatingInput
          label="Dimensions (comma-separated)"
          required
          value={dimensions}
          onChange={(e) => {
            invalidate();
            setDimensions(e.target.value);
          }}
        />
        <FloatingInput
          label="Fields (comma-separated)"
          value={fields}
          onChange={(e) => {
            invalidate();
            setFields(e.target.value);
          }}
        />
      </div>
      <Flex className="mt-4 justify-end gap-2">
        <Button
          className="secondary cursor-pointer"
          disabled={busy || !version.data}
          onClick={() => void readEffective()}
        >
          Check effective access
        </Button>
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
            <DetailRow label="Permissions" help="Permissions reported by this simulation.">
              {result.evaluation.permissions.join(', ') || 'No permissions'}
            </DetailRow>
            <DetailRow
              label="Completed"
              help="When the simulation owner completed this evaluation."
            >
              {new Date(result.completedAt).toLocaleString()}
            </DetailRow>
          </dl>
        </Box>
      )}
      {effective && (
        <Box className="mt-5">
          <h2>Active policy preview</h2>
          <dl className="mt-3 max-w-[1000px]">
            <DetailRow
              label="Result"
              help="The owner-observed preview; it is not an authorization grant."
            >
              <StatusBadge label={effective.truthState} />
            </DetailRow>
            <DetailRow
              label="Effects"
              help="Effects returned for the requested visibility dimensions."
            >
              {effective.effects.join(', ') || 'No effects'}
            </DetailRow>
            <DetailRow label="Authority generation" help="The generation used for this preview.">
              <CopyValue value={effective.authorityGeneration} label="authority generation" />
            </DetailRow>
            <DetailRow label="Subject" help="The subject of the owner-observed preview.">
              <CopyValue value={effective.subjectRef} label="subject reference" />
            </DetailRow>
            <DetailRow label="Resource" help="The resource of the owner-observed preview.">
              <CopyValue value={effective.resourceRef} label="resource reference" />
            </DetailRow>
          </dl>
        </Box>
      )}
    </Box>
  );
}
