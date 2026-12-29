'use client';

import { Box, Text } from '@chakra-ui/react';
import { useQuery, type UseQueryResult } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { ciglAnalysisDefinitionSchema } from '../../../services/control-api/src/configuration/cigl/analysis-contract';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { loadTargetPage, loadTargetRecord } from '../lib/event-targets';
import type { loadSimulationWorkloadCatalogue } from '../lib/simulation-workload-catalogue';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useMethodOptions } from '../lib/use-method-options';
import { ciglMethodLabel, useCiglMethods, useCiglRoleNames } from '../lib/use-cigl-methods';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
import { SearchCombobox } from './search-combobox';

const resource = /^urn:openpc:resource:([0-9a-f-]{36})$/u;
const workloadReference = /^urn:openpc:workload:[0-9a-f-]{36}$/u;

export function CiglAnalysisFields({
  actor,
  active,
  disabled,
  onChange,
  workloads,
}: {
  actor: SimulationActor;
  active: boolean;
  disabled: boolean;
  workloads: UseQueryResult<Awaited<ReturnType<typeof loadSimulationWorkloadCatalogue>>>;
  onChange: (fields: Record<string, string>) => void;
}) {
  const [target, setTarget] = useState('');
  const [targetInput, setTargetInput] = useState('');
  const [binding, setBinding] = useState('');
  const [bindingRevision, setBindingRevision] = useState('');
  const [method, setMethod] = useState('');
  const [methodRevision, setMethodRevision] = useState('');
  const [methodInput, setMethodInput] = useState('');
  const [workload, setWorkload] = useState('');
  const [workloadInput, setWorkloadInput] = useState('');
  const [workloadSearch, setWorkloadSearch] = useState('');
  const [inputKind, setInputKind] = useState('');
  const [transactionHash, setTransactionHash] = useState('');
  const [callIntentDigest, setCallIntentDigest] = useState('');
  const [lifetime, setLifetime] = useState('');
  const scope = [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const enabled = active && !disabled;
  const targets = useQuery({
    queryKey: ['cigl-analysis-targets', ...scope],
    enabled,
    staleTime: 30_000,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => loadTargetPage(actor, null, signal),
  });
  const targetDetail = useQuery({
    queryKey: ['cigl-analysis-target', ...scope, target],
    enabled: enabled && !!target,
    refetchOnWindowFocus: false,
    queryFn: ({ signal }) => loadTargetRecord(actor, target.slice(-36), signal),
  });
  const bindings = useMethodOptions(actor, enabled, binding, '', false);
  const methods = useCiglMethods(actor, binding, enabled);
  const methodRoles = useCiglRoleNames(actor, enabled && !!methods.data?.length);
  useEffect(() => {
    const timer = setTimeout(() => setWorkloadSearch(workloadInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [workloadInput]);
  const workloadNames = useQuery({
    queryKey: ['cigl-analysis-workload-names', ...scope, workloadSearch],
    enabled:
      enabled &&
      !!workloads.data?.modules.simulationWorkloads.length &&
      !workloads.data?.requiresStepUp,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search: workloadSearch,
        state: 'ACTIVE',
        kind: 'WORKLOAD',
        view: 'summary',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const page = z
        .object({
          actor: simulationActor,
          items: z
            .array(
              z.object({
                effect: z.object({
                  principalId: z.uuid(),
                  participantId: z.uuid(),
                  kind: z.literal('WORKLOAD'),
                  state: z.literal('ACTIVE'),
                  displayLabel: z.string(),
                }),
              }),
            )
            .max(10),
        })
        .parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.items.some(({ effect }) => effect.participantId !== actor.participantId)
      )
        throw Error('Workload context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page.items.map(({ effect }) => effect);
    },
  });
  const targetReady =
    targetDetail.data?.state === 'ACTIVE_MATCHED' &&
    targetDetail.data.activeGenerationDigest &&
    targetDetail.data.activeGenerationDigest === targetDetail.data.desiredGenerationDigest;
  useEffect(() => {
    const seconds = /^[0-9]+$/u.test(lifetime) ? Number(lifetime) : NaN;
    const input =
      inputKind === 'TRANSACTION'
        ? { transactionHash: transactionHash.trim() }
        : inputKind === 'READ'
          ? {
              schemaVersion: '2.0',
              executionKind: 'ETH_CALL',
              executionContextVersion: '1.0',
              callIntentDigest: callIntentDigest.trim(),
            }
          : {};
    const parsed = ciglAnalysisDefinitionSchema.safeParse({
      targetRuntimeId: target,
      expectedGenerationDigest: targetReady ? targetDetail.data?.activeGenerationDigest : '',
      runtimeBindingId: binding,
      contractMethodPolicyId: method,
      expectedRuntimeBindingRevision: bindingRevision,
      expectedMethodRevision: methodRevision,
      workloadId: workload,
      expiresInSeconds: seconds,
      ...input,
    });
    onChange({ definition: parsed.success ? JSON.stringify(parsed.data) : '' });
  }, [
    target,
    targetReady,
    targetDetail.data?.activeGenerationDigest,
    binding,
    bindingRevision,
    method,
    methodRevision,
    workload,
    inputKind,
    transactionHash,
    callIntentDigest,
    lifetime,
    onChange,
  ]);
  const targetItems = (targets.data?.items ?? [])
    .filter((item) => item.targetId.toLowerCase().includes(targetInput.toLowerCase()))
    .map((item) => ({
      value: item.targetId,
      label: `Runtime target …${item.targetId.slice(-6)}`,
    }));
  if (target && !targetItems.some((item) => item.value === target))
    targetItems.unshift({ value: target, label: `Runtime target …${target.slice(-6)}` });
  const bindingItems = (bindings.bindings.data?.items ?? []).flatMap((item) =>
    item.category === 'bindings' && item.record.state === 'BOUND'
      ? [
          {
            value: item.record.runtimeBindingId,
            label: `${item.record.displayName ?? item.record.logicalName ?? 'Contract'} · ${item.record.contractAddress}`,
          },
        ]
      : [],
  );
  const methodItems = (methods.data ?? [])
    .map(({ record }) => ({
      value: record.contractMethodPolicyId,
      label: ciglMethodLabel(record, methodRoles.data?.items),
    }))
    .filter((item) => item.label.toLowerCase().includes(methodInput.toLowerCase()));
  const workloadItems = (workloads.data?.modules.simulationWorkloads ?? [])
    .map((item) => ({
      value: item.workloadId,
      label:
        workloadNames.data?.find((name) => name.principalId === item.principalId)?.displayLabel ??
        `Workload …${item.workloadId.slice(-6)}`,
    }))
    .filter((item) =>
      `${item.label} ${item.value}`.toLowerCase().includes(workloadInput.toLowerCase()),
    );
  if (workload && !workloadItems.some((item) => item.value === workload))
    workloadItems.unshift({ value: workload, label: `Workload …${workload.slice(-6)}` });
  return (
    <Box display={active ? 'block' : 'none'} className="md:col-span-2">
      <div className="grid gap-x-4 md:grid-cols-2">
        <SearchCombobox
          label="Runtime target"
          placeholder="Search targets or enter reference"
          value={target}
          items={targetItems}
          loading={targets.isFetching}
          disabled={!enabled}
          onSearch={(value) => {
            setTargetInput(value);
            const input = value.trim().toLowerCase();
            const id = resource.exec(input)?.[1] ?? input;
            setTarget(z.uuid().safeParse(id).success ? `urn:openpc:resource:${id}` : '');
          }}
          onSelect={setTarget}
        />
        <SearchCombobox
          label="Workload"
          placeholder="Search workloads or enter reference"
          value={workload}
          items={workloadItems}
          loading={
            workloads.isFetching ||
            workloadNames.isFetching ||
            workloadInput.trim() !== workloadSearch
          }
          disabled={!enabled}
          onSearch={(value) => {
            setWorkloadInput(value);
            const input = value.trim().toLowerCase();
            setWorkload(workloadReference.test(input) ? input : '');
          }}
          onSelect={setWorkload}
        />
        <SearchCombobox
          label="Contract deployment"
          placeholder="Search by full contract address"
          value={binding}
          items={bindingItems}
          loading={bindings.bindings.isFetching}
          disabled={!enabled}
          onSearch={(value) => {
            bindings.setInput(value);
            setBinding('');
            setBindingRevision('');
            setMethod('');
            setMethodRevision('');
            setMethodInput('');
          }}
          onSelect={(value) => {
            const item = bindings.bindings.data?.items.find(
              (item) => item.category === 'bindings' && item.record.runtimeBindingId === value,
            );
            if (item?.category === 'bindings') {
              setBinding(value);
              setBindingRevision(item.record.revision);
              setMethod('');
              setMethodRevision('');
              setMethodInput('');
            }
          }}
        />
        <SearchCombobox
          label="Method policy"
          placeholder="Search configured methods"
          value={method}
          items={methodItems}
          loading={methods.isFetching || methodRoles.isFetching}
          disabled={!enabled || !binding}
          onSearch={(value) => {
            setMethodInput(value);
            setMethod('');
            setMethodRevision('');
          }}
          onSelect={(value) => {
            const item = methods.data?.find((item) => item.record.contractMethodPolicyId === value);
            if (item) {
              setMethod(value);
              setMethodRevision(item.record.revision);
            }
          }}
        />
        <Box className="my-4">
          <FloatingChakraSelect
            label="Analysis input"
            placeholder="Choose input type"
            value={inputKind}
            options={[
              { value: 'TRANSACTION', label: 'Signed transaction' },
              { value: 'READ', label: 'Read call intent' },
            ]}
            disabled={!enabled}
            required
            onChange={setInputKind}
          />
        </Box>
        {inputKind === 'TRANSACTION' ? (
          <FloatingInput
            label="Transaction hash"
            value={transactionHash}
            disabled={!enabled}
            required
            onChange={(event) => setTransactionHash(event.target.value)}
          />
        ) : inputKind === 'READ' ? (
          <FloatingInput
            label="Read intent digest"
            value={callIntentDigest}
            disabled={!enabled}
            required
            onChange={(event) => setCallIntentDigest(event.target.value)}
          />
        ) : (
          <Box aria-hidden="true" />
        )}
        <FloatingInput
          label="Analysis validity (seconds)"
          type="number"
          min={30}
          max={900}
          step="1"
          placeholder="30–900"
          value={lifetime}
          disabled={!enabled}
          required
          onChange={(event) => setLifetime(event.target.value)}
        />
      </div>
      {targets.data?.nextCursor && (
        <Text className="text-xs text-[var(--ui-muted)]">
          More targets exist; enter a target reference to select one not shown.
        </Text>
      )}
      {target && targetDetail.data && !targetReady && (
        <Text role="status" className="text-sm text-[var(--ui-warning)]">
          The selected target has no matched active generation.
        </Text>
      )}
      {(targets.isError ||
        targetDetail.isError ||
        bindings.bindings.isError ||
        methods.isError ||
        workloads.isError) && (
        <Text role="status" className="text-sm text-[var(--ui-warning)]">
          Some choices could not be loaded. Refresh or use the advanced definition.
        </Text>
      )}
    </Box>
  );
}
