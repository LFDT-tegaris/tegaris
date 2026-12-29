'use client';

import { Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { type SimulationActor } from '../lib/event-simulation';
import { type FactRetirementInput } from '../lib/fact-retirement';
import { verifySessionActor } from '../lib/verify-session-actor';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';

const reference = z.string().regex(/^urn:openpc:resource:[0-9a-f-]{36}$/u);
const hostsResponse = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  evidenceId: reference,
  hosts: z.object({
    authority: z.literal('NONE'),
    items: z
      .array(
        z.object({
          hostDigest: z.string().regex(/^[0-9a-f]{64}$/u),
          targetId: z.string(),
          store: z.string(),
        }),
      )
      .max(256),
  }),
});
const policiesResponse = z.object({
  actor: z.object({ participantId: z.string(), privacyDomainId: z.string() }),
  retentionPoliciesUnavailable: z.boolean(),
  retentionPolicies: z
    .object({
      items: z
        .array(
          z.object({
            retentionPolicyId: reference,
            participantId: z.string(),
            state: z.string(),
            dataClass: z.string(),
            deletionMode: z.string(),
            policyVersion: z.string(),
          }),
        )
        .max(50),
      nextCursor: z.string().nullable(),
    })
    .nullable(),
});
export function FactRetirementPreparation({
  actor,
  source,
  onPrepare,
  onClear,
}: {
  actor: SimulationActor;
  source: 'fact' | 'candidate';
  onPrepare: (value: FactRetirementInput) => void;
  onClear: () => void;
}) {
  const client = useQueryClient();
  const [input, setInput] = useState(''),
    [id, setId] = useState(''),
    [target, setTarget] = useState(''),
    [policy, setPolicy] = useState(''),
    [cursor, setCursor] = useState<string | null>(null),
    [history, setHistory] = useState<(string | null)[]>([]),
    [visible, setVisible] = useState(true),
    [error, setError] = useState('');
  useEffect(() => {
    const hide = () => {
      setVisible(false);
      setInput('');
      setId('');
      setTarget('');
      setPolicy('');
      setCursor(null);
      setHistory([]);
      void client.cancelQueries({ queryKey: ['fact-retirement-preparation'] });
      client.removeQueries({ queryKey: ['fact-retirement-preparation'] });
    };
    const focus = () => setVisible(true);
    const visibility = () => {
      if (document.visibilityState !== 'visible') hide();
    };
    window.addEventListener('blur', hide);
    window.addEventListener('focus', focus);
    document.addEventListener('visibilitychange', visibility);
    return () => {
      window.removeEventListener('blur', hide);
      window.removeEventListener('focus', focus);
      document.removeEventListener('visibilitychange', visibility);
      void client.cancelQueries({ queryKey: ['fact-retirement-preparation'] });
      client.removeQueries({ queryKey: ['fact-retirement-preparation'] });
    };
  }, [client]);
  const hosts = useQuery({
    queryKey: ['fact-retirement-preparation', ...Object.values(actor), source, id],
    enabled: visible && !!id,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const query = source === 'fact' ? 'factRetirementRecordId' : 'candidateRetirementRecordId';
      const response = await fetch(
        `/api/v1/ui/evidence-workbench?${new URLSearchParams({ [query]: id })}`,
        { cache: 'no-store', signal },
      );
      const value = hostsResponse.parse(response.ok ? await response.json() : undefined);
      if (
        value.actor.participantId !== actor.participantId ||
        value.actor.privacyDomainId !== actor.privacyDomainId ||
        value.evidenceId !== `urn:openpc:resource:${id}` ||
        value.hosts.items.some(
          (item) => item.store !== (source === 'fact' ? 'openpc_facts' : 'openpc_candidate_index'),
        )
      )
        throw Error('Target scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.hosts.items;
    },
  });
  const policies = useQuery({
    queryKey: ['fact-retirement-preparation', ...Object.values(actor), 'policies', cursor],
    enabled: visible && !!id,
    retry: false,
    gcTime: 0,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const query = new URLSearchParams();
      if (cursor) query.set('retentionCursor', cursor);
      const response = await fetch(`/api/v1/ui/evidence-workbench?${query}`, {
        cache: 'no-store',
        signal,
      });
      const value = policiesResponse.parse(response.ok ? await response.json() : undefined);
      if (
        value.actor.participantId !== actor.participantId ||
        value.actor.privacyDomainId !== actor.privacyDomainId ||
        value.retentionPoliciesUnavailable ||
        !value.retentionPolicies ||
        value.retentionPolicies.items.some(
          (item) => item.participantId !== `urn:openpc:participant:${actor.participantId}`,
        )
      )
        throw Error('Policy scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value.retentionPolicies;
    },
  });
  const active = (policies.data?.items ?? []).filter(
    (item) =>
      item.state === 'ACTIVE' &&
      item.dataClass === (source === 'fact' ? 'ADMITTED_FACT' : 'CANDIDATE_PROJECTION') &&
      item.deletionMode === (source === 'fact' ? 'ROW_DELETE' : 'PROJECTION_DELETE'),
  );
  if (!visible)
    return (
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        Evidence is hidden while this window is inactive.
      </Text>
    );
  return (
    <Box className="mt-5 max-w-[900px]">
      <Text className="text-sm text-[var(--ui-muted)]">
        Choose the exact evidence record, installed target and active retention policy. The owner
        resolves the archived source; approval and physical retirement are separate.
      </Text>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          onClear();
          const value = input.trim().replace(/^urn:openpc:resource:/u, '');
          if (!z.uuidv7().safeParse(value).success) {
            setError('Enter a valid evidence ID.');
            return;
          }
          setId(value);
          setTarget('');
          setPolicy('');
          setCursor(null);
          setHistory([]);
          setError('');
        }}
      >
        <FloatingInput
          label="Evidence ID"
          required
          value={input}
          onChange={(event) => {
            onClear();
            setInput(event.target.value);
            setId('');
            setTarget('');
            setPolicy('');
          }}
        />
        {error && (
          <Text role="alert" className="text-sm text-[var(--ui-error)]">
            {error}
          </Text>
        )}
        <Flex className="justify-end">
          <Button type="submit" className="cursor-pointer">
            Find targets and policies
          </Button>
        </Flex>
      </form>
      {id && (
        <>
          <div className="grid gap-x-4 md:grid-cols-2">
            <div className="my-4">
              <FloatingChakraSelect
                label="Installed target"
                required
                placeholder={hosts.isFetching ? 'Loading targets…' : 'Choose a target'}
                value={target}
                options={(hosts.data ?? []).map((item) => ({
                  value: item.hostDigest,
                  label: `${item.targetId} · ${item.store}`,
                }))}
                onChange={(value) => {
                  onClear();
                  setTarget(value);
                }}
              />
            </div>
            <div className="my-4">
              <FloatingChakraSelect
                label="Active retention policy"
                required
                placeholder={policies.isFetching ? 'Loading policies…' : 'Choose a policy'}
                value={policy}
                options={active.map((item) => ({
                  value: item.retentionPolicyId,
                  label: `${item.policyVersion} · ${item.retentionPolicyId}`,
                }))}
                onChange={(value) => {
                  onClear();
                  setPolicy(value);
                }}
              />
            </div>
          </div>
          {(hosts.isError || policies.isError) && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              Targets or retention policies could not be confirmed in this workspace.
            </Text>
          )}
          {!policies.isFetching && !active.length && !policies.isError && (
            <Text className="text-sm text-[var(--ui-muted)]">
              No matching active policy on this page. Browse the next page or govern the required
              policy first.
            </Text>
          )}
          <Flex className="mt-3 flex-wrap justify-end gap-2">
            <Button
              disabled={!history.length || policies.isFetching}
              onClick={() => {
                onClear();
                setCursor(history[history.length - 1] ?? null);
                setHistory(history.slice(0, -1));
                setPolicy('');
              }}
            >
              Previous policies
            </Button>
            <Button
              disabled={!policies.data?.nextCursor || policies.isFetching}
              onClick={() => {
                onClear();
                if (policies.data?.nextCursor) {
                  setHistory([...history, cursor]);
                  setCursor(policies.data.nextCursor);
                  setPolicy('');
                }
              }}
            >
              Next policies
            </Button>
            <Button
              className="primary cursor-pointer"
              disabled={
                !target ||
                !policy ||
                hosts.isFetching ||
                policies.isFetching ||
                hosts.isError ||
                policies.isError ||
                !hosts.data?.some((item) => item.hostDigest === target) ||
                !active.some((item) => item.retentionPolicyId === policy)
              }
              onClick={() =>
                onPrepare({
                  evidenceId: `urn:openpc:resource:${id}`,
                  hostDigest: target,
                  retentionPolicyId: policy,
                })
              }
            >
              Review retirement
            </Button>
          </Flex>
        </>
      )}
    </Box>
  );
}
