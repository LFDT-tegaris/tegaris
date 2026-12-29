'use client';

import { Box, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import {
  ciglGrantDefinitionSchema,
  ciglGrantSubjectSchema,
} from '../../../services/control-api/src/configuration/cigl/grant-contract';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { loadRoles } from '../lib/roles';
import { interactionSurfaces } from '../lib/interaction';
import { useMethodOptions } from '../lib/use-method-options';
import { ciglMethodLabel, useCiglMethods, useCiglRoleNames } from '../lib/use-cigl-methods';
import { verifySessionActor } from '../lib/verify-session-actor';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
import { SearchCombobox } from './search-combobox';

const subjects = [
  { value: 'ROLE', label: 'Role' },
  { value: 'USER', label: 'User' },
  { value: 'GROUP', label: 'Group' },
  { value: 'WORKLOAD', label: 'Workload' },
  { value: 'PARTICIPANT', label: 'This Participant' },
  { value: 'ANY_AUTHENTICATED', label: 'Any authenticated caller' },
];
type Draft = {
  binding: string;
  bindingRevision: string;
  method: string;
  selector: string;
  methodRevision: string;
  subjectKind: string;
  subjectId: string;
  surface: string;
  effect: string;
};
const empty: Draft = {
  binding: '',
  bindingRevision: '',
  method: '',
  selector: '',
  methodRevision: '',
  subjectKind: '',
  subjectId: '',
  surface: '',
  effect: '',
};

/** Prepare only the owner's existing grant definition; the owner still validates its current sources. */
export function CiglGrantFields({
  actor,
  active,
  disabled,
  onChange,
}: {
  actor: SimulationActor;
  active: boolean;
  disabled: boolean;
  onChange: (fields: Record<string, string>) => void;
}) {
  const [draft, setDraft] = useState<Draft>(empty);
  const [methodSearch, setMethodSearch] = useState('');
  const [subjectInput, setSubjectInput] = useState('');
  const [subjectSearch, setSubjectSearch] = useState('');
  const unavailable = disabled || !active;
  const bindings = useMethodOptions(actor, active && !disabled, draft.binding, '', false);
  useEffect(() => {
    const timer = setTimeout(() => setSubjectSearch(subjectInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [subjectInput]);
  useEffect(() => {
    const subject =
      draft.subjectKind === 'ANY_AUTHENTICATED'
        ? { kind: draft.subjectKind }
        : {
            kind: draft.subjectKind,
            id: draft.subjectKind === 'PARTICIPANT' ? actor.participantId : draft.subjectId,
          };
    const definition = ciglGrantDefinitionSchema.safeParse({
      runtimeBindingId: draft.binding,
      selector: draft.selector,
      subject,
      surface: draft.surface,
      effect: draft.effect,
    });
    onChange({
      definition: definition.success ? JSON.stringify(definition.data) : '',
      expectedRuntimeBindingRevision: draft.bindingRevision,
      expectedMethodRevision: draft.methodRevision,
    });
  }, [actor.participantId, draft, onChange]);
  const scope = [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const methods = useCiglMethods(actor, draft.binding, active && !disabled);
  const methodRoles = useCiglRoleNames(actor, active && !disabled && !!methods.data?.length);
  const subjectOptions = useQuery({
    queryKey: ['cigl-grant-subject-options', ...scope, draft.subjectKind, subjectSearch],
    enabled: active && !disabled && ['ROLE', 'USER', 'GROUP'].includes(draft.subjectKind),
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      if (draft.subjectKind === 'ROLE') {
        const page = await loadRoles(actor, subjectSearch, 'ACTIVE', null, signal);
        return page.items.slice(0, 10).map(({ effect }) => ({
          value: effect.roleId,
          label: effect.displayName,
        }));
      }
      const group = draft.subjectKind === 'GROUP';
      const params = new URLSearchParams({
        search: subjectSearch,
        state: 'ACTIVE',
        limit: '10',
        ...(!group ? { kind: 'USER', view: 'summary' } : {}),
      });
      const response = await fetch(
        `/api/v1/ui/${group ? 'group-catalogue' : 'principal-catalogue'}?${params}`,
        { cache: 'no-store', signal },
      );
      const body = z
        .object({
          actor: simulationActor,
          items: z.array(z.object({ effect: z.record(z.string(), z.unknown()) })).max(10),
          nextCursor: z.string().nullable(),
          authorizedEmpty: z.boolean(),
        })
        .parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(body.actor, actor) ||
        body.authorizedEmpty !== (body.items.length === 0)
      )
        throw Error('Subject context changed');
      const values = body.items.map(({ effect }) => {
        if (effect.participantId !== actor.participantId || effect.state !== 'ACTIVE')
          throw Error('Subject scope changed');
        if (group) {
          const row = z.object({ groupId: z.uuid(), groupName: z.string() }).parse(effect);
          return { value: row.groupId, label: row.groupName };
        }
        const row = z
          .object({ principalId: z.uuid(), displayLabel: z.string(), kind: z.literal('USER') })
          .parse(effect);
        return { value: row.principalId, label: row.displayLabel };
      });
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return values;
    },
  });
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
    .filter((item) => item.label.toLowerCase().includes(methodSearch.toLowerCase()));
  return (
    <Box display={active ? 'block' : 'none'} className="md:col-span-2">
      <div className="grid gap-x-4 md:grid-cols-2">
        <SearchCombobox
          label="Contract deployment"
          placeholder="Search by full contract address"
          value={draft.binding}
          items={bindingItems}
          loading={bindings.bindings.isFetching}
          disabled={unavailable}
          required
          onSearch={(value) => {
            bindings.setInput(value);
            setDraft((old) => ({
              ...old,
              binding: '',
              bindingRevision: '',
              method: '',
              selector: '',
              methodRevision: '',
            }));
          }}
          onSelect={(value) => {
            const item = bindings.bindings.data?.items.find(
              (x) => x.category === 'bindings' && x.record.runtimeBindingId === value,
            );
            if (item?.category === 'bindings')
              setDraft((old) => ({
                ...old,
                binding: value,
                bindingRevision: item.record.revision,
                method: '',
                selector: '',
                methodRevision: '',
              }));
          }}
        />
        <SearchCombobox
          label="Method policy"
          placeholder="Search configured methods"
          value={draft.method}
          items={methodItems}
          loading={methods.isFetching || methodRoles.isFetching}
          disabled={unavailable || !draft.binding}
          required
          onSearch={(value) => {
            setMethodSearch(value);
            setDraft((old) => ({ ...old, method: '', selector: '', methodRevision: '' }));
          }}
          onSelect={(value) => {
            const item = methods.data?.find((x) => x.record.contractMethodPolicyId === value);
            if (item)
              setDraft((old) => ({
                ...old,
                method: value,
                selector: item.record.selector,
                methodRevision: item.record.revision,
              }));
          }}
        />
        <Box className="my-4">
          <FloatingChakraSelect
            label="Subject type"
            placeholder="Choose a subject"
            value={draft.subjectKind}
            options={subjects}
            disabled={unavailable}
            required
            onChange={(value) => {
              setDraft((old) => ({ ...old, subjectKind: value, subjectId: '' }));
              setSubjectInput('');
            }}
          />
        </Box>
        {['ROLE', 'USER', 'GROUP', 'WORKLOAD'].includes(draft.subjectKind) ? (
          draft.subjectKind === 'WORKLOAD' ? (
            <FloatingInput
              label="Subject reference"
              placeholder="urn:openpc:workload:…"
              value={draft.subjectId}
              disabled={unavailable}
              required
              onChange={(event) =>
                setDraft((old) => ({ ...old, subjectId: event.target.value.trim() }))
              }
            />
          ) : (
            <SearchCombobox
              label="Subject"
              placeholder="Search subjects or enter reference"
              value={draft.subjectId}
              items={
                draft.subjectId &&
                !(subjectOptions.data ?? []).some((item) => item.value === draft.subjectId)
                  ? [
                      { value: draft.subjectId, label: `Subject …${draft.subjectId.slice(-6)}` },
                      ...(subjectOptions.data ?? []),
                    ]
                  : (subjectOptions.data ?? [])
              }
              loading={subjectOptions.isFetching || subjectInput.trim() !== subjectSearch}
              disabled={unavailable}
              required
              onSearch={(value) => {
                setSubjectInput(value);
                const id = value.trim();
                setDraft((old) => ({
                  ...old,
                  subjectId: ciglGrantSubjectSchema.safeParse({ kind: old.subjectKind, id }).success
                    ? id
                    : '',
                }));
              }}
              onSelect={(value) => setDraft((old) => ({ ...old, subjectId: value }))}
            />
          )
        ) : (
          <Box aria-hidden="true" />
        )}
        <Box className="my-4">
          <FloatingChakraSelect
            label="Interaction surface"
            placeholder="Choose a surface"
            value={draft.surface}
            options={interactionSurfaces.map((option) => ({ ...option }))}
            disabled={unavailable}
            required
            onChange={(surface) => setDraft((old) => ({ ...old, surface }))}
          />
        </Box>
        <Box className="my-4">
          <FloatingChakraSelect
            label="Effect"
            placeholder="Choose an effect"
            value={draft.effect}
            options={[
              { value: 'ALLOW', label: 'Allow' },
              { value: 'DENY', label: 'Deny' },
            ]}
            disabled={unavailable}
            required
            onChange={(effect) => setDraft((old) => ({ ...old, effect }))}
          />
        </Box>
      </div>
      {(methods.isError || bindings.bindings.isError || subjectOptions.isError) && (
        <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
          Some choices are unavailable. Refresh this page or use the advanced grant definition.
        </Text>
      )}
      <Text className="mt-3 text-xs text-[var(--ui-muted)]">
        Search by full contract address or subject name. Up to 10 matches are shown.
      </Text>
    </Box>
  );
}
