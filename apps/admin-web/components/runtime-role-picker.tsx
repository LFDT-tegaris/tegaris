'use client';
import { Accordion, Box, Button, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { authorityRoleClasses } from '../../../packages/security-kernel/src/authority-role-classes';
import { roleSummary } from '../lib/roles';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { SearchCombobox } from './search-combobox';
import { CopyValue } from './copy-value';
import { FloatingTextarea } from './floating-field';

const rolePage = z.object({
  actor: simulationActor,
  items: z.array(z.object({ effect: roleSummary })).max(10),
  nextCursor: z.string().nullable(),
  completeness: z.enum(['COMPLETE', 'UNKNOWN']),
  authorizedEmpty: z.boolean(),
});
export function RuntimeRolePicker({
  actor,
  label,
  roles,
  disabled,
  onChange,
}: {
  actor: SimulationActor;
  label: string;
  roles: string[];
  disabled: boolean;
  onChange: (roles: string[]) => void;
}) {
  const [input, setInput] = useState('');
  const [search, setSearch] = useState('');
  const [labels, setLabels] = useState<Record<string, string>>({});
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(timer);
  }, [input]);
  const query = useQuery({
    queryKey: [
      'runtime-role-options',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      search,
    ],
    enabled: !disabled,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        search,
        state: 'ACTIVE',
        roleClass: authorityRoleClasses.runtime,
        view: 'summary',
        limit: '10',
      });
      const response = await fetch(`/api/v1/ui/role-catalogue?${params}`, {
        cache: 'no-store',
        signal,
      });
      const page = rolePage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.authorizedEmpty !== (page.items.length === 0 && page.nextCursor === null) ||
        page.items.some(
          ({ effect }) =>
            effect.participantId !== actor.participantId ||
            effect.state !== 'ACTIVE' ||
            effect.roleClass !== authorityRoleClasses.runtime ||
            effect.roleId !== `urn:openpc:role:${effect.id}`,
        )
      )
        throw Error('Role context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  return (
    <Box>
      <SearchCombobox
        key={roles.join('|')}
        label={label}
        placeholder="Search active runtime roles"
        value=""
        disabled={disabled}
        loading={query.isFetching || input.trim() !== search}
        items={(query.data?.items ?? [])
          .filter(({ effect }) => !roles.includes(effect.roleId))
          .map(({ effect }) => ({ value: effect.roleId, label: effect.displayName }))}
        onSearch={setInput}
        onSelect={(value) => {
          const selected = query.data?.items.find(({ effect }) => effect.roleId === value);
          if (selected)
            setLabels((previous) => ({ ...previous, [value]: selected.effect.displayName }));
          onChange([...new Set([...roles, value])].sort());
          setInput('');
        }}
      />
      {query.isError && (
        <Text role="alert" className="text-sm text-[var(--ui-warning)]">
          Runtime roles could not be read. Try again before selecting a role.
        </Text>
      )}
      {roles.some(Boolean) && (
        <Flex className="mt-2 flex-wrap gap-2">
          {[...new Set(roles.filter(Boolean))].map((role) => (
            <Flex
              key={role}
              className="items-center gap-2 rounded-md border border-[var(--ui-border)] px-2 py-1"
            >
              {(labels[role] ||
                query.data?.items.find(({ effect }) => effect.roleId === role)?.effect
                  .displayName) && (
                <Text
                  className="max-w-[220px] truncate text-sm"
                  title={
                    labels[role] ??
                    query.data?.items.find(({ effect }) => effect.roleId === role)?.effect
                      .displayName
                  }
                >
                  {labels[role] ??
                    query.data?.items.find(({ effect }) => effect.roleId === role)?.effect
                      .displayName}
                </Text>
              )}
              <CopyValue value={role} label="runtime role" />
              <Button
                variant="ghost"
                size="xs"
                disabled={disabled}
                aria-label={`Remove role ${role}`}
                onClick={() => onChange(roles.filter((entry) => entry !== role))}
              >
                Remove
              </Button>
            </Flex>
          ))}
        </Flex>
      )}
      <Accordion.Root collapsible className="mt-2">
        <Accordion.Item value="exact-roles">
          <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-2 text-left text-sm text-[var(--ui-link)]">
            Enter exact role references <Accordion.ItemIndicator />
          </Accordion.ItemTrigger>
          <Accordion.ItemContent>
            <Accordion.ItemBody>
              <FloatingTextarea
                label="Runtime role references, one per line"
                disabled={disabled}
                value={roles.join('\n')}
                onChange={(event) =>
                  onChange(event.target.value.split('\n').map((role) => role.trim()))
                }
              />
            </Accordion.ItemBody>
          </Accordion.ItemContent>
        </Accordion.Item>
      </Accordion.Root>
    </Box>
  );
}
