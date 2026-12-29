'use client';
import { BackLink } from './back-link';

import { Box, Button, Checkbox, Drawer, Flex, Portal, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';

import { useEffect, useRef, useState } from 'react';
import { z } from 'zod';
import { actorKey, useSession } from './session';
import { FloatingInput } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { CopyValue } from './copy-value';
import { DataTable } from './data-table';
import {
  simulationActor,
  sameSimulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { usePrivacyExplorerLease } from '../lib/use-workflow-lease';

const endpoint = '/api/v1/ui/privacy-explorer';
const pendingKey = 'openpc:privacy-explorer-original:v1';
const actorShape = z.object({
  principalId: z.string(),
  participantId: z.string(),
  privacyDomainId: z.string(),
});
const profileShape = z.object({
  registrationId: z.string(),
  state: z.enum(['REGISTERED', 'REVOKED']),
  profile: z.object({
    operationVersions: z.array(
      z.object({ operationId: z.string(), acceptedDataClassIds: z.array(z.string()) }),
    ),
    allowedFieldIds: z.array(z.string()),
    allowedFilterIds: z.array(z.string()),
    maximumPageSize: z.number().int().min(1).max(1000),
  }),
});
const viewShape = z.object({
  actor: actorShape,
  actorKey: z.string().regex(/^sha256:[a-f0-9]{64}$/),
  profile: profileShape,
});
const originalShape = z.object({
  actor: simulationActor,
  occurrenceId: z.uuid(),
  actorKey: z.string().regex(/^sha256:[a-f0-9]{64}$/),
});
const scalar = z.union([z.string(), z.number().int().safe(), z.boolean(), z.null()]);
const resultShape = z.object({
  actorKey: z.string(),
  occurrenceId: z.uuid(),
  result: z.object({
    outcome: z.enum(['COMPLETE', 'PARTIAL', 'UNKNOWN', 'UNAVAILABLE']),
    records: z.array(
      z.object({
        id: z.string(),
        fields: z.array(z.object({ fieldId: z.string(), value: scalar })),
      }),
    ),
    page: z.object({ cursor: z.string().nullable(), gapFree: z.boolean() }),
  }),
});
const occurrenceShape = z.object({
  actorKey: z.string(),
  occurrence: z.object({
    occurrenceId: z.uuid(),
    state: z.enum(['OPEN', 'SUPPRESSED', 'INTERRUPTED', 'RELEASE_AUTHORIZED']),
    clientReceipt: z.literal('UNKNOWN'),
  }),
});
type Original = z.infer<typeof originalShape>;
type Filter = { fieldId: string; filterId: string; text: string };

export function PrivacyProjection() {
  const session = useSession();
  const actor = simulationActor.safeParse(session.data);
  return (
    <Scoped key={actorKey(session.data).join(':')} actor={actor.success ? actor.data : undefined} />
  );
}

function Scoped({ actor }: { actor?: SimulationActor }) {
  const lease = usePrivacyExplorerLease();
  const [profileInput, setProfileInput] = useState('');
  const [profileRef, setProfileRef] = useState('');
  const [purpose, setPurpose] = useState('');
  const [dataClass, setDataClass] = useState('');
  const [limit, setLimit] = useState('20');
  const [fields, setFields] = useState<string[]>([]);
  const [filters, setFilters] = useState<Filter[]>([]);
  const [result, setResult] = useState<z.infer<typeof resultShape> | undefined>();
  const [selectedRecord, setSelectedRecord] = useState<string | undefined>();
  const [original, setOriginal] = useState<Original | null | undefined>(undefined);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const inFlight = useRef<AbortController | undefined>(undefined);
  const profileQuery = useQuery({
    queryKey: [
      'privacy-profile',
      actor?.sessionId,
      actor?.principalId,
      actor?.participantId,
      actor?.privacyDomainId,
      actor?.contextEpoch,
      profileRef,
    ],
    enabled: !!actor && !!profileRef,
    retry: false,
    refetchOnWindowFocus: false,
    gcTime: 0,
    queryFn: async ({ signal }) => {
      if (!actor) throw Error('Context unavailable');
      const params = new URLSearchParams({ profileRef });
      const response = await fetch(`${endpoint}?${params}`, { cache: 'no-store', signal });
      if (!response.ok) throw Error('Profile unavailable');
      const value = viewShape.parse(await response.json());
      if (
        value.profile.registrationId !== profileRef ||
        value.actor.principalId !== actor.principalId ||
        value.actor.participantId !== actor.participantId ||
        value.actor.privacyDomainId !== actor.privacyDomainId
      )
        throw Error('Context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  useEffect(() => {
    try {
      const raw = localStorage.getItem(pendingKey);
      setOriginal(raw !== null ? originalShape.parse(JSON.parse(raw)) : null);
    } catch {
      setOriginal(undefined);
    }
    const hide = () => {
      inFlight.current?.abort();
      setResult(undefined);
      setSelectedRecord(undefined);
    };
    window.addEventListener('blur', hide);
    return () => {
      window.removeEventListener('blur', hide);
      inFlight.current?.abort();
    };
  }, []);
  if (!actor)
    return (
      <Box className="state">
        <h2>Workspace context unavailable</h2>
        <p>Refresh the Participant session.</p>
      </Box>
    );
  const view = profileQuery.data,
    profile = view?.profile.profile;
  const classes =
    profile?.operationVersions.find(
      (item) => item.operationId === 'PXI-READ-GOVERNED-PROJECTION/v1',
    )?.acceptedDataClassIds ?? [];
  function currentOriginal() {
    const raw = localStorage.getItem(pendingKey);
    return raw !== null ? originalShape.parse(JSON.parse(raw)) : null;
  }
  function isOriginal(expected: Original) {
    const actual = currentOriginal();
    return (
      !!actual &&
      sameSimulationActor(actual.actor, expected.actor) &&
      actual.actorKey === expected.actorKey &&
      actual.occurrenceId === expected.occurrenceId
    );
  }
  async function checkOriginal() {
    if (!actor) return;
    setBusy(true);
    setResult(undefined);
    try {
      const saved = currentOriginal();
      if (!saved || !sameSimulationActor(saved.actor, actor) || !lease.isHeld())
        throw Error('Original context unavailable');
      const controller = new AbortController();
      inFlight.current = controller;
      await verifySessionActor(actor, 'PARTICIPANT', controller.signal);
      const response = await fetch(
        `${endpoint}?${new URLSearchParams({ occurrenceId: saved.occurrenceId })}`,
        { cache: 'no-store', signal: controller.signal },
      );
      if (!response.ok) throw Error('Occurrence unavailable');
      const found = occurrenceShape.parse(await response.json());
      if (found.actorKey !== saved.actorKey || found.occurrence.occurrenceId !== saved.occurrenceId)
        throw Error('Occurrence mismatch');
      await verifySessionActor(actor, 'PARTICIPANT', controller.signal);
      if (!lease.isHeld() || !isOriginal(saved)) throw Error('Original changed');
      if (found.occurrence.state === 'OPEN') {
        setMessage(
          'The original occurrence is still open. Check it again before starting another request.',
        );
        return;
      }
      localStorage.removeItem(pendingKey);
      setOriginal(null);
      setMessage(
        `Original occurrence: ${found.occurrence.state}. Client receipt is unknown; the protected result cannot be reconstructed here.`,
      );
    } catch {
      setMessage(
        'The original occurrence could not be confirmed. It remains saved; do not retry the projection.',
      );
    } finally {
      inFlight.current = undefined;
      setBusy(false);
    }
  }
  async function project(cursor: string | null) {
    if (!actor || !view || !profile || view.profile.state !== 'REGISTERED' || !lease.isHeld())
      return;
    setBusy(true);
    setMessage('');
    setResult(undefined);
    setSelectedRecord(undefined);
    let saved: Original | undefined;
    try {
      if (currentOriginal()) throw Error('Original still pending');
      const count = Number(limit);
      if (
        !purpose.trim() ||
        !classes.includes(dataClass) ||
        !fields.length ||
        !Number.isInteger(count) ||
        count < 1 ||
        count > profile.maximumPageSize
      )
        throw Error('Invalid request');
      const parsedFilters = filters.map((filter) => ({
        fieldId: filter.fieldId,
        filterId: filter.filterId,
        value: scalar.parse(JSON.parse(filter.text)),
      }));
      if (
        parsedFilters.some(
          (filter) =>
            !fields.includes(filter.fieldId) || !profile.allowedFilterIds.includes(filter.filterId),
        )
      )
        throw Error('Invalid filter');
      const controller = new AbortController();
      inFlight.current = controller;
      await verifySessionActor(actor, 'PARTICIPANT', controller.signal);
      if (!lease.isHeld() || currentOriginal()) throw Error('Original changed');
      saved = { actor, actorKey: view.actorKey, occurrenceId: crypto.randomUUID() };
      localStorage.setItem(pendingKey, JSON.stringify(saved));
      if (!isOriginal(saved)) throw Error('Original not saved');
      setOriginal(saved);
      const response = await fetch(endpoint, {
        method: 'POST',
        cache: 'no-store',
        signal: controller.signal,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          actorKey: view.actorKey,
          profileRef: view.profile.registrationId,
          purpose,
          dataClassId: dataClass,
          projectionFields: fields,
          filters: parsedFilters,
          limit: count,
          cursor,
          occurrenceId: saved.occurrenceId,
        }),
      });
      if (!response.ok) throw Error('Request unconfirmed');
      const next = resultShape.parse(await response.json());
      if (next.actorKey !== saved.actorKey || next.occurrenceId !== saved.occurrenceId)
        throw Error('Response mismatch');
      await verifySessionActor(actor, 'PARTICIPANT', controller.signal);
      if (!lease.isHeld() || !isOriginal(saved)) throw Error('Original changed');
      localStorage.removeItem(pendingKey);
      setOriginal(null);
      setResult(next);
      setMessage(
        'A response was received. Only the values returned for this authorized projection are shown.',
      );
    } catch {
      setMessage(
        saved
          ? 'The request outcome is unconfirmed. Check the original occurrence before starting another request.'
          : 'The request could not be prepared. Check the form and workspace context.',
      );
    } finally {
      inFlight.current = undefined;
      setBusy(false);
    }
  }
  return (
    <Box className="w-full min-w-0">
      <BackLink href="/privacy-explorer">Privacy Explorer</BackLink>
      <h1>Request a projection</h1>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Request only the fields needed for your purpose. Current authority is checked before
        release. Older Workbench tabs do not share this screen’s request coordination.
      </Text>
      {original === undefined && (
        <Box role="alert" className="state mt-5">
          Original request custody is unavailable. Resolve it before continuing.
        </Box>
      )}
      {original && (
        <Box role="alert" className="state mt-5">
          <h2>Original request requires checking</h2>
          <p>A response may have been lost. Check this occurrence; do not repeat the request.</p>
          <CopyValue label="occurrence ID" value={original.occurrenceId} />
          <Flex className="mt-3 justify-end">
            <Button
              className="secondary cursor-pointer"
              disabled={
                busy || !sameSimulationActor(original.actor, actor) || lease.state !== 'held'
              }
              onClick={() => void checkOriginal()}
            >
              Check original occurrence
            </Button>
          </Flex>
        </Box>
      )}
      {lease.state !== 'held' && (
        <Text className="mt-4 text-sm text-[var(--ui-warning)]">
          {lease.state === 'busy'
            ? 'This journey is open in another new-UI tab.'
            : lease.state === 'unavailable'
              ? 'This browser cannot coordinate requests. Use a browser that supports Web Locks.'
              : 'Checking whether this browser can safely coordinate requests.'}
        </Text>
      )}
      <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <h2 className="text-base font-semibold">Registered profile</h2>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            setResult(undefined);
            setFields([]);
            setFilters([]);
            setDataClass('');
            const value = profileInput.trim();
            if (!/^urn:openpc:resource:[0-9a-f-]{36}$/u.test(value)) {
              setMessage('Enter a registered profile resource reference.');
              return;
            }
            setMessage('');
            if (value === profileRef) void profileQuery.refetch();
            else setProfileRef(value);
          }}
        >
          <FloatingInput
            label="Registered profile reference"
            required
            value={profileInput}
            onChange={(event) => {
              setProfileInput(event.target.value);
              setProfileRef('');
              setResult(undefined);
            }}
          />
          <Flex className="justify-end">
            <Button
              type="submit"
              className="secondary cursor-pointer"
              disabled={busy || profileQuery.isFetching}
            >
              Load profile
            </Button>
          </Flex>
        </form>
        {profileQuery.isError && (
          <Text role="alert" className="mt-3 text-sm text-[var(--ui-error)]">
            Profile unavailable for this workspace.
          </Text>
        )}
        {view && (
          <Text className="mt-3 text-sm text-[var(--ui-muted)]">
            Profile state: {view.profile.state}. Registration alone does not authorize disclosure.
          </Text>
        )}
      </Box>
      {view && (
        <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2 className="text-base font-semibold">Projection request</h2>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              void project(null);
            }}
          >
            <FloatingInput
              label="Purpose"
              required
              maxLength={256}
              value={purpose}
              onChange={(event) => {
                setPurpose(event.target.value);
                setResult(undefined);
              }}
            />
            <div className="grid grid-cols-2 items-center gap-4">
              <FloatingChakraSelect
                label="Data class"
                required
                placeholder="Choose a data class"
                value={dataClass}
                options={classes.map((value) => ({ value, label: value }))}
                onChange={(value) => {
                  setDataClass(value);
                  setResult(undefined);
                }}
              />
              <FloatingInput
                label="Maximum records"
                required
                type="number"
                min={1}
                max={profile?.maximumPageSize}
                value={limit}
                onChange={(event) => {
                  setLimit(event.target.value);
                  setResult(undefined);
                }}
              />
            </div>
            <fieldset className="mt-4">
              <legend className="font-medium">Requested fields *</legend>
              <div className="mt-3 grid grid-cols-2 gap-3">
                {profile?.allowedFieldIds.map((field) => (
                  <Checkbox.Root
                    key={field}
                    checked={fields.includes(field)}
                    onCheckedChange={({ checked }) => {
                      setFields((current) =>
                        checked === true
                          ? [...current, field].sort()
                          : current.filter((item) => item !== field),
                      );
                      setResult(undefined);
                    }}
                  >
                    <Checkbox.HiddenInput />
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <Checkbox.Label>{field}</Checkbox.Label>
                  </Checkbox.Root>
                ))}
              </div>
            </fieldset>
            <fieldset className="mt-6">
              <legend className="font-medium">Filters</legend>
              {filters.map((filter, index) => (
                <div key={index} className="mt-3 grid grid-cols-2 items-center gap-4">
                  <FloatingChakraSelect
                    label={`Filter ${index + 1} field`}
                    placeholder="Choose a field"
                    value={filter.fieldId}
                    options={fields.map((value) => ({ value, label: value }))}
                    onChange={(value) => {
                      setFilters((current) =>
                        current.map((item, i) =>
                          i === index ? { ...item, fieldId: value } : item,
                        ),
                      );
                      setResult(undefined);
                    }}
                  />
                  <FloatingChakraSelect
                    label={`Filter ${index + 1} condition`}
                    placeholder="Choose a condition"
                    value={filter.filterId}
                    options={(profile?.allowedFilterIds ?? []).map((value) => ({
                      value,
                      label: value,
                    }))}
                    onChange={(value) => {
                      setFilters((current) =>
                        current.map((item, i) =>
                          i === index ? { ...item, filterId: value } : item,
                        ),
                      );
                      setResult(undefined);
                    }}
                  />
                  <FloatingInput
                    label={`Filter ${index + 1} value (JSON scalar)`}
                    required
                    value={filter.text}
                    onChange={(event) => {
                      const value = event.target.value;
                      setFilters((current) =>
                        current.map((item, i) => (i === index ? { ...item, text: value } : item)),
                      );
                      setResult(undefined);
                    }}
                  />
                  <Button
                    type="button"
                    className="secondary cursor-pointer justify-self-end"
                    onClick={() => {
                      setFilters((current) => current.filter((_, i) => i !== index));
                      setResult(undefined);
                    }}
                  >
                    Remove filter
                  </Button>
                </div>
              ))}
              <Button
                type="button"
                className="secondary mt-4 cursor-pointer"
                disabled={
                  !fields.length || !profile?.allowedFilterIds.length || filters.length >= 32
                }
                onClick={() => {
                  setFilters((current) => [
                    ...current,
                    { fieldId: fields[0]!, filterId: profile!.allowedFilterIds[0]!, text: '""' },
                  ]);
                  setResult(undefined);
                }}
              >
                Add filter
              </Button>
            </fieldset>
            <Flex className="mt-6 justify-end gap-2">
              <Button
                type="submit"
                className="primary cursor-pointer"
                disabled={
                  busy ||
                  original !== null ||
                  lease.state !== 'held' ||
                  view.profile.state !== 'REGISTERED' ||
                  !fields.length
                }
              >
                Read projection
              </Button>
            </Flex>
          </form>
        </Box>
      )}
      {message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {message}
        </Text>
      )}
      {result && (
        <Box className="mt-5 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2 className="text-base font-semibold">Visible records</h2>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            Outcome: {result.result.outcome}. Values disappear when this window loses focus.
          </Text>
          <DataTable>
            <thead>
              <tr>
                <th>Record</th>
                <th>Returned fields</th>
              </tr>
            </thead>
            <tbody>
              {result.result.records.map((record) => (
                <tr key={record.id}>
                  <td className="max-w-[250px] truncate" title={record.id}>
                    {record.id}
                  </td>
                  <td>
                    <Button
                      type="button"
                      className="secondary cursor-pointer"
                      onClick={() => setSelectedRecord(record.id)}
                    >
                      {record.fields.length} fields · View details
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
          <Drawer.Root
            open={
              !!selectedRecord &&
              !!result.result.records.find((record) => record.id === selectedRecord)
            }
            onOpenChange={({ open }) => {
              if (!open) setSelectedRecord(undefined);
            }}
          >
            <Portal>
              <Drawer.Backdrop className="fixed inset-0 bg-black/30" />
              <Drawer.Positioner className="fixed inset-0 flex justify-end">
                <Drawer.Content className="h-full w-full max-w-[520px] bg-[var(--ui-surface)] p-6 shadow-xl">
                  <Drawer.Header>
                    <Drawer.Title className="text-lg font-semibold">Visible record</Drawer.Title>
                  </Drawer.Header>
                  <Drawer.Body className="mt-4 overflow-auto">
                    {result.result.records
                      .find((record) => record.id === selectedRecord)
                      ?.fields.map((field) => (
                        <div
                          key={field.fieldId}
                          className="border-b border-[var(--ui-border)] py-3"
                        >
                          <div className="text-sm font-medium">{field.fieldId}</div>
                          <pre className="mt-2 whitespace-pre-wrap break-words text-sm">
                            {JSON.stringify(field.value, null, 2)}
                          </pre>
                        </div>
                      ))}
                  </Drawer.Body>
                  <Drawer.CloseTrigger asChild>
                    <Button type="button" className="secondary mt-4 cursor-pointer">
                      Close
                    </Button>
                  </Drawer.CloseTrigger>
                </Drawer.Content>
              </Drawer.Positioner>
            </Portal>
          </Drawer.Root>
          {!result.result.records.length && (
            <Text className="mt-4 text-sm text-[var(--ui-muted)]">
              No visible records in this returned page.
            </Text>
          )}
          <Flex className="mt-4 justify-end">
            <Button
              className="secondary cursor-pointer"
              disabled={
                !result.result.page.cursor || busy || original !== null || lease.state !== 'held'
              }
              onClick={() => void project(result.result.page.cursor)}
            >
              Read next page
            </Button>
          </Flex>
        </Box>
      )}
    </Box>
  );
}
