'use client';

import { Box, Button, Checkbox, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { z } from 'zod';
import {
  grantCapabilities,
  grantPermission,
} from '../lib/workbench-shared/components/grant-workflow-contract';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
import { IdentityVerificationPanel } from './identity-verification-panel';
import { SearchCombobox } from './search-combobox';
import { eventContractPageSchema } from '../lib/workbench-shared/lib/event-contracts';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import {
  envelopeStepUpSchema,
  participantEnvelopeRecordSchema,
} from '../lib/participant-runtime-envelope';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import { verifySessionActor } from '../lib/verify-session-actor';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';

export const scopedAssignment = grantPermission
  .omit({ privacyDomainIds: true })
  .extend({
    command: z.literal('PREVIEW_ASSIGN'),
    principalId: z.uuid(),
    authorityEnvelopeId: z.uuid(),
    roleId: z
      .string()
      .regex(/^urn:openpc:role:[0-9a-f-]{36}$/u)
      .optional(),
    groupId: z.uuid().optional(),
    validUntil: z.string().datetime(),
    reason: z.string().trim().min(10).max(1024),
  })
  .strict();
export type ScopedAssignment = z.infer<typeof scopedAssignment>;
export const scopedDelegation = grantPermission
  .omit({ privacyDomainIds: true })
  .extend({
    command: z.literal('PREVIEW_DELEGATE'),
    granteeId: z.uuid(),
    parentId: z.uuid(),
    parentKind: z.enum(['assignment', 'delegation']),
    validUntil: z.string().datetime(),
    reason: z.string().trim().min(10).max(1024),
  })
  .strict();
export type ScopedGrant = ScopedAssignment | z.infer<typeof scopedDelegation>;

function localDate(time: number) {
  const value = new Date(time);
  return new Date(time - value.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
}
type ReferencePicker = {
  value: string;
  items: { value: string; label: string }[];
  loading: boolean;
  unavailable: boolean;
  onSearch: (value: string) => void;
  onSelect: (value: string) => void;
};

function ScopedReferencePicker({
  label,
  name,
  picker,
  busy,
  required = false,
}: {
  label: string;
  name: string;
  picker: ReferencePicker;
  busy: boolean;
  required?: boolean;
}) {
  const items =
    picker.value && !picker.items.some((item) => item.value === picker.value)
      ? [{ value: picker.value, label: `${label} …${picker.value.slice(-6)}` }, ...picker.items]
      : picker.items;
  return (
    <div>
      <input type="hidden" name={name} value={picker.value} />
      <SearchCombobox
        label={label}
        placeholder={`Search ${label.toLowerCase()} or enter reference`}
        value={picker.value}
        items={items}
        loading={picker.loading}
        disabled={busy}
        required={required}
        onSearch={(value) => {
          picker.onSearch(value);
          const reference = value.trim();
          const valid =
            name === 'roleId'
              ? /^urn:openpc:role:[0-9a-f-]{36}$/u.test(reference)
              : z.uuid().safeParse(reference).success;
          if (valid) picker.onSelect(reference);
        }}
        onSelect={picker.onSelect}
      />
      {picker.unavailable && (
        <Text role="status" className="mt-2 text-xs text-[var(--ui-warning)]">
          Choices are unavailable. Enter an exact reference or try again later.
        </Text>
      )}
    </div>
  );
}

const envelopeChoices = z.object({
  actor: simulationActor,
  requiresStepUp: envelopeStepUpSchema.optional(),
  envelopes: z.array(
    z.object({
      effect: participantEnvelopeRecordSchema.pick({
        id: true,
        state: true,
        privacyDomainIds: true,
        validUntil: true,
      }),
    }),
  ),
  envelopeNextCursor: z.string().nullable().optional(),
});

export function ScopedAssignmentFields({
  busy,
  actor,
  onReview,
  principalPicker,
  rolePicker,
  onVerified,
  kind = 'assignment',
}: {
  busy: boolean;
  actor: SimulationActor;
  principalPicker: ReferencePicker;
  rolePicker: ReferencePicker;
  onVerified: () => void;
  kind?: 'assignment' | 'delegation';
  onReview: (input: ScopedGrant) => void;
}) {
  const [error, setError] = useState('');
  const [parentKind, setParentKind] = useState<'assignment' | 'delegation'>('assignment');
  const [envelopeId, setEnvelopeId] = useState('');
  const [envelopeSearch, setEnvelopeSearch] = useState('');
  const [resourceText, setResourceText] = useState('');
  const [contractInput, setContractInput] = useState('');
  const [contractSearch, setContractSearch] = useState('');
  const [contractPickerKey, setContractPickerKey] = useState(0);
  useEffect(() => {
    const timer = setTimeout(() => setContractSearch(contractInput.trim()), 250);
    return () => clearTimeout(timer);
  }, [contractInput]);
  const addressSearch = /^0x[0-9a-fA-F]{0,40}$/u.test(contractSearch);
  const addressPrefix = addressSearch ? contractSearch : '0x';
  const nameSearch = contractSearch && !addressSearch ? contractSearch.toLowerCase() : '';
  const contracts = useQuery({
    queryKey: [
      'scoped-assignment-contracts',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      addressPrefix,
      nameSearch,
    ],
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const response = await fetch(
        `/api/v1/ui/event-contracts?${new URLSearchParams(nameSearch ? { search: nameSearch } : { address: addressPrefix })}`,
        { cache: 'no-store', signal },
      );
      const page = eventContractPageSchema.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.items.some((item) =>
          nameSearch
            ? !item.displayName.toLowerCase().includes(nameSearch)
            : !item.contractAddress.toLowerCase().startsWith(addressPrefix.toLowerCase()),
        )
      )
        throw Error('Contract scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  const contractItems =
    contractInput.trim() !== contractSearch || contracts.isError
      ? []
      : (contracts.data?.items ?? [])
          .filter(
            (item) =>
              item.state === 'BOUND' &&
              `${item.displayName} ${item.contractAddress}`
                .toLowerCase()
                .includes(contractSearch.toLowerCase()),
          )
          .map((item) => ({
            value: item.runtimeBindingId,
            label: `${item.displayName} · ${item.contractAddress}`,
          }));
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState(false);
  const verificationBlocked = useGovernedMakerVerification();
  const active = useRef(true);
  useEffect(() => {
    active.current = true;
    return () => {
      active.current = false;
    };
  }, []);
  const envelopes = useQuery<z.infer<typeof envelopeChoices>>({
    queryKey: [
      'scoped-assignment-envelopes',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
    ],
    enabled: kind === 'assignment',
    staleTime: (query) => (query.state.data?.requiresStepUp ? 0 : 30_000),
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({
        mode: 'participant-envelopes',
        section: 'envelopes',
        view: 'summary',
      });
      const response = await fetch(`/api/v1/ui/rpc-access-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const page = envelopeChoices.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(page.actor, actor) ||
        page.envelopes.some(
          ({ effect }) => !effect.privacyDomainIds.includes(actor.privacyDomainId),
        )
      )
        throw Error('Envelope scope changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return page;
    },
  });
  const envelopeItems = (envelopes.data?.envelopes ?? [])
    .filter(
      ({ effect }) =>
        effect.state === 'ACTIVE' &&
        effect.id.toLowerCase().includes(envelopeSearch.trim().toLowerCase()),
    )
    .map(({ effect }) => ({
      value: effect.id,
      label: `Envelope …${effect.id.slice(-6)} · ${effect.validUntil ? `until ${new Date(effect.validUntil).toLocaleString()}${Date.parse(effect.validUntil) < Date.now() ? ' · past validity (device clock)' : ''}` : 'no expiry recorded'}`,
    }));
  function verifyEnvelopeRead() {
    const step = envelopes.data?.requiresStepUp;
    if (!step || verifying || verificationBlocked) return;
    setVerifying(true);
    setVerifyError(false);
    void performGovernedMakerStepUp({
      actor,
      originalRef: step.resourceId,
      candidateDigest: step.resourceDigest,
      step,
      isCurrent: () => active.current,
      verifyCurrent: () => verifySessionActor(actor, 'PARTICIPANT', AbortSignal.timeout(15000)),
    })
      .then(async () => {
        const refreshed = await envelopes.refetch();
        if (refreshed.isError || refreshed.data?.requiresStepUp)
          throw Error('Permission envelopes remain unavailable');
        onVerified();
      })
      .catch(() => setVerifyError(true))
      .finally(() => setVerifying(false));
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const text = (name: string) => String(data.get(name) ?? '').trim();
    const lines = (name: string) =>
      text(name)
        .split(/\r?\n/u)
        .map((value) => value.trim())
        .filter(Boolean);
    const start = new Date(text('validFrom')),
      end = new Date(text('validUntil'));
    if (
      !Number.isFinite(start.getTime()) ||
      !Number.isFinite(end.getTime()) ||
      end.getTime() <= Math.max(Date.now(), start.getTime())
    ) {
      setError('Choose a valid end time after the start and the current time.');
      return;
    }
    const input = (kind === 'assignment' ? scopedAssignment : scopedDelegation).safeParse({
      ...(kind === 'assignment'
        ? {
            command: 'PREVIEW_ASSIGN',
            principalId: text('principalId'),
            authorityEnvelopeId: text('authorityEnvelopeId'),
            ...(text('roleId') ? { roleId: text('roleId') } : {}),
            ...(text('groupId') ? { groupId: text('groupId') } : {}),
          }
        : {
            command: 'PREVIEW_DELEGATE',
            granteeId: text('granteeId'),
            parentId: text('parentId'),
            parentKind,
          }),
      actionIntentIds: lines('actions'),
      capabilityIds: data.getAll('capabilityIds'),
      resourceIds: lines('resourceIds'),
      riskClasses: data.getAll('riskClasses'),
      validFrom: start.toISOString(),
      validUntil: end.toISOString(),
      makerCheckerRequired: data.has('makerCheckerRequired'),
      stepUpRequired: data.has('stepUpRequired'),
      onwardDelegationDepth: Number(text('depth')),
      reason: text('reason'),
    });
    if (!input.success) {
      setError(
        'Check the identifiers, scope, risk classes and reason. Enter one unique value per line.',
      );
      return;
    }
    setError('');
    onReview(input.data);
  }
  return (
    <>
      {envelopes.data?.requiresStepUp ? (
        <IdentityVerificationPanel
          description="Verify your identity to load permission envelopes for this assignment."
          busy={verifying}
          disabled={busy || verificationBlocked}
          onVerify={verifyEnvelopeRead}
        >
          <GovernedMakerVerificationNotice blocked={verificationBlocked} />
          {verifyError && <Text role="alert">Identity verification could not be confirmed.</Text>}
        </IdentityVerificationPanel>
      ) : envelopes.isLoading ? (
        <Text role="status" className="state">
          Loading permission envelopes…
        </Text>
      ) : null}
      <form
        hidden={Boolean(envelopes.data?.requiresStepUp) || envelopes.isLoading}
        onSubmit={submit}
      >
        <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
          <h2>{kind === 'delegation' ? 'Delegation details' : 'Assignment details'}</h2>
          <fieldset disabled={busy} className="grid gap-5">
            <Text className="text-sm text-[var(--ui-muted)]">
              {kind === 'assignment'
                ? 'Assign an active user or service within an active Participant permission envelope. The owner checks the complete bounds before approval.'
                : 'Delegate to an active principal from your own active parent grant. The owner checks the parent chain and narrower scope before approval.'}
            </Text>
            <div className="grid gap-x-4 md:grid-cols-2">
              {kind === 'assignment' ? (
                <>
                  <ScopedReferencePicker
                    label="Principal"
                    name="principalId"
                    picker={principalPicker}
                    busy={busy}
                    required
                  />
                  <Box>
                    <ScopedReferencePicker
                      label="Authority envelope"
                      name="authorityEnvelopeId"
                      busy={busy}
                      required
                      picker={{
                        value: envelopeId,
                        items: envelopeItems,
                        loading: envelopes.isFetching,
                        unavailable: envelopes.isError,
                        onSearch: (value) => {
                          setEnvelopeSearch(value);
                          setEnvelopeId('');
                        },
                        onSelect: setEnvelopeId,
                      }}
                    />
                    {envelopes.data?.envelopeNextCursor && (
                      <Text className="mt-2 text-xs text-[var(--ui-muted)]">
                        More envelopes exist; enter the exact reference if it is not on this page.
                      </Text>
                    )}
                  </Box>
                  <ScopedReferencePicker
                    label="Role"
                    name="roleId"
                    picker={rolePicker}
                    busy={busy}
                  />
                  <FloatingInput label="Group ID (optional)" name="groupId" />
                </>
              ) : (
                <>
                  <div className="md:col-span-2">
                    <ScopedReferencePicker
                      label="Grantee"
                      name="granteeId"
                      picker={principalPicker}
                      busy={busy}
                      required
                    />
                  </div>
                  <div className="my-4">
                    <FloatingChakraSelect
                      label="Parent grant type"
                      placeholder="Choose a parent type"
                      disabled={busy}
                      value={parentKind}
                      options={[
                        { value: 'assignment', label: 'Assignment' },
                        { value: 'delegation', label: 'Delegation' },
                      ]}
                      onChange={(value) => {
                        if (value === 'assignment' || value === 'delegation') setParentKind(value);
                      }}
                    />
                  </div>
                  <FloatingInput label="Parent grant ID" name="parentId" required />
                </>
              )}
            </div>
            {kind === 'assignment' && (
              <Text className="text-xs text-[var(--ui-muted)]">
                Role and group are optional. If a group is specified, the principal must remain a
                member. Removing membership revokes the assignment and its delegations.
              </Text>
            )}
            <Box className="max-w-[520px]">
              <SearchCombobox
                key={contractPickerKey}
                label="Add assigned contract"
                placeholder="Search by name or address"
                value=""
                items={contractItems}
                loading={contracts.isFetching || contractInput.trim() !== contractSearch}
                disabled={busy}
                required={false}
                onSearch={setContractInput}
                onSelect={(value) => {
                  setResourceText((current) => {
                    const entries = current
                      .split(/\r?\n/u)
                      .map((entry) => entry.trim())
                      .filter(Boolean);
                    return entries.includes(value) ? current : [...entries, value].join('\n');
                  });
                  setContractInput('');
                  setContractPickerKey((current) => current + 1);
                }}
              />
              {contracts.isError && (
                <Text role="status" className="text-xs text-[var(--ui-warning)]">
                  Contract choices are unavailable. Enter resource references below.
                </Text>
              )}
              <Text className="text-xs text-[var(--ui-muted)]">
                Search by name or address. Up to 10 matches are shown; enter a permitted resource
                reference below if needed.
              </Text>
            </Box>
            <div className="grid gap-4 md:grid-cols-2">
              <FloatingTextarea
                label="Administrative action IDs"
                name="actions"
                rows={3}
                placeholder="One action per line"
              />
              <FloatingTextarea
                label="Resource IDs"
                name="resourceIds"
                rows={3}
                placeholder="One resource per line"
                value={resourceText}
                onChange={(event) => setResourceText(event.target.value)}
                required
              />
            </div>
            <Text className="text-xs text-[var(--ui-muted)]">
              Use * only when all resources are intended and permitted by the source authority.
            </Text>
            <fieldset>
              <legend className="mb-3 text-sm font-semibold">Runtime capabilities</legend>
              <div className="flex flex-wrap gap-4">
                {grantCapabilities.map((value) => (
                  <Checkbox.Root key={value} name="capabilityIds" value={value}>
                    <Checkbox.HiddenInput />
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <Checkbox.Label className="ml-2 cursor-pointer text-sm">
                      {value.toLowerCase().replaceAll('_', ' ')}
                    </Checkbox.Label>
                  </Checkbox.Root>
                ))}
              </div>
            </fieldset>
            <fieldset>
              <legend className="mb-3 text-sm font-semibold">
                Risk classes <span className="text-[var(--ui-error)]">*</span>
              </legend>
              <div className="flex flex-wrap gap-4">
                {['LOW', 'STANDARD', 'HIGH', 'BREAK_GLASS'].map((value, index) => (
                  <Checkbox.Root
                    key={value}
                    name="riskClasses"
                    value={value}
                    defaultChecked={index === 0}
                  >
                    <Checkbox.HiddenInput />
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <Checkbox.Label className="ml-2 cursor-pointer text-sm">
                      {value.toLowerCase().replaceAll('_', ' ')}
                    </Checkbox.Label>
                  </Checkbox.Root>
                ))}
              </div>
            </fieldset>
            <div className="grid gap-x-4 md:grid-cols-2">
              <FloatingInput
                label="Valid from"
                name="validFrom"
                type="datetime-local"
                defaultValue={localDate(Date.now())}
                required
              />
              <FloatingInput
                label="Valid until"
                name="validUntil"
                type="datetime-local"
                defaultValue={localDate(Date.now() + 86400000)}
                required
              />
              <FloatingInput
                label="Onward delegation depth"
                name="depth"
                type="number"
                min={0}
                max={32}
                defaultValue={0}
                required
              />
            </div>
            <fieldset>
              <legend className="mb-3 text-sm font-semibold">Request conditions</legend>
              <div className="flex flex-wrap gap-4">
                <Checkbox.Root name="makerCheckerRequired" defaultChecked>
                  <Checkbox.HiddenInput />
                  <Checkbox.Control>
                    <Checkbox.Indicator />
                  </Checkbox.Control>
                  <Checkbox.Label className="ml-2 cursor-pointer text-sm">
                    Require maker and checker
                  </Checkbox.Label>
                </Checkbox.Root>
                <Checkbox.Root name="stepUpRequired" defaultChecked>
                  <Checkbox.HiddenInput />
                  <Checkbox.Control>
                    <Checkbox.Indicator />
                  </Checkbox.Control>
                  <Checkbox.Label className="ml-2 cursor-pointer text-sm">
                    Require fresh WebAuthn
                  </Checkbox.Label>
                </Checkbox.Root>
              </div>
              <Text className="mt-2 text-xs text-[var(--ui-muted)]">
                These conditions apply when using the grant. Creating it still requires independent
                approval.
              </Text>
            </fieldset>
            <FloatingTextarea
              label="Reason"
              name="reason"
              minLength={10}
              maxLength={1024}
              required
            />
            {error ? (
              <Text role="alert" className="text-sm text-[var(--ui-error)]">
                {error}
              </Text>
            ) : null}
            <Flex className="justify-end">
              <Button type="submit" className="primary" disabled={busy}>
                {kind === 'assignment' ? 'Review permission assignment' : 'Review delegation'}
              </Button>
            </Flex>
          </fieldset>
        </Box>
      </form>
    </>
  );
}
