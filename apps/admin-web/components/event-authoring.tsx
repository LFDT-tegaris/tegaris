'use client';

import { Badge, Box, Button, Checkbox, Flex, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { CheckCircle2, CircleAlert, FileCode2, ShieldCheck } from 'lucide-react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { z } from 'zod';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  eventPolicyAuthoringSchema,
  eventPolicyVersionDraftSchema,
  eventPolicyVersionSubmissionSchema,
} from '../../../services/module-registry/src/event-policy-contract';
import { eventRestrictionIssue } from '../lib/workbench-shared/components/event-policy/restriction-validation';
import {
  eventAuthoringSeed,
  nextEventVersion,
} from '../lib/workbench-shared/components/event-policy/authoring-seed';
import {
  emptyEventEditorDraft,
  type EventEditorDraft,
} from '../lib/workbench-shared/components/event-policy/editor-draft';
import {
  eventPolicyAuthorStorageKey,
  eventPolicyEditorStorageKey,
  eventPolicyStateConflict,
  clearBoundPolicyState,
  writeBoundPolicyState,
} from '../lib/event-authoring-storage';
import { validEventEditorDraft } from '../lib/use-editor-draft';
import { validEventVersionIntent } from '../lib/use-version-command';
import {
  useEventAuthoringLease,
  useEventEditorDraft,
  useEventPolicyIdentity,
  useEventVersionCommand,
} from '../lib/event-authoring-ownership';
import {
  loadEventAuthoringBases,
  loadEventAuthoringSource,
  loadEventAuthoringCatalogue,
  loadEventAuthoringContracts,
  loadEventRuntimeRole,
  loadEventRuntimeRoles,
  loadEventVersionAction,
  verifyEventAuthoringSource,
} from '../lib/event-authoring-data';
import { simulationActor, type SimulationActor } from '../lib/event-simulation';
import { actorKey, useSession } from './session';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
import { SearchCombobox } from './search-combobox';
import { CursorPagination } from './data-table';
import { EventRuleEditor } from './event-rule-editor';
import { EventWithdrawal } from './event-withdrawal';
import { CopyValue } from './copy-value';
import { DetailsSkeleton } from './details-skeleton';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import type { AuthorizedAction } from '../lib/openpc-ui-shell';

const stages = ['identity', 'contract', 'readers', 'review'] as const;
const stageLabels = [
  'Policy & composition',
  'Contract & events',
  'Readers & restrictions',
  'Review & save',
];
function notice(title: string, message: string) {
  return (
    <Box className="state">
      <CircleAlert size={26} />
      <h2>{title}</h2>
      <p>{message}</p>
    </Box>
  );
}

export function EventAuthoringHeading() {
  const mode = useSearchParams().get('mode');
  return (
    <div className="mb-6">
      <h1>
        {mode === 'withdraw'
          ? 'Withdraw event contribution'
          : mode === 'edit'
            ? 'Edit event policy'
            : mode === 'clone'
              ? 'Clone event policy'
              : 'Create event policy'}
      </h1>
      <p className="mt-2 text-sm text-[var(--ui-muted)]">
        Prepare an immutable visibility version, then simulate and submit it for review.
      </p>
    </div>
  );
}

export function EventAuthoring() {
  const session = useSession();
  const actor = useMemo(() => {
    const parsed = simulationActor.safeParse(session.data);
    return parsed.success &&
      session.data?.authenticated &&
      session.data.contextMode === 'PARTICIPANT' &&
      !session.isError
      ? parsed.data
      : undefined;
  }, [
    session.data?.sessionId,
    session.data?.principalId,
    session.data?.participantId,
    session.data?.privacyDomainId,
    session.data?.contextEpoch,
    session.data?.authenticated,
    session.data?.contextMode,
    session.isError,
  ]);
  const scope = actorKey(session.data);
  const authority = useQuery({
    queryKey: ['event-authoring-authority', ...scope],
    enabled: Boolean(actor),
    retry: false,
    queryFn: ({ signal }) => loadEventVersionAction(actor!, signal),
  });
  if (!actor)
    return notice(
      'Workspace context unavailable',
      'Refresh your session before authoring an event policy.',
    );
  if (authority.isLoading)
    return (
      <DetailsSkeleton
        labels={['Workspace', 'Policy authority', 'Authoring readiness']}
        status="Checking authoring readiness…"
      />
    );
  return (
    <EventAuthoringLock
      key={scope.join(':')}
      actor={actor}
      action={authority.isError ? undefined : authority.data}
      recheck={async () => {
        const fresh = await authority.refetch();
        if (
          fresh.isError ||
          !fresh.data ||
          !authority.data ||
          fresh.data.actionIntentDigest !== authority.data.actionIntentDigest ||
          fresh.data.path !== authority.data.path
        )
          throw Error('Authoring readiness or authority changed.');
      }}
    />
  );
}

function EventAuthoringLock({
  actor,
  action,
  recheck,
}: {
  actor: SimulationActor;
  action?: AuthorizedAction;
  recheck(): Promise<void>;
}) {
  const lease = useEventAuthoringLease();
  const search = useSearchParams();
  const mode = search.get('mode'),
    version = search.get('source'),
    set = search.get('policy');
  const requested =
    (mode === 'edit' || mode === 'clone' || mode === 'withdraw') &&
    z.uuidv7().safeParse(version).success &&
    z.uuidv7().safeParse(set).success
      ? { mode, version: version!, set: set! }
      : undefined;
  const [continueSaved, setContinueSaved] = useState(false);
  const [revision, setRevision] = useState(0),
    [conflict, setConflict] = useState<{ draft: boolean; request: boolean }>(),
    [status, setStatus] = useState(''),
    [busy, setBusy] = useState(false);
  const available = useCallback(
    () =>
      lease.isHeld() &&
      !eventPolicyStateConflict(eventPolicyEditorStorageKey, actor, validEventEditorDraft) &&
      !eventPolicyStateConflict(eventPolicyAuthorStorageKey, actor, validEventVersionIntent),
    [actor, lease.isHeld],
  );
  useEffect(() => {
    const refresh = () =>
      setConflict({
        draft: eventPolicyStateConflict(eventPolicyEditorStorageKey, actor, validEventEditorDraft),
        request: eventPolicyStateConflict(
          eventPolicyAuthorStorageKey,
          actor,
          validEventVersionIntent,
        ),
      });
    refresh();
    const onStorage = (event: StorageEvent) => {
      if (
        event.key === null ||
        event.key === eventPolicyEditorStorageKey ||
        event.key === eventPolicyAuthorStorageKey
      )
        refresh();
    };
    window.addEventListener('storage', onStorage);
    return () => window.removeEventListener('storage', onStorage);
  }, [actor, lease.state, revision]);
  if (lease.state === 'checking' || !conflict)
    return (
      <DetailsSkeleton labels={['Saved draft', 'Original request']} status="Checking saved work…" />
    );
  if (lease.state !== 'held')
    return (
      <Box className="state">
        <CircleAlert size={26} />
        <h2>Authoring is unavailable in this tab</h2>
        <p>
          {lease.state === 'busy'
            ? 'Close event authoring in the other tab, then check again.'
            : 'This browser cannot coordinate event authoring safely.'}
        </p>
        <Button className="secondary" onClick={lease.retry}>
          Check again
        </Button>
      </Box>
    );
  if (conflict.draft || conflict.request)
    return (
      <Box className="rounded-lg border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-5">
        <Text className="font-semibold">Saved event work needs attention</Text>
        <Text className="mt-2 text-sm text-[var(--ui-warning)]">
          A saved draft or request belongs to another context or could not be read. It has not been
          changed. Return to the original context or reconcile the saved request with its owner.
        </Text>
      </Box>
    );
  if ((mode || version || set) && !requested)
    return notice(
      'Original event version unavailable',
      'The requested edit or clone link is incomplete. Open the original event version and try again.',
    );
  if (requested && !continueSaved) {
    let occupied = true;
    try {
      occupied =
        localStorage.getItem(eventPolicyEditorStorageKey) !== null ||
        localStorage.getItem(eventPolicyAuthorStorageKey) !== null;
    } catch {
      /* Fail closed if browser storage is unavailable. */
    }
    if (requested.mode === 'withdraw' && !occupied)
      return (
        <EventWithdrawal
          actor={actor}
          action={action}
          available={available}
          recheck={recheck}
          sourceVersion={requested.version}
          sourcePolicy={requested.set}
        />
      );
    async function startFromSource() {
      if (busy || !available() || !requested || !action) return;
      setBusy(true);
      setStatus('Checking the original event version…');
      try {
        await recheck();
        const source = await loadEventAuthoringSource(
          actor,
          requested.version,
          requested.set,
          AbortSignal.timeout(15_000),
        );
        if (requested.mode === 'withdraw') throw Error('Withdrawal uses its own form.');
        const seed = eventAuthoringSeed(source, requested.mode === 'edit' ? 'EDIT' : 'CLONE');
        if (
          !seed ||
          !available() ||
          localStorage.getItem(eventPolicyEditorStorageKey) !== null ||
          localStorage.getItem(eventPolicyAuthorStorageKey) !== null
        )
          throw Error('Source or saved state changed.');
        const draft: EventEditorDraft = {
          ...emptyEventEditorDraft(),
          seed,
          policySetId: seed.mode === 'EDIT' ? source.policySetId : '',
          semanticVersion:
            seed.mode === 'EDIT' ? nextEventVersion(source.semanticVersion) : '1.0.0',
          reason:
            seed.mode === 'EDIT'
              ? 'Revise the selected event contribution.'
              : 'Clone the selected event intent into a new policy.',
          definition: {
            rules: seed.rules,
            role: {
              id: source.roleId.slice(-36),
              roleId: source.roleId,
              label: source.roleName ?? source.roleId,
            },
          },
        };
        if (
          !writeBoundPolicyState(eventPolicyEditorStorageKey, actor, draft, validEventEditorDraft)
        )
          throw Error('Could not save original draft.');
        setContinueSaved(true);
        setRevision((value) => value + 1);
      } catch {
        setStatus(
          'The source or current authority could not be verified. Existing work remains unchanged.',
        );
      } finally {
        setBusy(false);
      }
    }
    return (
      <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        <h2>
          {occupied
            ? 'An event draft or request is already saved'
            : requested.mode === 'edit'
              ? 'Edit event policy'
              : 'Clone event policy'}
        </h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          {occupied
            ? 'Continue the existing work before starting another version. Its original request and saved draft remain unchanged.'
            : 'The original version will be checked before a draft is created. Access does not change until governance and activation.'}
        </Text>
        {!occupied && !action ? (
          <Text className="mt-3 text-sm text-[var(--ui-warning)]">
            Version creation authority is unavailable in this session.
          </Text>
        ) : null}
        <Flex className="mt-4 justify-end gap-3">
          {occupied ? (
            <Button className="secondary" onClick={() => setContinueSaved(true)}>
              Continue saved work
            </Button>
          ) : (
            <Button
              className="primary"
              disabled={busy || !action}
              onClick={() => void startFromSource()}
            >
              {requested.mode === 'edit' ? 'Start edit' : 'Start clone'}
            </Button>
          )}
        </Flex>
        {status ? (
          <Text role="status" className="mt-3 text-sm">
            {status}
          </Text>
        ) : null}
      </Box>
    );
  }
  return (
    <EventAuthoringForm
      key={revision}
      actor={actor}
      action={action}
      available={available}
      recheck={recheck}
      onReset={() => setRevision((value) => value + 1)}
    />
  );
}

function EventAuthoringForm({
  actor,
  action,
  available,
  recheck,
  onReset,
}: {
  actor: SimulationActor;
  action?: AuthorizedAction;
  available(): boolean;
  recheck(): Promise<void>;
  onReset(): void;
}) {
  const searchParameters = useSearchParams();
  const hintedAddress = searchParameters.get('registeredAddress') ?? '';
  const hintedChain = searchParameters.get('registeredChain') ?? '';
  const validHint =
    /^0x[0-9a-fA-F]{40}$/u.test(hintedAddress) && /^[1-9][0-9]{0,19}$/u.test(hintedChain);
  const editor = useEventEditorDraft(actor, undefined, true, available);
  const draft = editor.value;
  const command = useEventVersionCommand(actor, action, available, 'held');
  const identity = useEventPolicyIdentity(actor, draft, editor.loaded, editor.update);
  const [preparing, setPreparing] = useState(false),
    [message, setMessage] = useState('');
  const [baseCursor, setBaseCursor] = useState<string>(),
    [baseHistory, setBaseHistory] = useState<(string | undefined)[]>([]);
  const [contractSearch, setContractSearch] = useState(validHint ? hintedAddress : '0x'),
    [chainSearch, setChainSearch] = useState(validHint ? hintedChain : ''),
    [roleSearch, setRoleSearch] = useState('');
  const [appliedContract, setAppliedContract] = useState(validHint ? hintedAddress : '0x'),
    [appliedChain, setAppliedChain] = useState(validHint ? hintedChain : ''),
    [appliedRole, setAppliedRole] = useState('');
  const current = useRef(draft);
  const initializedSource = useRef('');
  current.current = draft;
  useEffect(() => {
    if (
      !editor.loaded ||
      !draft.seed ||
      initializedSource.current === draft.seed.source.policyVersionId
    )
      return;
    initializedSource.current = draft.seed.source.policyVersionId;
    const address = draft.seed.source.metadata.contractAddress;
    if (draft.seed.mode === 'EDIT') {
      if (address) setContractSearch(address);
      setChainSearch(draft.seed.source.metadata.chainId ?? '');
    } else if (address && !validHint) setContractSearch(address);
  }, [editor.loaded, draft.seed, validHint]);
  useEffect(() => {
    const timer = setTimeout(() => setAppliedContract(contractSearch.trim()), 250);
    return () => clearTimeout(timer);
  }, [contractSearch]);
  useEffect(() => {
    const timer = setTimeout(() => setAppliedChain(chainSearch.trim()), 250);
    return () => clearTimeout(timer);
  }, [chainSearch]);
  useEffect(() => {
    const timer = setTimeout(() => setAppliedRole(roleSearch), 250);
    return () => clearTimeout(timer);
  }, [roleSearch]);
  const scope = [
    actor.sessionId,
    actor.principalId,
    actor.participantId,
    actor.privacyDomainId,
    actor.contextEpoch,
  ];
  const bases = useQuery({
    queryKey: ['event-authoring-bases', ...scope, baseCursor],
    queryFn: ({ signal }) => loadEventAuthoringBases(actor, signal, baseCursor),
    enabled: editor.loaded && draft.stage === 'identity',
    staleTime: 30_000,
  });
  const source = useQuery({
    queryKey: [
      'event-authoring-source',
      ...scope,
      draft.seed?.source.policyVersionId,
      draft.seed ? JSON.stringify(draft.seed) : null,
    ],
    enabled: editor.loaded && Boolean(draft.seed),
    retry: false,
    staleTime: 30_000,
    queryFn: async ({ signal }) => {
      const checked = await verifyEventAuthoringSource(actor, draft.seed!.source, signal);
      const copy = eventAuthoringSeed(checked, draft.seed!.mode);
      if (!copy || JSON.stringify(copy.rules) !== JSON.stringify(draft.seed!.rules))
        throw Error('Copied event restrictions differ from the source.');
      return checked;
    },
  });
  const contracts = useQuery({
    queryKey: ['event-authoring-contracts', ...scope, appliedContract, appliedChain],
    queryFn: ({ signal }) =>
      loadEventAuthoringContracts(actor, appliedContract, signal, undefined, appliedChain),
    enabled:
      editor.loaded &&
      draft.stage === 'contract' &&
      /^0x[0-9a-fA-F]{0,40}$/u.test(appliedContract) &&
      (!appliedChain || /^[1-9][0-9]{0,19}$/u.test(appliedChain)),
    staleTime: 30_000,
  });
  const contract = draft.definition.contract;
  const catalogue = useQuery({
    queryKey: [
      'event-authoring-catalogue',
      ...scope,
      contract?.runtimeBindingId,
      contract?.revision,
      contract?.abiDigest,
    ],
    queryFn: ({ signal }) => loadEventAuthoringCatalogue(actor, contract!, signal),
    enabled: editor.loaded && Boolean(contract) && draft.stage !== 'identity',
    staleTime: 0,
  });
  const roles = useQuery({
    queryKey: ['event-authoring-roles', ...scope, appliedRole],
    queryFn: ({ signal }) => loadEventRuntimeRoles(actor, appliedRole, signal),
    enabled: editor.loaded && draft.stage === 'readers',
    staleTime: 30_000,
  });
  const selectedRole = draft.definition.role;
  const role = useQuery({
    queryKey: ['event-authoring-role', ...scope, selectedRole?.id],
    queryFn: ({ signal }) => loadEventRuntimeRole(actor, selectedRole!.id, signal),
    enabled:
      editor.loaded &&
      Boolean(selectedRole?.id) &&
      (draft.stage === 'readers' || draft.stage === 'review'),
    staleTime: 0,
  });
  if (!editor.loaded || !command.loaded)
    return (
      <DetailsSkeleton
        labels={['Policy identity', 'Composition', 'Original request']}
        status="Restoring saved authoring…"
      />
    );
  if (draft.seed && source.isLoading)
    return (
      <DetailsSkeleton
        labels={['Source policy', 'Saved restrictions', 'Binding']}
        status="Checking the original event version…"
      />
    );
  if (draft.seed && source.isError)
    return (
      <Box className="state">
        <CircleAlert size={26} />
        <h2>Original event version unavailable</h2>
        <p>
          The source or its copied restrictions could not be verified. Your saved draft remains
          unchanged.
        </p>
        <Button className="secondary" onClick={() => void source.refetch()}>
          Check again
        </Button>
      </Box>
    );
  const frozen =
    !available() ||
    !editor.custodyReady ||
    command.busy ||
    identity.busy ||
    preparing ||
    (Boolean(draft.seed) && source.isFetching) ||
    Boolean(command.intent);
  const selectedBase = draft.definition.base;
  const baseItems = bases.data?.items ?? [];
  const baseOptions = [
    { value: 'empty', label: 'First policy for an unconfigured target' },
    ...baseItems.map((item) => ({
      value: item.generationId,
      label: `${item.name} · Version ${item.semanticVersion}`,
    })),
  ];
  if (selectedBase && !baseOptions.some((item) => item.value === selectedBase.generationId))
    baseOptions.push({
      value: selectedBase.generationId,
      label: `${selectedBase.name} · Version ${selectedBase.semanticVersion}`,
    });
  const contextReady = Boolean(
    selectedBase !== undefined &&
    eventPolicyVersionDraftSchema.pick({ semanticVersion: true, reason: true }).safeParse({
      semanticVersion: draft.semanticVersion,
      reason: draft.reason,
    }).success &&
    draft.reason.trim(),
  );
  const identityReady = Boolean(
    draft.policySetId &&
    identity.policy?.id === draft.policySetId &&
    !identity.pending &&
    !identity.error &&
    (!draft.seed ||
      (draft.seed.mode === 'EDIT'
        ? draft.policySetId === draft.seed.source.policySetId
        : draft.cloneTargetId === draft.policySetId &&
          draft.policySetId !== draft.seed.source.policySetId)),
  );
  const contractReady = Boolean(
    identityReady &&
    contract &&
    (draft.seed?.mode !== 'EDIT' ||
      contract.runtimeBindingId === draft.seed.source.runtimeBindingId) &&
    !catalogue.isError &&
    catalogue.data &&
    draft.definition.rules.length &&
    draft.definition.rules.every((rule) =>
      catalogue.data!.events.some(
        (event) => event.signature === rule.signature && event.unsupportedReason === null,
      ),
    ),
  );
  const roleReady = Boolean(
    selectedRole?.roleId &&
    (draft.seed?.mode !== 'EDIT' || selectedRole.roleId === draft.seed.source.roleId) &&
    !role.isError &&
    role.data &&
    role.data.id === selectedRole.id &&
    role.data.roleId === selectedRole.roleId,
  );
  const issue = catalogue.data
    ? eventRestrictionIssue(draft.definition.rules, catalogue.data.events)
    : undefined;
  const definition =
    contract && catalogue.data && selectedRole?.roleId && selectedBase !== undefined
      ? eventPolicyAuthoringSchema.safeParse({
          runtimeBindingId: contract.runtimeBindingId,
          bindingRevision: catalogue.data.bindingRevision,
          abiDigest: catalogue.data.abiDigest,
          roleId: selectedRole.roleId,
          predecessor:
            selectedBase === null
              ? null
              : {
                  generationId: selectedBase.generationId,
                  generationDigest: selectedBase.generationDigest,
                  policyVersionId: selectedBase.policyVersionId,
                },
          events: draft.definition.rules,
        })
      : undefined;
  const version = definition?.success
    ? eventPolicyVersionSubmissionSchema.safeParse({
        policySetId: draft.policySetId,
        semanticVersion: draft.semanticVersion,
        reason: draft.reason,
        eventAuthoring: definition.data,
      })
    : undefined;
  const stageIndex = stages.indexOf(draft.stage);
  const savedSubmission = command.intent
    ? eventPolicyVersionSubmissionSchema.parse(JSON.parse(command.intent.body))
    : undefined;
  const contractOptions = (contracts.data?.items ?? []).map((item) => ({
    value: item.runtimeBindingId,
    label: `${item.displayName} · ${item.contractAddress} · Chain ${item.chainId}`,
    disabled:
      item.state !== 'BOUND' ||
      (draft.seed?.mode === 'EDIT' && item.runtimeBindingId !== draft.seed.source.runtimeBindingId),
  }));
  if (contract && !contractOptions.some((item) => item.value === contract.runtimeBindingId))
    contractOptions.push({
      value: contract.runtimeBindingId,
      label: `${contract.displayName} · ${contract.contractAddress} · Chain ${contract.chainId}`,
      disabled: contract.state !== 'BOUND',
    });
  const roleOptions = (roles.data?.items ?? []).map(({ effect }) => ({
    value: effect.id,
    label: effect.displayName,
  }));
  if (selectedRole && !roleOptions.some((item) => item.value === selectedRole.id))
    roleOptions.push({ value: selectedRole.id, label: selectedRole.label });
  async function run(action: () => Promise<void> | void) {
    if (preparing || !available()) return;
    setPreparing(true);
    setMessage('');
    try {
      await recheck();
      if (!available()) throw Error('Authoring context changed.');
      await action();
    } catch {
      setMessage('Authoring readiness or authority changed. Your original work remains saved.');
    } finally {
      setPreparing(false);
    }
  }
  async function submit() {
    if (
      !version?.success ||
      !definition?.success ||
      !roleReady ||
      !contractReady ||
      issue ||
      !contract ||
      !selectedRole
    )
      return;
    const snapshot = JSON.stringify(draft);
    await run(async () => {
      const [freshCatalogue, freshRole] = await Promise.all([catalogue.refetch(), role.refetch()]);
      if (draft.seed) {
        const freshSource = await source.refetch();
        if (freshSource.isError || !freshSource.data)
          throw Error('The original version is unavailable.');
      }
      if (
        freshCatalogue.isError ||
        freshRole.isError ||
        !freshCatalogue.data ||
        !freshRole.data ||
        freshRole.data.id !== selectedRole.id ||
        freshRole.data.roleId !== selectedRole.roleId ||
        eventRestrictionIssue(draft.definition.rules, freshCatalogue.data.events) ||
        JSON.stringify(current.current) !== snapshot ||
        !available()
      )
        throw Error('Authoring inputs changed.');
      await command.send(version.data, {
        policyName: identity.policy?.name ?? draft.policyName ?? 'Policy',
        roleName: freshRole.data.displayName,
        contractName: contract.displayName,
        address: contract.contractAddress,
        chainId: contract.chainId,
        events: definition.data.events.map((event) => event.signature),
      });
    });
  }
  return (
    <Box className="max-w-[1100px]">
      <Box className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
        Keep the original request until its outcome is confirmed.
      </Box>
      {draft.seed ? (
        <Box className="mb-5 rounded-md border border-[var(--ui-border)] bg-[var(--ui-subtle)] p-4 text-sm text-[var(--ui-muted)]">
          {draft.seed.mode === 'EDIT'
            ? 'Editing keeps the original policy, role and binding. Saved restrictions are copied only when the binding revision and ABI match.'
            : 'Cloning creates a separate policy. Check the copied restrictions and selected composition before saving.'}
        </Box>
      ) : null}
      {!action ? (
        <Box className="mb-5 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm text-[var(--ui-warning)]">
          Version creation authority is unavailable. Saved original requests can still be checked
          using their read permissions. Refresh the page to check creation authority again.
        </Box>
      ) : null}
      <nav aria-label="Event policy authoring steps" className="mb-7 flex flex-wrap gap-2">
        {stageLabels.map((label, index) => (
          <Box
            key={label}
            className={`rounded-md px-3 py-2 text-sm font-semibold ${index === stageIndex ? 'bg-[var(--ui-subtle)] text-[var(--ui-text)]' : 'text-[var(--ui-muted)]'}`}
          >
            {index + 1}. {label}
          </Box>
        ))}
      </nav>
      {command.intent ? (
        <Box className="mb-6 rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-5">
          <Flex className="items-center gap-2">
            {command.intent.outcome === 'ACCEPTED' ? (
              <CheckCircle2 size={18} />
            ) : (
              <CircleAlert size={18} />
            )}
            <Text className="font-semibold">Original version request</Text>
            <StatusBadge label={command.intent.outcome} />
          </Flex>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            The saved request is retained until its owner outcome is confirmed.
          </Text>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">
            {command.intent.summary.policyName} · {command.intent.summary.roleName} ·{' '}
            {command.intent.summary.events.length}{' '}
            {command.intent.summary.events.length === 1 ? 'event' : 'events'}
          </Text>
          <Flex className="mt-4 flex-wrap justify-end gap-2">
            {command.intent.versionRef ? (
              <Button asChild className="secondary">
                <Link
                  href={`/events/${savedSubmission!.policySetId.slice(-36)}/versions/${command.intent.versionRef.slice(-36)}`}
                >
                  Open saved version
                </Link>
              </Button>
            ) : null}
            {command.intent.outcome === 'UNKNOWN' ? (
              <Button
                className="secondary"
                disabled={command.busy}
                onClick={() => void command.send()}
              >
                Check original request
              </Button>
            ) : null}
            {command.intent.outcome === 'REJECTED' ? (
              <Button
                className="secondary"
                disabled={command.busy}
                onClick={() => command.beginNext()}
              >
                Review and correct
              </Button>
            ) : null}
            {command.intent.outcome === 'ACCEPTED' && command.intent.versionRef ? (
              <Button
                className="secondary"
                disabled={command.busy}
                onClick={() => {
                  if (!command.beginNext()) return;
                  if (!clearBoundPolicyState(eventPolicyEditorStorageKey, actor, draft)) {
                    setMessage(
                      'The saved draft changed or could not be cleared. It remains preserved.',
                    );
                    return;
                  }
                  onReset();
                }}
              >
                Start a new policy
              </Button>
            ) : null}
          </Flex>
          {command.status ? (
            <Text role="status" className="mt-3 text-sm">
              {command.status}
            </Text>
          ) : null}
        </Box>
      ) : null}
      <Box className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)] p-6">
        {draft.stage === 'identity' ? (
          <>
            <h2>Policy and composition</h2>
            <Text className="mt-2 text-sm text-[var(--ui-muted)]">
              Choose the policy identity and the exact existing composition to preserve.
            </Text>
            {draft.policySetId ? (
              <Flex className="mt-5 items-center gap-3 text-sm">
                <Text className="font-semibold">
                  {identity.policy?.name ?? draft.policyName ?? 'Saved policy identity'}
                </Text>
                <CopyValue value={draft.policySetId} label="policy identity" />
              </Flex>
            ) : (
              <FloatingInput
                label="Policy name"
                required
                value={draft.policyName ?? ''}
                disabled={frozen || Boolean(draft.policySetCreation)}
                maxLength={160}
                onChange={(event) => editor.update({ policyName: event.target.value })}
              />
            )}
            <div className="grid gap-x-4 md:grid-cols-2">
              <FloatingInput
                label="Version"
                required
                value={draft.semanticVersion}
                disabled={frozen}
                onChange={(event) => editor.update({ semanticVersion: event.target.value })}
              />
              <FloatingInput
                label="Reason"
                required
                value={draft.reason}
                disabled={frozen}
                maxLength={1024}
                onChange={(event) => editor.update({ reason: event.target.value })}
              />
            </div>
            <Flex className="items-center">
              <Text className="text-xs text-[var(--ui-muted)]">Stored compositions</Text>
              <CursorPagination
                canPrevious={baseHistory.length > 0}
                canNext={Boolean(bases.data?.nextCursor)}
                busy={bases.isFetching}
                onPrevious={() => {
                  setBaseCursor(baseHistory.at(-1));
                  setBaseHistory(baseHistory.slice(0, -1));
                }}
                onNext={() => {
                  setBaseHistory([...baseHistory, baseCursor]);
                  setBaseCursor(bases.data?.nextCursor ?? undefined);
                }}
              />
            </Flex>
            <FloatingChakraSelect
              label="Composition to preserve"
              required
              placeholder="Choose a composition"
              value={selectedBase === null ? 'empty' : (selectedBase?.generationId ?? '')}
              disabled={frozen || bases.isError}
              options={baseOptions}
              onChange={(id) => {
                const base =
                  id === 'empty' ? null : baseItems.find((item) => item.generationId === id);
                if (base !== undefined)
                  editor.update({ definition: { ...draft.definition, base } });
              }}
            />
            {bases.isError ? (
              <Flex className="items-center gap-3 text-sm text-[var(--ui-error)]">
                <Text>Compositions are unavailable.</Text>
                <Button className="secondary" onClick={() => void bases.refetch()}>
                  Retry
                </Button>
              </Flex>
            ) : null}
          </>
        ) : null}
        {draft.stage === 'contract' ? (
          <>
            <Flex className="items-center gap-2">
              <FileCode2 size={19} aria-hidden="true" />
              <h2>Contract and events</h2>
            </Flex>
            <Text className="mt-2 text-sm text-[var(--ui-muted)]">
              Select a bound deployment, then choose supported ABI events.
            </Text>
            {validHint && draft.seed?.mode !== 'EDIT' && (
              <Text className="mt-2 text-sm text-[var(--ui-muted)]">
                Search is set to the registered deployment. Select the matching owner record to use
                it in this draft.
              </Text>
            )}
            <div className="grid gap-x-4 md:grid-cols-[minmax(0,2fr)_minmax(180px,1fr)]">
              <SearchCombobox
                label="Contract"
                placeholder="Search by address prefix"
                value={contract?.runtimeBindingId ?? ''}
                disabled={frozen}
                loading={
                  contracts.isFetching ||
                  contractSearch.trim() !== appliedContract ||
                  chainSearch.trim() !== appliedChain
                }
                items={
                  contracts.isError ||
                  contractSearch.trim() !== appliedContract ||
                  chainSearch.trim() !== appliedChain
                    ? []
                    : contractOptions
                }
                onSearch={(search) => {
                  setContractSearch(search);
                }}
                onSelect={(id) => {
                  if (
                    contracts.isError ||
                    contractSearch.trim() !== appliedContract ||
                    chainSearch.trim() !== appliedChain
                  )
                    return;
                  const chosen = contracts.data?.items.find((item) => item.runtimeBindingId === id);
                  if (chosen?.state === 'BOUND') {
                    if (
                      draft.seed?.mode === 'EDIT' &&
                      chosen.runtimeBindingId !== draft.seed.source.runtimeBindingId
                    )
                      return;
                    const same =
                      contract?.runtimeBindingId === chosen.runtimeBindingId &&
                      contract.revision === chosen.revision &&
                      contract.abiDigest === chosen.abiDigest;
                    const original = Boolean(
                      draft.seed &&
                      chosen.runtimeBindingId === draft.seed.source.runtimeBindingId &&
                      chosen.revision === draft.seed.source.bindingRevision &&
                      chosen.abiDigest === draft.seed.source.abiDigest,
                    );
                    if (
                      !same &&
                      !original &&
                      draft.definition.rules.length &&
                      !window.confirm(
                        'Changing the contract clears the selected events and their restrictions. Continue?',
                      )
                    )
                      return;
                    editor.update({
                      definition: {
                        ...draft.definition,
                        contract: chosen,
                        rules: same ? draft.definition.rules : original ? draft.seed!.rules : [],
                      },
                    });
                  }
                }}
              />
              <FloatingInput
                label="Chain ID (optional)"
                inputMode="numeric"
                value={chainSearch}
                disabled={frozen}
                maxLength={20}
                onChange={(event) => {
                  setChainSearch(event.target.value);
                }}
              />
            </div>
            <Text className="text-xs text-[var(--ui-muted)]">
              Showing the first 10 matching bindings. Enter more of the address to narrow the list.
            </Text>
            {!/^0x[0-9a-fA-F]{0,40}$/u.test(contractSearch.trim()) ? (
              <Text className="mt-2 text-sm text-[var(--ui-error)]">
                Enter a contract address prefix beginning with 0x.
              </Text>
            ) : null}
            {chainSearch.trim() && !/^[1-9][0-9]{0,19}$/u.test(chainSearch.trim()) ? (
              <Text className="mt-2 text-sm text-[var(--ui-error)]">
                Enter a positive numeric chain ID.
              </Text>
            ) : null}
            {contracts.data?.nextCursor ? (
              <Text className="mt-2 text-xs text-[var(--ui-muted)]">
                More matches exist. Enter a longer address prefix or filter by chain.
              </Text>
            ) : null}
            {catalogue.isError || contracts.isError ? (
              <Flex className="mt-4 items-center gap-3 text-sm text-[var(--ui-error)]">
                <Text>Contract or ABI details are unavailable.</Text>
                <Button
                  className="secondary"
                  onClick={() => {
                    if (contracts.isError) void contracts.refetch();
                    if (catalogue.isError) void catalogue.refetch();
                  }}
                >
                  Retry
                </Button>
              </Flex>
            ) : null}
            <Text className="mt-5 text-sm font-semibold">
              Events{' '}
              <span aria-hidden="true" className="text-[var(--ui-error)]">
                *
              </span>
            </Text>
            <div role="group" aria-label="Events" className="mt-2 grid gap-2">
              {contract && catalogue.isLoading ? (
                <div role="status" aria-label="Loading ABI events" className="grid gap-2">
                  {[0, 1, 2].map((row) => (
                    <Box
                      key={row}
                      className="flex items-center gap-3 rounded-md border border-[var(--ui-border)] p-3"
                      aria-hidden="true"
                    >
                      <span className="skeleton h-4 w-4 rounded-sm" />
                      <span className="skeleton h-4 w-52 max-w-[70%] rounded-sm" />
                    </Box>
                  ))}
                </div>
              ) : null}
              {catalogue.data?.events.map((event) => {
                const chosen = draft.definition.rules.some(
                  (rule) => rule.signature === event.signature,
                );
                return (
                  <Checkbox.Root
                    key={event.signature}
                    checked={chosen}
                    disabled={frozen || Boolean(event.unsupportedReason)}
                    onCheckedChange={({ checked }) =>
                      editor.update({
                        definition: {
                          ...draft.definition,
                          rules:
                            checked === true
                              ? [
                                  ...draft.definition.rules,
                                  {
                                    signature: event.signature,
                                    predicates: [],
                                  },
                                ]
                              : draft.definition.rules.filter(
                                  (rule) => rule.signature !== event.signature,
                                ),
                        },
                      })
                    }
                    className="rounded-md border border-[var(--ui-border)] p-3"
                  >
                    <Checkbox.HiddenInput />
                    <Checkbox.Control>
                      <Checkbox.Indicator />
                    </Checkbox.Control>
                    <Checkbox.Label className="ml-2 text-sm">
                      <span className="break-all font-semibold">{event.signature}</span>
                      {event.unsupportedReason ? (
                        <span className="ml-2 text-xs text-[var(--ui-warning)]">Not supported</span>
                      ) : null}
                    </Checkbox.Label>
                  </Checkbox.Root>
                );
              })}
            </div>
            {catalogue.data?.events.length === 0 ? (
              <Text className="mt-4 text-sm text-[var(--ui-muted)]">This ABI has no events.</Text>
            ) : null}
          </>
        ) : null}
        {draft.stage === 'readers' ? (
          <>
            <Flex className="items-center gap-2">
              <ShieldCheck size={19} aria-hidden="true" />
              <h2>Readers and restrictions</h2>
            </Flex>
            <Text className="mt-2 text-sm text-[var(--ui-muted)]">
              Choose one active runtime role and optionally restrict indexed event values.
            </Text>
            <SearchCombobox
              label="Runtime role"
              placeholder="Search runtime roles"
              value={selectedRole?.id ?? ''}
              disabled={frozen || draft.seed?.mode === 'EDIT'}
              loading={roles.isFetching || roleSearch !== appliedRole}
              items={roles.isError || roleSearch !== appliedRole ? [] : roleOptions}
              onSearch={(search) => {
                setRoleSearch(search);
                editor.update({
                  definition: { ...draft.definition, role: undefined },
                });
              }}
              onSelect={(id) => {
                if (roles.isError || roleSearch !== appliedRole) return;
                const chosen = roles.data?.items.find(({ effect }) => effect.id === id)?.effect;
                if (chosen)
                  editor.update({
                    definition: {
                      ...draft.definition,
                      role: {
                        id: chosen.id,
                        label: chosen.displayName,
                        roleId: chosen.roleId,
                      },
                    },
                  });
              }}
            />
            <Text className="mb-4 text-xs text-[var(--ui-muted)]">
              Showing the first 10 active runtime roles. Search to narrow the list.
            </Text>
            {roles.data?.nextCursor ? (
              <Text className="mb-4 text-xs text-[var(--ui-muted)]">
                More roles match this search. Enter a longer name or role ID to narrow the results.
              </Text>
            ) : null}
            {role.isError || roles.isError || catalogue.isError ? (
              <Flex className="mb-4 items-center gap-3 text-sm text-[var(--ui-error)]">
                <Text>The selected role or ABI details could not be verified.</Text>
                <Button
                  className="secondary"
                  onClick={() => {
                    if (role.isError) void role.refetch();
                    if (roles.isError) void roles.refetch();
                    if (catalogue.isError) void catalogue.refetch();
                  }}
                >
                  Retry
                </Button>
              </Flex>
            ) : null}
            <div className="grid gap-4">
              {draft.definition.rules.map((rule) => {
                const descriptor = catalogue.data?.events.find(
                  (item) => item.signature === rule.signature,
                );
                return descriptor ? (
                  <EventRuleEditor
                    key={rule.signature}
                    descriptor={descriptor}
                    value={rule}
                    disabled={frozen}
                    onChange={(next) =>
                      editor.update({
                        definition: {
                          ...draft.definition,
                          rules: draft.definition.rules.map((item) =>
                            item.signature === next.signature ? next : item,
                          ),
                        },
                      })
                    }
                  />
                ) : null;
              })}
            </div>
            {issue ? <Text className="mt-3 text-sm text-[var(--ui-error)]">{issue}</Text> : null}
          </>
        ) : null}
        {draft.stage === 'review' ? (
          <>
            <h2>Review and save</h2>
            <Text className="mt-2 text-sm text-[var(--ui-muted)]">
              Saving creates an immutable version. Simulation, independent approval and activation
              follow separately.
            </Text>
            <dl className="mt-5 max-w-[1000px] text-sm">
              <DetailRow label="Policy" help="The policy identity that will own the new version.">
                {identity.policy?.name ?? draft.policyName ?? draft.policySetId}
              </DetailRow>
              <DetailRow label="Version" help="The semantic version to create at the policy owner.">
                {draft.semanticVersion}
              </DetailRow>
              <DetailRow
                label="Composition"
                help="The existing base policy selected for this version, if any."
              >
                {selectedBase
                  ? `${selectedBase.name} · ${selectedBase.semanticVersion}`
                  : 'First policy for an unconfigured target'}
              </DetailRow>
              <DetailRow
                label="Contract"
                help="The bound contract and ABI selected for these event rules."
              >
                <span className="flex min-w-0 items-center gap-2">
                  <span className="min-w-0 truncate" title={contract?.contractAddress}>
                    {contract?.displayName} · {contract?.contractAddress}
                  </span>
                  {contract ? (
                    <CopyValue
                      value={contract.contractAddress}
                      label="contract address"
                      showValue={false}
                    />
                  ) : null}
                </span>
              </DetailRow>
              <DetailRow
                label="Runtime role"
                help="The runtime role selected for the event contribution."
              >
                {role.data?.displayName ?? selectedRole?.label}
              </DetailRow>
              <DetailRow label="Reason" help="The reason submitted with this version.">
                <span className="whitespace-pre-wrap break-words">{draft.reason}</span>
              </DetailRow>
            </dl>
            <section className="mt-6">
              <h3 className="mb-3 text-sm font-semibold">Event restrictions</h3>
              <div className="grid gap-2">
                {draft.definition.rules.map((item) => {
                  const descriptor = catalogue.data?.events.find(
                    (event) => event.signature === item.signature,
                  );
                  return (
                    <details
                      key={item.signature}
                      className="min-w-0 rounded-md border border-[var(--ui-border)] p-3"
                    >
                      <summary className="cursor-pointer text-sm font-semibold">
                        <span className="break-all">{item.signature}</span>{' '}
                        <Badge variant="subtle">
                          {item.predicates.length} restricted{' '}
                          {item.predicates.length === 1 ? 'input' : 'inputs'}
                        </Badge>
                      </summary>
                      <div className="mt-3 grid gap-3 text-sm">
                        <Text className="text-[var(--ui-muted)]">
                          Blocks: {item.fromBlock ?? 'No lower bound'} to{' '}
                          {item.toBlock ?? 'No upper bound'}
                        </Text>
                        {item.predicates.length === 0 ? (
                          <Text className="text-[var(--ui-muted)]">Any indexed values</Text>
                        ) : (
                          item.predicates.map((predicate) => {
                            const input = descriptor?.inputs.find(
                              (value) => value.inputIndex === predicate.inputIndex,
                            );
                            const label = input?.name || `Input ${predicate.inputIndex + 1}`;
                            return (
                              <div key={predicate.inputIndex} className="min-w-0">
                                <Text className="font-semibold">
                                  {label}{' '}
                                  <span className="font-normal text-[var(--ui-muted)]">
                                    {input?.type ?? ''} · indexed
                                  </span>
                                </Text>
                                <ul className="mt-2 grid gap-2">
                                  {predicate.values.map((value, index) => (
                                    <li
                                      key={index}
                                      className="min-w-0 rounded bg-[var(--ui-subtle)] p-2"
                                    >
                                      <Flex className="items-start justify-between gap-2">
                                        <Text className="text-xs text-[var(--ui-muted)]">
                                          {value.encoding}
                                        </Text>
                                        <CopyValue
                                          value={value.value}
                                          label={`${label} value ${index + 1}`}
                                          showValue={false}
                                        />
                                      </Flex>
                                      <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all text-xs">
                                        {value.value === '' ? '""' : value.value}
                                      </pre>
                                    </li>
                                  ))}
                                </ul>
                              </div>
                            );
                          })
                        )}
                      </div>
                    </details>
                  );
                })}
              </div>
            </section>
            {issue || !version?.success || !roleReady || !contractReady ? (
              <Text className="mt-4 text-sm text-[var(--ui-error)]">
                Recheck the role, contract, event restrictions and version before saving.
              </Text>
            ) : null}
          </>
        ) : null}
        <Flex className="mt-6 flex-wrap justify-end gap-3">
          {stageIndex > 0 ? (
            <Button
              className="secondary"
              disabled={frozen}
              onClick={() => editor.update({ stage: stages[stageIndex - 1] })}
            >
              Back
            </Button>
          ) : null}
          {draft.stage === 'identity' ? (
            <Button
              className="primary"
              disabled={
                frozen ||
                identity.pending ||
                (!identity.unconfirmed &&
                  !identity.error &&
                  (bases.isError ||
                    bases.isFetching ||
                    !contextReady ||
                    !action ||
                    (!draft.policySetId && !draft.policyName?.trim())))
              }
              onClick={() =>
                identity.unconfirmed || identity.error
                  ? void identity.createOrReconcile()
                  : void run(async () => {
                      if (identity.policy?.id === draft.policySetId)
                        editor.update({ stage: 'contract' });
                      else await identity.createOrReconcile();
                    })
              }
            >
              {identity.unconfirmed
                ? 'Check original policy creation'
                : identity.error
                  ? 'Retry policy read'
                  : draft.policySetId
                    ? 'Continue'
                    : 'Create policy & continue'}
            </Button>
          ) : draft.stage === 'contract' ? (
            <Button
              className="primary"
              disabled={frozen || !contractReady}
              onClick={() => editor.update({ stage: 'readers' })}
            >
              Continue
            </Button>
          ) : draft.stage === 'readers' ? (
            <Button
              className="primary"
              disabled={
                frozen || !roleReady || !contractReady || Boolean(issue) || !definition?.success
              }
              onClick={() => editor.update({ stage: 'review' })}
            >
              Continue to review
            </Button>
          ) : (
            <Button
              className="primary"
              disabled={
                frozen ||
                !action ||
                !version?.success ||
                !roleReady ||
                !contractReady ||
                Boolean(issue)
              }
              onClick={() => void submit()}
            >
              Create policy version
            </Button>
          )}
        </Flex>
        {[editor.warning, identity.error, identity.status, command.status, message]
          .filter(Boolean)
          .map((text, index) => (
            <Text key={index} role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
              {text}
            </Text>
          ))}
      </Box>
    </Box>
  );
}
