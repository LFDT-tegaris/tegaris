'use client';
import {
  GovernedMakerVerificationNotice,
  useGovernedMakerVerification,
} from './governed-maker-verification-notice';
import { BackLink } from './back-link';
import { CandidateRoleList } from './candidate-role-list';
import { CandidateBinding } from './candidate-binding';
import {
  ContractMethodTechnicalDetails,
  contractMethodTechnicalFields,
} from './contract-method-technical-details';
import { Accordion, Box, Button, Flex, Heading, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight } from 'lucide-react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useEffect, useState, type FormEvent } from 'react';
import { z } from 'zod';
import {
  ptvCandidateReviewState,
  ptvRecipientDraftSchema,
} from '../lib/workbench-shared/lib/ptv-method-draft';
import {
  transactionFields,
  transactionForms,
} from '../lib/workbench-shared/lib/transaction-workflow';
import {
  abiView,
  bindingView,
  contractCatalogueDetail,
  contractRecordId,
  logicalContractView,
} from '../lib/workbench-shared/lib/contract-catalogue';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { useContractOptions } from '../lib/use-contract-options';
import { useMethodOptions } from '../lib/use-method-options';
import { useContractMaker } from '../lib/use-contract-maker';
import { useContractDraft } from '../lib/use-contract-draft';
import { abiCandidate } from '../lib/contract-abi-candidate';
import {
  contractRegistrationActionDigest,
  contractRegistrationOperation,
} from '../lib/contract-transaction';
import { digestJson } from '../lib/deployment-transaction';
import { ContractAbiSource } from './contract-abi-source';
import { AbiCandidateSummary } from './contract-abi-summary';
import { ContractMethodFields } from './contract-method-fields';
import { MethodPtvSummary } from './contract-method-summary';
import { FloatingChakraSelect } from './chakra-select';
import { abiProvenanceSources } from '../../../services/control-api/src/configuration/contract-abi/provenance';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { SearchCombobox } from './search-combobox';
import { CopyValue } from './copy-value';
import { DetailRow } from './info';
import { StatusBadge } from './status-badge';
import { DetailsSkeleton } from './details-skeleton';
import { actorKey, useSession } from './session';

type Kind = 'contract-asset' | 'contract-binding' | 'contract-abi' | 'contract-method';
function ptvDraftReviewState(value: string | undefined) {
  if (!value) return 'ready';
  try {
    const parsed = ptvRecipientDraftSchema.safeParse(JSON.parse(value));
    return !parsed.success ? 'invalid' : parsed.data.namedSet !== null ? 'named-set' : 'ready';
  } catch {
    return 'invalid';
  }
}
const checkerPage = z.object({
  actor: simulationActor,
  items: z
    .array(
      z.object({
        effect: z.object({
          principalId: z.uuid(),
          participantId: z.uuid(),
          displayLabel: z.string(),
          state: z.string(),
          kind: z.string(),
        }),
      }),
    )
    .max(10),
  nextCursor: z.string().nullable(),
  authorizedEmpty: z.boolean(),
});
const labels = {
  'contract-asset': 'Register logical contract',
  'contract-binding': 'Register contract deployment',
  'contract-abi': 'Import contract ABI',
  'contract-method': 'Configure method permissions',
} as const;

export function ContractMaker({
  kind,
  suggestedBinding = '',
  suggestedMethod = '',
  returnToEvent = false,
  returnToBinding = false,
  bindingReturnsToEvent = false,
  suggestedAbi = '',
  suggestedAsset = '',
}: {
  kind: 'contract-method';
  suggestedBinding?: string;
  suggestedMethod?: string;
  returnToEvent?: boolean;
  returnToBinding?: boolean;
  bindingReturnsToEvent?: boolean;
  suggestedAbi?: string;
  suggestedAsset?: string;
}) {
  const session = useSession(),
    actor = simulationActor.safeParse(session.data);
  if (session.isLoading)
    return <DetailsSkeleton labels={['Workspace', 'Request']} status="Loading workspace…" />;
  if (!actor.success || !session.data?.authenticated || session.data.contextMode !== 'PARTICIPANT')
    return (
      <Box className="state">
        <Heading as="h1">Participant context required</Heading>
        <Text>Select a Participant context before registering a contract.</Text>
      </Box>
    );
  return (
    <Scoped
      key={`${actorKey(session.data).join(':')}:${kind}`}
      actor={actor.data}
      kind={kind}
      suggestedBinding={suggestedBinding}
      suggestedMethod={suggestedMethod}
      returnToEvent={returnToEvent}
      returnToBinding={returnToBinding}
      bindingReturnsToEvent={bindingReturnsToEvent}
      suggestedAbi={suggestedAbi}
      suggestedAsset={suggestedAsset}
    />
  );
}
function Scoped({
  actor,
  kind,
  suggestedBinding,
  suggestedMethod,
  returnToEvent,
  returnToBinding,
  bindingReturnsToEvent,
  suggestedAbi,
  suggestedAsset,
}: {
  actor: SimulationActor;
  kind: Kind;
  suggestedBinding: string;
  suggestedMethod: string;
  returnToEvent: boolean;
  returnToBinding: boolean;
  bindingReturnsToEvent: boolean;
  suggestedAbi: string;
  suggestedAsset: string;
}) {
  const router = useRouter();
  const verificationBlocked = useGovernedMakerVerification();
  const maker = useContractMaker(actor, kind);
  const draft = useContractDraft(actor, kind, maker.lease.isHeld);
  const values = draft.draft?.values ?? {},
    reason = draft.draft?.reason ?? '';
  const { setValues, setReason } = draft;
  const [checker, setChecker] = useState(''),
    [input, setInput] = useState(''),
    [search, setSearch] = useState('');
  const [formError, setFormError] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => setSearch(input.trim()), 250);
    return () => clearTimeout(timer);
  }, [input]);
  const options = useContractOptions(
    actor,
    kind === 'contract-binding' && maker.loaded && maker.saved === null,
    values.logicalContractId ?? '',
    values.abiArtifactId ?? '',
  );
  const listedAbi = options.abis.data?.items.find(
    (item) => contractRecordId(item) === suggestedAbi,
  );
  const listedAsset = options.assets.data?.items.find(
    (item) => contractRecordId(item) === suggestedAsset,
  );
  const importedAbi = useQuery({
    queryKey: [
      'contract-option',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      'abis',
      suggestedAbi,
    ],
    enabled:
      kind === 'contract-binding' &&
      maker.loaded &&
      maker.saved === null &&
      !!suggestedAbi &&
      !options.abis.isPending &&
      !listedAbi,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const query = new URLSearchParams({ category: 'abis', id: suggestedAbi });
      const response = await fetch(`/api/v1/ui/contract-catalogue?${query}`, {
        cache: 'no-store',
        signal,
      });
      const result = contractCatalogueDetail.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(result.actor, actor) ||
        result.item.category !== 'abis' ||
        contractRecordId(result.item) !== suggestedAbi
      )
        throw Error('Imported ABI is unavailable in this workspace');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return result.item;
    },
  });
  const registeredAsset = useQuery({
    queryKey: [
      'contract-option',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      'assets',
      suggestedAsset,
    ],
    enabled:
      kind === 'contract-binding' &&
      maker.loaded &&
      maker.saved === null &&
      !!suggestedAsset &&
      !options.assets.isPending &&
      !listedAsset,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const query = new URLSearchParams({ category: 'assets', id: suggestedAsset });
      const response = await fetch(`/api/v1/ui/contract-catalogue?${query}`, {
        cache: 'no-store',
        signal,
      });
      const result = contractCatalogueDetail.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(result.actor, actor) ||
        result.item.category !== 'assets' ||
        contractRecordId(result.item) !== suggestedAsset
      )
        throw Error('Registered contract is unavailable in this workspace');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return result.item;
    },
  });
  const matchingAbi = listedAbi ?? importedAbi.data;
  const matchingAsset = listedAsset ?? registeredAsset.data;
  const methodOptions = useMethodOptions(
    actor,
    kind === 'contract-method' && maker.loaded && maker.saved === null,
    values.runtimeBindingId ?? '',
    suggestedBinding,
  );
  const checkers = useQuery({
    queryKey: [
      'contract-checkers',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      search,
    ],
    enabled: !!maker.saved && maker.own && maker.saved.phase === 'PREPARED',
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const p = new URLSearchParams({ search, state: 'ACTIVE', kind: 'USER', limit: '10' });
      const response = await fetch(`/api/v1/ui/principal-catalogue?${p}`, {
        cache: 'no-store',
        signal,
      });
      const value = checkerPage.parse(response.ok ? await response.json() : undefined);
      if (
        !sameSimulationActor(value.actor, actor) ||
        value.items.some(
          ({ effect }) =>
            effect.participantId !== actor.participantId ||
            effect.state !== 'ACTIVE' ||
            effect.kind !== 'USER',
        )
      )
        throw Error('Checker context changed');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return value;
    },
  });
  const value = maker.query.isError ? undefined : maker.query.data;
  const returnedBinding =
    returnToEvent && kind === 'contract-binding' ? bindingView.safeParse(value?.result) : undefined;
  const eventReturn =
    returnedBinding?.success &&
    returnedBinding.data.state === 'BOUND' &&
    /^0x[0-9a-fA-F]{40}$/u.test(returnedBinding.data.contractAddress) &&
    /^[1-9][0-9]{0,19}$/u.test(returnedBinding.data.chainId)
      ? returnedBinding.data
      : undefined;
  const returnedAbi =
    returnToBinding && kind === 'contract-abi' ? abiView.safeParse(value?.result) : undefined;
  const abiReturn =
    returnedAbi?.success &&
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      returnedAbi.data.abiArtifactId,
    )
      ? returnedAbi.data
      : undefined;
  const returnedAsset =
    returnToBinding && kind === 'contract-asset'
      ? logicalContractView.safeParse(value?.result)
      : undefined;
  const assetReturn =
    returnedAsset?.success &&
    /^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      returnedAsset.data.logicalContractId,
    )
      ? returnedAsset.data
      : undefined;
  const bindingReturnId =
    kind === 'contract-abi' ? abiReturn?.abiArtifactId : assetReturn?.logicalContractId;
  const abiReview = useQuery({
    queryKey: [
      'contract-abi-review',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      maker.saved?.candidateDigest,
      draft.resetCount,
    ],
    enabled: kind === 'contract-abi' && !!maker.saved && maker.own && draft.loaded && !!draft.draft,
    refetchOnWindowFocus: false,
    retry: false,
    queryFn: async () => {
      if (!draft.draft || !maker.saved || !sameSimulationActor(draft.draft.actor, actor))
        throw Error('ABI draft unavailable');
      const candidate = await abiCandidate(
        transactionFields('contract-abi', draft.draft.values),
        draft.draft.reason.trim(),
        contractRegistrationOperation('contract-abi').actionIntentId,
        await contractRegistrationActionDigest('contract-abi'),
      );
      if ((await digestJson(candidate)) !== maker.saved.candidateDigest)
        throw Error('ABI draft changed');
      return candidate;
    },
  });
  const ptvDraftState =
    kind === 'contract-method' ? ptvDraftReviewState(values.ptvRecipientPolicy) : 'ready';
  const savedPtvState =
    kind === 'contract-method' && maker.saved
      ? ptvCandidateReviewState(maker.saved.candidate)
      : 'ready';
  const disabled =
    !maker.loaded ||
    !draft.loaded ||
    !!draft.error ||
    maker.saved !== null ||
    maker.legacy ||
    maker.busy ||
    maker.lease.state !== 'held' ||
    (kind === 'contract-binding' &&
      (!options.selectedAsset ||
        options.selectedAsset.category !== 'assets' ||
        !options.selectedAbi ||
        options.selectedAbi.category !== 'abis' ||
        options.selectedAbi.record.abiDigest !== values.abiDigest)) ||
    (kind === 'contract-method' &&
      (!methodOptions.binding ||
        methodOptions.selectedUnavailable ||
        methodOptions.selected.isFetching ||
        methodOptions.abi.isError ||
        methodOptions.abi.isFetching ||
        methodOptions.binding.state !== 'BOUND' ||
        methodOptions.binding.abiArtifactId !== values.abiArtifactId ||
        methodOptions.binding.abiDigest !== values.abiDigest ||
        !methodOptions.abi.data?.some(
          (method) =>
            method.signature === values.canonicalSignature && method.effect === values.effect,
        ) ||
        (!!values.ptvRecipientPolicy && values.effect !== 'WRITE') ||
        ptvDraftState !== 'ready' ||
        !values.requiredRoles?.trim() ||
        !values.environments ||
        values.environments === '[]'));
  async function submit(event: FormEvent) {
    event.preventDefault();
    setFormError('');
    if (ptvDraftState !== 'ready') {
      setFormError(
        ptvDraftState === 'named-set'
          ? 'Remove the unavailable Named Set restriction before requesting a new review.'
          : 'The saved private transaction settings could not be read. Preserve the draft.',
      );
      return;
    }
    try {
      await maker.prepare(transactionFields(kind, values), reason);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the required fields.');
    }
  }
  function clearDraft() {
    if (!draft.clear()) return false;
    options.setAssetInput('');
    options.setAbiInput('');
    setChecker('');
    setInput('');
    return true;
  }
  const fields = transactionForms[kind].fields.filter(
    (field) =>
      !['logicalContractId', 'abiArtifactId', 'abiDigest'].includes(field.name) &&
      (kind !== 'contract-abi' || !['abiSource', 'source'].includes(field.name)) &&
      kind !== 'contract-method',
  );
  if (kind === 'contract-asset')
    fields.sort(
      (a, b) =>
        ['logicalName', 'displayName', 'resourceId'].indexOf(a.name) -
        ['logicalName', 'displayName', 'resourceId'].indexOf(b.name),
    );
  if (kind === 'contract-abi')
    fields.sort(
      (a, b) =>
        ['locator', 'retrievedAt', 'resourceId'].indexOf(a.name) -
        ['locator', 'retrievedAt', 'resourceId'].indexOf(b.name),
    );
  const assetItems = (options.assets.data?.items ?? []).flatMap((item) =>
    item.category === 'assets'
      ? [{ value: item.record.logicalContractId, label: item.record.displayName }]
      : [],
  );
  const abiItems = (options.abis.data?.items ?? []).flatMap((item) =>
    item.category === 'abis'
      ? [{ value: item.record.abiArtifactId, label: item.record.abiDigest }]
      : [],
  );
  const selectedAsset = options.selectedAsset,
    selectedAbi = options.selectedAbi;
  if (
    selectedAsset?.category === 'assets' &&
    !assetItems.some((item) => item.value === selectedAsset.record.logicalContractId)
  )
    assetItems.push({
      value: selectedAsset.record.logicalContractId,
      label: selectedAsset.record.displayName,
    });
  if (
    selectedAbi?.category === 'abis' &&
    !abiItems.some((item) => item.value === selectedAbi.record.abiArtifactId)
  )
    abiItems.push({ value: selectedAbi.record.abiArtifactId, label: selectedAbi.record.abiDigest });
  return (
    <Box className="max-w-[1100px]">
      <BackLink
        href={
          kind === 'contract-asset'
            ? '/contracts/assets'
            : kind === 'contract-abi'
              ? '/contracts/abis'
              : kind === 'contract-method' && suggestedBinding
                ? `/contracts/${suggestedBinding.slice(-36)}?tab=methods`
                : '/contracts'
        }
      >
        {' '}
        {kind === 'contract-asset'
          ? 'Logical contracts'
          : kind === 'contract-abi'
            ? 'ABI library'
            : kind === 'contract-method'
              ? 'Contract methods'
              : 'Contract deployments'}
      </BackLink>
      <Flex className="mb-[30px] w-full flex-nowrap items-start justify-between gap-4">
        <Box className="min-w-0 flex-1">
          <Heading as="h1" className="text-[32px] font-medium">
            {labels[kind]}
          </Heading>
          <Text className="mt-2 text-sm text-[var(--ui-muted)]">{transactionForms[kind].help}</Text>
        </Box>
        <Link
          href="/contracts/reviews"
          className="secondary inline-flex shrink-0 items-center gap-1"
        >
          Requests <ArrowRight size={15} />
        </Link>
      </Flex>
      {maker.loaded && maker.legacy && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Contract work or a binding continuation is saved in the older Workbench. Preserve it and
          return to its original workspace before starting another.
        </Text>
      )}
      {maker.loaded && maker.saved === undefined && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          Saved contract work could not be read. Preserve it and return to its original workspace.
        </Text>
      )}
      {maker.saved && !maker.canViewOriginal && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          A saved contract request belongs to another workspace or stage. Return to that original
          before continuing.
        </Text>
      )}
      {(maker.lease.state === 'unavailable' || maker.lease.state === 'busy') && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
          {maker.lease.state === 'unavailable'
            ? 'This browser cannot safely coordinate contract work.'
            : 'Contract work is open in another new-UI tab.'}
        </Text>
      )}
      <GovernedMakerVerificationNotice blocked={verificationBlocked} />
      {maker.message && (
        <Text role="status" className="mt-4 text-sm text-[var(--ui-muted)]">
          {maker.message}
        </Text>
      )}
      {draft.error && (
        <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
          {draft.error}
        </Text>
      )}
      {maker.saved && maker.canViewOriginal ? (
        <Box className="mt-6">
          {maker.canContinue && (
            <Text className="mb-4 text-sm text-[var(--ui-warning)]">
              This request belongs to an earlier sign-in. Review the owner state before continuing;
              the original will be retained if a fresh approval is requested.
            </Text>
          )}
          <Heading as="h2" className="text-base font-medium">
            Original request
          </Heading>
          {savedPtvState !== 'ready' && (
            <Text role="status" className="mt-3 text-sm text-[var(--ui-warning)]">
              {savedPtvState === 'named-set'
                ? 'This original contains a Named Set restriction that private transaction simulation and submission do not yet support. Preserve it and check its owner state; new approval and registration are unavailable.'
                : 'The private transaction settings in this original could not be verified. Preserve it and check its owner state; new approval and registration are unavailable.'}
            </Text>
          )}
          <dl className="mt-3 max-w-[1000px]">
            {kind !== 'contract-method' && (
              <DetailRow label="Candidate digest" help="The exact owner preview bound to approval.">
                <CopyValue value={maker.saved.candidateDigest} label="candidate digest" />
              </DetailRow>
            )}
            {typeof maker.saved.candidate.reason === 'string' && (
              <DetailRow label="Reason" help="The reason included in the request.">
                {maker.saved.candidate.reason}
              </DetailRow>
            )}
            {transactionForms[kind].fields.map((field) => {
              const item = maker.saved!.candidate[field.name];
              if (
                (kind === 'contract-method' && contractMethodTechnicalFields.has(field.name)) ||
                typeof item !== 'string' ||
                !item
              )
                return null;
              return (
                <DetailRow
                  key={field.name}
                  label={field.label}
                  help={
                    field.name === 'runtimeBindingId' && kind === 'contract-method'
                      ? 'The reference is in the request; the name comes from current owner data.'
                      : 'Included in the exact request.'
                  }
                >
                  {field.name === 'runtimeBindingId' && kind === 'contract-method' ? (
                    <CandidateBinding actor={actor} bindingId={item} label={field.label} />
                  ) : field.name.endsWith('Id') ||
                    field.name.endsWith('Digest') ||
                    field.name.endsWith('Address') ? (
                    <CopyValue value={item} label={field.label} />
                  ) : (
                    item
                  )}
                </DetailRow>
              );
            })}
            {kind === 'contract-abi' && (
              <>
                {typeof maker.saved.candidate.abiDigest === 'string' && (
                  <DetailRow label="ABI digest" help="The canonical ABI digest in this request.">
                    <CopyValue value={maker.saved.candidate.abiDigest} label="ABI digest" />
                  </DetailRow>
                )}
                <AbiCandidateSummary
                  candidate={value?.candidate.candidate ?? abiReview.data ?? maker.saved.candidate}
                />
              </>
            )}
            {kind === 'contract-method' && (
              <>
                {(['requiredRoles', 'environments'] as const).map((field) => {
                  const entries = maker.saved!.candidate[field];
                  if (
                    !Array.isArray(entries) ||
                    !entries.every((entry) => typeof entry === 'string')
                  )
                    return null;
                  return (
                    <DetailRow
                      key={field}
                      label={field === 'requiredRoles' ? 'Required roles' : 'Environments'}
                      help={
                        field === 'requiredRoles'
                          ? 'Role references are in the request; names come from current owner data.'
                          : 'Included in the exact request.'
                      }
                    >
                      {field === 'requiredRoles' && entries.length ? (
                        <CandidateRoleList actor={actor} roles={entries} />
                      ) : (
                        entries.join(', ') || 'None'
                      )}
                    </DetailRow>
                  );
                })}
                <MethodPtvSummary candidate={maker.saved.candidate} />
              </>
            )}
            <DetailRow label="Approval" help="Independent review is separate from registration.">
              {value ? (
                <StatusBadge label={value.approval.state} />
              ) : maker.saved.approvalId ? (
                'Read pending'
              ) : maker.saved.phase === 'REQUESTING' ? (
                'Outcome unconfirmed'
              ) : (
                'Not yet requested'
              )}
            </DetailRow>
            {value && (
              <>
                <DetailRow label="Candidate" help="The candidate owner's current state.">
                  <StatusBadge label={value.candidate.state} />
                </DetailRow>
                <DetailRow
                  label="Expires"
                  help="The candidate expiry; the device clock is not an authority decision."
                >
                  {new Date(value.candidate.expiresAt).toLocaleString()}
                  {Date.parse(value.candidate.expiresAt) < Date.now() && (
                    <span className="ml-2 text-xs text-[var(--ui-warning)]">
                      Past on device clock
                    </span>
                  )}
                </DetailRow>
                <DetailRow
                  label="Operation"
                  help="The operation is separate from the registered result."
                >
                  {value.operation ? (
                    <StatusBadge label={value.operation.state} />
                  ) : value.operationUnavailable ? (
                    'Unavailable'
                  ) : (
                    'Not returned'
                  )}
                </DetailRow>
                {value.operation && (
                  <DetailRow label="Operation truth" help="The owner's recorded operation outcome.">
                    <StatusBadge label={value.operation.truthState} />
                  </DetailRow>
                )}
                <DetailRow
                  label="Result"
                  help="The current registered record returned by its owner."
                >
                  {value.result
                    ? 'Available'
                    : value.resultUnavailable
                      ? 'Unavailable'
                      : 'Not returned'}
                </DetailRow>
              </>
            )}
          </dl>
          {kind === 'contract-abi' && !abiReview.data && !value?.candidate.candidate && (
            <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
              {abiReview.isFetching
                ? 'Checking the original ABI source…'
                : 'The original ABI draft could not be confirmed. Preserve it and return to its original workspace.'}
            </Text>
          )}
          {(kind !== 'contract-abi' || abiReview.data || value?.candidate.candidate) && (
            <Accordion.Root collapsible className="mt-4 max-w-[1000px]">
              <Accordion.Item value="candidate">
                <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-3 text-left text-sm text-[var(--ui-link)]">
                  View complete request <Accordion.ItemIndicator />
                </Accordion.ItemTrigger>
                <Accordion.ItemContent>
                  <Accordion.ItemBody>
                    {kind === 'contract-method' && (
                      <ContractMethodTechnicalDetails
                        candidate={maker.saved.candidate}
                        candidateDigest={maker.saved.candidateDigest}
                      />
                    )}
                    <pre className="max-h-[28rem] overflow-auto rounded-md bg-[var(--ui-subtle)] p-4 text-xs leading-5 text-[var(--ui-text)]">
                      {JSON.stringify(
                        kind === 'contract-abi'
                          ? (value?.candidate.candidate ?? abiReview.data)
                          : maker.saved.candidate,
                        null,
                        2,
                      )}
                    </pre>
                  </Accordion.ItemBody>
                </Accordion.ItemContent>
              </Accordion.Item>
            </Accordion.Root>
          )}
          {maker.saved.phase === 'PREPARED' && (
            <Box className="mt-5">
              <div className="max-w-[650px]">
                {maker.saved.reservationId && (
                  <Text role="alert" className="mb-3 text-sm text-[var(--ui-warning)]">
                    This earlier review used an unverified reservation. Retain it and prepare a new
                    review before requesting approval.
                  </Text>
                )}
                <SearchCombobox
                  label="Independent checker"
                  placeholder="Search active users"
                  items={(checkers.data?.items ?? [])
                    .filter(({ effect }) => effect.principalId !== actor.principalId)
                    .map(({ effect }) => ({
                      value: effect.principalId,
                      label: effect.displayLabel,
                    }))}
                  value={checker}
                  loading={checkers.isFetching || input !== search}
                  onSearch={(text) => {
                    setInput(text);
                    setChecker('');
                  }}
                  onSelect={setChecker}
                />
                {checkers.isError && (
                  <Text className="text-sm text-[var(--ui-warning)]">
                    Checker catalogue unavailable. Refresh this view to try again.
                  </Text>
                )}
              </div>
              <Flex className="mt-4 justify-end gap-2">
                <Button
                  variant="outline"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  onClick={() => void maker.archive()}
                >
                  Retain and start over
                </Button>
                <Button
                  className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                  disabled={
                    maker.busy ||
                    maker.lease.state !== 'held' ||
                    savedPtvState !== 'ready' ||
                    Boolean(maker.saved.reservationId) ||
                    (kind === 'contract-abi' && !abiReview.data) ||
                    !z.uuidv7().safeParse(checker).success ||
                    checker === actor.principalId
                  }
                  onClick={() => {
                    if (savedPtvState === 'ready') void maker.request(checker);
                  }}
                >
                  Request approval
                </Button>
              </Flex>
            </Box>
          )}
          {maker.saved.approvalId && (
            <Link
              href={`/contracts/reviews/${maker.saved.approvalId}`}
              className="mt-4 inline-flex items-center gap-1 text-sm text-[var(--ui-link)]"
            >
              Open exact approval <ArrowRight size={15} />
            </Link>
          )}
          {maker.saved.phase !== 'PREPARED' && (
            <>
              {maker.saved.phase === 'REQUESTING' && !maker.saved.approvalId && (
                <Text role="status" className="mt-4 text-sm text-[var(--ui-warning)]">
                  The owner did not return an approval ID. The original remains saved and cannot be
                  uniquely identified through the current interface. Do not submit again.{' '}
                  <Link href="/contracts/reviews" className="text-[var(--ui-link)] underline">
                    View approval records
                  </Link>
                  .
                </Text>
              )}
              {maker.saved.phase === 'RESUMING' && (
                <Text className="mt-4 text-sm text-[var(--ui-warning)]">
                  A fresh approval request may have been sent. Check the original request until its
                  exact successor is confirmed; do not submit another request.
                </Text>
              )}
              {maker.saved.phase === 'APPROVAL' &&
                value?.approval.state === 'APPROVED' &&
                value.candidate.state === 'APPROVED' &&
                (!value.reviewToken ||
                  !value.candidate.attemptId ||
                  !value.candidate.businessIdempotencyKey) && (
                  <Text role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
                    A current owner-bound execution review is unavailable. The original remains
                    saved; check it again before submission.
                  </Text>
                )}
              <Flex className="mt-5 flex-wrap justify-end gap-2">
                {maker.canCheckOriginal &&
                  !(maker.saved.phase === 'REQUESTING' && !maker.saved.approvalId) && (
                    <Button
                      variant="outline"
                      disabled={
                        maker.busy || maker.lease.state !== 'held' || !maker.saved.checkerId
                      }
                      onClick={() => void maker.check()}
                    >
                      Check original request
                    </Button>
                  )}
                {maker.saved.phase === 'APPROVAL' &&
                  value?.candidate.canRequestResume &&
                  !value.candidate.successorApprovalRef && (
                    <Button
                      className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                      disabled={
                        maker.busy || maker.lease.state !== 'held' || savedPtvState !== 'ready'
                      }
                      onClick={() => {
                        if (savedPtvState === 'ready') void maker.resume();
                      }}
                    >
                      Request fresh approval
                    </Button>
                  )}
                {(maker.saved.phase === 'APPROVAL' ||
                  (maker.saved.phase === 'EXECUTING' &&
                    maker.saved.kind === 'contract-method' &&
                    !value?.operation &&
                    !value?.candidate.operationRef &&
                    value?.candidate.attemptId === maker.saved.executionAttemptId &&
                    value?.candidate.businessIdempotencyKey ===
                      maker.saved.executionBusinessKey)) &&
                  maker.own &&
                  value?.approval.state === 'APPROVED' &&
                  value.candidate.state === 'APPROVED' &&
                  !value.candidate.canRequestResume && (
                    <Button
                      className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                      disabled={
                        verificationBlocked ||
                        savedPtvState !== 'ready' ||
                        maker.busy ||
                        maker.lease.state !== 'held' ||
                        !value ||
                        value.approval.state !== 'APPROVED' ||
                        value.candidate.state !== 'APPROVED' ||
                        !value.stepUp ||
                        !value.reviewToken ||
                        !value.candidate.attemptId ||
                        !value.candidate.businessIdempotencyKey ||
                        value.candidate.approvalUsable === false ||
                        value.candidate.makerSessionMatches !== true ||
                        Date.parse(value.candidate.expiresAt) <= Date.now()
                      }
                      onClick={() => {
                        if (savedPtvState === 'ready') void maker.execute();
                      }}
                    >
                      {maker.saved.phase === 'EXECUTING'
                        ? 'Retry original registration'
                        : 'Authenticate and register'}
                    </Button>
                  )}
                {maker.saved.phase === 'COMPLETE' && maker.own && returnToEvent && !eventReturn && (
                  <Text className="self-center text-sm text-[var(--ui-muted)]">
                    Wait for the registered deployment readback before returning to the event draft.
                  </Text>
                )}
                {maker.saved.phase === 'COMPLETE' && maker.own && returnToEvent && (
                  <Button
                    className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                    disabled={maker.busy || maker.lease.state !== 'held' || !eventReturn}
                    onClick={() =>
                      void (async () => {
                        if (!eventReturn || !(await maker.archive())) return;
                        if (!clearDraft()) {
                          setFormError(
                            'The registration was retained, but its draft could not be cleared. Preserve it before continuing.',
                          );
                          return;
                        }
                        router.push(
                          `/events/author?${new URLSearchParams({ registeredAddress: eventReturn.contractAddress, registeredChain: eventReturn.chainId })}`,
                        );
                      })()
                    }
                  >
                    Retain and return to event draft
                  </Button>
                )}
                {maker.saved.phase === 'COMPLETE' &&
                  maker.own &&
                  returnToBinding &&
                  !bindingReturnId && (
                    <Text className="self-center text-sm text-[var(--ui-muted)]">
                      Wait for the{' '}
                      {kind === 'contract-abi' ? 'imported ABI' : 'registered contract'} readback
                      before returning to deployment registration.
                    </Text>
                  )}
                {maker.saved.phase === 'COMPLETE' && maker.own && returnToBinding && (
                  <Button
                    className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                    disabled={maker.busy || maker.lease.state !== 'held' || !bindingReturnId}
                    onClick={() =>
                      void (async () => {
                        if (!bindingReturnId || !(await maker.archive())) return;
                        if (!clearDraft()) {
                          setFormError(
                            'The import was retained, but its draft could not be cleared. Preserve it before continuing.',
                          );
                          return;
                        }
                        const query = new URLSearchParams({
                          [kind === 'contract-abi' ? 'suggestedAbi' : 'suggestedAsset']:
                            bindingReturnId.slice(-36),
                        });
                        if (bindingReturnsToEvent) query.set('returnTo', 'event-authoring');
                        router.push(`/contracts/register?${query}`);
                      })()
                    }
                  >
                    Retain and return to deployment
                  </Button>
                )}
                {maker.saved.phase === 'COMPLETE' &&
                  maker.own &&
                  !returnToEvent &&
                  !returnToBinding && (
                    <Button
                      className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
                      disabled={maker.busy || maker.lease.state !== 'held'}
                      onClick={() =>
                        void (async () => {
                          if (await maker.archive()) clearDraft();
                        })()
                      }
                    >
                      Retain and start another
                    </Button>
                  )}
              </Flex>
            </>
          )}
        </Box>
      ) : !maker.saved && maker.loaded && draft.loaded ? (
        <form className="mt-6" onSubmit={(event) => void submit(event)}>
          <Text className="text-sm text-[var(--ui-muted)]">
            Your draft is saved in this browser for the current workspace.
          </Text>
          {kind === 'contract-abi' && (
            <ContractAbiSource
              key={`abi-source-${draft.resetCount}`}
              values={values}
              disabled={disabled}
              onChange={(changes) => setValues((old) => ({ ...old, ...changes }))}
            />
          )}
          {kind === 'contract-method' && (
            <ContractMethodFields
              actor={actor}
              values={values}
              options={methodOptions}
              disabled={maker.busy || maker.lease.state !== 'held'}
              suggestedMethod={suggestedMethod}
              onChange={(changes) => setValues((old) => ({ ...old, ...changes }))}
            />
          )}
          {kind === 'contract-binding' && (
            <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
              <Box>
                <SearchCombobox
                  key={`asset-${draft.resetCount}`}
                  label="Logical contract"
                  placeholder="Search contract names"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  items={assetItems}
                  value={values.logicalContractId ?? ''}
                  loading={
                    options.assets.isFetching || options.assetInput.trim() !== options.assetSearch
                  }
                  onSearch={(text) => {
                    options.setAssetInput(text);
                    setValues((old) => ({ ...old, logicalContractId: '' }));
                  }}
                  onSelect={(id) => setValues((old) => ({ ...old, logicalContractId: id }))}
                />
                {options.assets.isError && (
                  <Text className="text-sm text-[var(--ui-warning)]">
                    Contract catalogue unavailable.
                  </Text>
                )}
                {suggestedAsset && registeredAsset.isError && (
                  <Text role="alert" className="mt-2 text-sm text-[var(--ui-warning)]">
                    The registered contract could not be confirmed in this workspace. Your
                    deployment draft has not changed.
                  </Text>
                )}
                <Flex className="mt-2 flex-wrap items-center justify-end gap-2">
                  {matchingAsset?.category === 'assets' &&
                    values.logicalContractId !== suggestedAsset && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={maker.busy || maker.lease.state !== 'held' || !!draft.error}
                        onClick={() => {
                          const item = matchingAsset;
                          if (
                            item?.category === 'assets' &&
                            maker.lease.isHeld() &&
                            maker.saved === null
                          )
                            setValues((old) => ({
                              ...old,
                              logicalContractId: item.record.logicalContractId,
                            }));
                        }}
                      >
                        Use registered contract
                      </Button>
                    )}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={
                      maker.busy || maker.lease.state !== 'held' || !!draft.error || maker.legacy
                    }
                    onClick={() => {
                      const query = new URLSearchParams({ returnTo: 'binding' });
                      if (returnToEvent) query.set('event', '1');
                      router.push(`/contracts/assets/create?${query}`);
                    }}
                  >
                    Register contract
                  </Button>
                </Flex>
              </Box>
              <Box>
                <SearchCombobox
                  key={`abi-${draft.resetCount}`}
                  label="Imported ABI"
                  placeholder="Search exact ABI digest"
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  items={abiItems}
                  value={values.abiArtifactId ?? ''}
                  loading={options.abis.isFetching || options.abiInput.trim() !== options.abiSearch}
                  onSearch={(text) => {
                    options.setAbiInput(text);
                    setValues((old) => ({ ...old, abiArtifactId: '', abiDigest: '' }));
                  }}
                  onSelect={(id) => {
                    const item =
                      options.abis.data?.items.find(
                        (entry) => entry.category === 'abis' && entry.record.abiArtifactId === id,
                      ) ?? options.selectedAbi;
                    setValues((old) => ({
                      ...old,
                      abiArtifactId: id,
                      abiDigest:
                        item?.category === 'abis' && item.record.abiArtifactId === id
                          ? item.record.abiDigest
                          : '',
                    }));
                  }}
                />
                {options.invalidAbi && (
                  <Text className="text-sm text-[var(--ui-muted)]">
                    Enter the complete SHA-256 digest to search.
                  </Text>
                )}
                {options.abis.isError && (
                  <Text className="text-sm text-[var(--ui-warning)]">
                    ABI catalogue unavailable.
                  </Text>
                )}
                {suggestedAbi && importedAbi.isError && (
                  <Text role="alert" className="mt-2 text-sm text-[var(--ui-warning)]">
                    The imported ABI could not be confirmed in this workspace. Your deployment draft
                    has not changed.
                  </Text>
                )}
                <Flex className="mt-2 flex-wrap items-center justify-end gap-2">
                  {matchingAbi?.category === 'abis' && values.abiArtifactId !== suggestedAbi && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={maker.busy || maker.lease.state !== 'held' || !!draft.error}
                      onClick={() => {
                        const item = matchingAbi;
                        if (
                          item?.category === 'abis' &&
                          maker.lease.isHeld() &&
                          maker.saved === null
                        )
                          setValues((old) => ({
                            ...old,
                            abiArtifactId: item.record.abiArtifactId,
                            abiDigest: item.record.abiDigest,
                          }));
                      }}
                    >
                      Use imported ABI
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={
                      maker.busy || maker.lease.state !== 'held' || !!draft.error || maker.legacy
                    }
                    onClick={() => {
                      const query = new URLSearchParams({ returnTo: 'binding' });
                      if (returnToEvent) query.set('event', '1');
                      router.push(`/contracts/abis/import?${query}`);
                    }}
                  >
                    Import ABI
                  </Button>
                </Flex>
              </Box>
            </div>
          )}
          <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
            {kind === 'contract-abi' && (
              <Box className="my-4 min-w-0">
                <FloatingChakraSelect
                  label="Source type"
                  placeholder="Select a source"
                  required
                  disabled={disabled}
                  value={values.source ?? ''}
                  options={abiProvenanceSources.map((source) => ({
                    value: source,
                    label: source.replaceAll('_', ' '),
                  }))}
                  onChange={(source) => setValues((old) => ({ ...old, source }))}
                />
              </Box>
            )}
            {fields
              .filter((field) => !field.multiline && !field.json)
              .map((field) => (
                <FloatingInput
                  key={field.name}
                  label={field.label}
                  required={!field.optional}
                  disabled={maker.busy || maker.lease.state !== 'held'}
                  value={values[field.name] ?? ''}
                  onChange={(event) =>
                    setValues((old) => ({ ...old, [field.name]: event.target.value }))
                  }
                />
              ))}
          </div>
          {fields
            .filter((field) => field.multiline || field.json)
            .map((field) => (
              <FloatingTextarea
                key={field.name}
                label={field.label}
                required={!field.optional}
                disabled={maker.busy || maker.lease.state !== 'held'}
                value={values[field.name] ?? ''}
                onChange={(event) =>
                  setValues((old) => ({ ...old, [field.name]: event.target.value }))
                }
              />
            ))}
          <FloatingTextarea
            label="Reason"
            required
            disabled={maker.busy || maker.lease.state !== 'held'}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
          {formError && (
            <Text role="alert" className="text-sm text-[var(--ui-error)]">
              {formError}
            </Text>
          )}
          {kind === 'contract-method' && disabled && !maker.busy && (
            <Text className="mb-3 text-sm text-[var(--ui-muted)]">
              {ptvDraftState === 'named-set'
                ? 'Remove the unavailable Named Set restriction before requesting a new review.'
                : ptvDraftState === 'invalid'
                  ? 'The saved private transaction settings could not be read. Preserve the draft.'
                  : 'Select a bound deployment, a verified ABI method, a runtime role and at least one environment before review.'}
            </Text>
          )}
          <Flex className="justify-end gap-2">
            {(reason || Object.values(values).some(Boolean)) && (
              <Button
                variant="outline"
                disabled={maker.busy || maker.lease.state !== 'held'}
                onClick={clearDraft}
              >
                Clear draft
              </Button>
            )}
            <Button
              type="submit"
              className="cursor-pointer bg-[var(--ui-button-bg)] text-white hover:bg-[var(--ui-button-hover)]"
              disabled={disabled}
            >
              Review exact request
            </Button>
          </Flex>
        </form>
      ) : null}
      <Text className="mt-5 text-sm text-[var(--ui-muted)]">
        Close older Workbench tabs for this registration before continuing; they do not share this
        screen’s coordination.
      </Text>
    </Box>
  );
}
