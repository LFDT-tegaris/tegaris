'use client';

import {
  Alert,
  Button,
  Checkbox,
  Collapsible,
  Flex,
  Menu,
  Portal,
  Skeleton,
  Text,
} from '@chakra-ui/react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import Link from 'next/link';
import { ChevronDown } from 'lucide-react';
import { useRouter, useSearchParams } from 'next/navigation';
import { Fragment, useEffect, useRef, useState, type ReactNode } from 'react';
import { z } from 'zod';
import { abiCandidate } from '../lib/contract-abi-candidate';
import { performGovernedMakerStepUp } from '../lib/governed-step-up';
import { verifyPlatformSession } from '../lib/verify-platform-session';
import {
  notifyPlatformCustodyChange,
  otherPlatformBootstrapOriginalPresent,
  platformCatalogueDecisionKey,
  platformCatalogueOriginalKey,
} from '../lib/platform-bootstrap-custody';
import { platformEnvelopeWorkPresent } from '../lib/platform-envelope-custody';
import { usePlatformCustodyBlocked } from '../lib/use-platform-custody-block';
import { usePlatformBootstrapMakerLease } from '../lib/use-workflow-lease';
import { entry, parameterType } from '../lib/workbench-shared/lib/abi-functions';
import { uuidV7 } from '../lib/event-simulation';
import { abiProvenanceSources } from '../../../services/control-api/src/configuration/contract-abi/provenance';
import { BackLink } from './back-link';
import { FloatingChakraSelect } from './chakra-select';
import { ContractAbiSource } from './contract-abi-source';
import { CopyValue } from './copy-value';
import { CursorPagination, DataTable } from './data-table';
import { DetailsSkeleton, SessionSkeleton } from './details-skeleton';
import { DetailTabs } from './detail-tabs';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { DetailRow } from './info';
import { ContractInputDetails } from './contract-input-details';
import { SearchCombobox } from './search-combobox';
import { PageActionItem, PageActionsMenu } from './page-actions';
import { actorKey, useSession } from './session';
import { StatusBadge } from './status-badge';
import { TableSkeleton } from './table-skeleton';
import { TableSearch } from './table-search';

const kinds = z.enum([
  'contracts',
  'abi-artifacts',
  'contract-versions',
  'contract-allocations',
  'contract-allocation-changes',
]);
type Kind = z.infer<typeof kinds>;
const paths = '/platform/contracts';
const api = '/api/v1/ui/platform-contracts';
const item = z.object({
  id: z.uuid(),
  label: z.string(),
  secondary: z.string(),
  revision: z.string(),
  summary: z.record(z.string(), z.unknown()),
});
const page = z.object({ items: z.array(item), nextAfterId: z.uuid().nullable() });
const settingsSchema = z.object({
  checkers: z.array(z.object({ principalId: z.uuid(), displayName: z.string() })),
  policy: z.object({
    revision: z.number(),
    mutations: z.array(z.object({ operation: z.string(), action: z.string() })),
  }),
});
const reviewSchema = z.object({
  kind: kinds,
  state: z.string(),
  maker: z.boolean(),
  checker: z.boolean(),
  candidateDigest: z.string(),
  operationRef: z.string().nullable(),
  assignment: z.record(z.string(), z.unknown()).optional(),
  assignmentStale: z.boolean().optional(),
  body: z.record(z.string(), z.unknown()),
  approval: z.object({
    state: z.string(),
    makerSubjectRef: z.string(),
    checkerSubjectRef: z.string(),
  }),
  step: z
    .object({
      actionIntentId: z.string(),
      actionIntentDigest: z.string(),
      resourceId: z.uuid(),
      resourceDigest: z.string(),
    })
    .nullable(),
});
const custodySchema = z.object({
  actor: z.string(),
  phase: z.enum(['proposing', 'ready', 'requesting']),
  original: z.string(),
  checker: z.uuidv7().optional(),
});
const retainedDecisionSchema = z.object({
  actor: z.string(),
  id: z.uuidv7(),
  digest: z.string(),
  state: z.string(),
});
function readCustody<T>(key: string, schema: z.ZodType<T>) {
  try {
    const saved = localStorage.getItem(key);
    return saved ? schema.parse(JSON.parse(saved)) : undefined;
  } catch {
    return undefined;
  }
}
function changeCustody(key: string, value?: object) {
  if (value) localStorage.setItem(key, JSON.stringify(value));
  else localStorage.removeItem(key);
  notifyPlatformCustodyChange();
}
function custodyBlocked(key: string) {
  return otherPlatformBootstrapOriginalPresent(key) || platformEnvelopeWorkPresent();
}
const selection = (items: string[] | undefined) =>
  items === undefined ? { mode: 'ALL_IN_VERSION' } : { mode: 'SELECTED', signatures: items };
async function get(query: Record<string, string>, signal: AbortSignal) {
  const response = await fetch(api + '?' + new URLSearchParams(query), {
    cache: 'no-store',
    signal,
  });
  if (!response.ok) throw Error('The catalogue owner could not provide this record.');
  return z.object({ data: z.unknown() }).parse(await response.json()).data;
}
async function post(command: object, onInvalidProposal?: () => void) {
  const response = await fetch(api, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(command),
    signal: AbortSignal.timeout(90000),
  });
  if (!response.ok) {
    if (onInvalidProposal && response.headers.get('X-OpenPC-Proposal-Dispatched') === 'false') {
      onInvalidProposal();
      throw Error('Check the fields and the current Platform policy, then try again.');
    }
    throw Error('The owner could not confirm the request.');
  }
  return response.json();
}
const useInScope = <T,>(
  scope: readonly (string | null | undefined)[],
  query: Record<string, string>,
  schema: z.ZodType<T>,
  enabled = true,
) =>
  useQuery({
    queryKey: ['platform-contracts', ...scope, query],
    enabled,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const result = schema.parse(await get(query, signal));
      await verifyPlatformSession(scope, signal);
      return result;
    },
  });
function message(text: string) {
  return (
    <Alert.Root status="info">
      <Alert.Indicator />
      <Alert.Title>{text}</Alert.Title>
    </Alert.Root>
  );
}

export function PlatformContracts() {
  const session = useSession();
  if (session.isLoading) return <SessionSkeleton />;
  const active = session.data;
  if (!active?.authenticated || active.contextMode !== 'PLATFORM')
    return message('Select a Platform workspace to manage contracts.');
  const scope = [
    active.sessionId,
    active.contextMode,
    active.principalId,
    active.participantId,
    active.privacyDomainId,
    active.contextEpoch,
  ];
  return <Workspace key={actorKey(active).join(':')} scope={scope} />;
}

function Workspace({ scope }: { scope: readonly (string | null | undefined)[] }) {
  const params = useSearchParams();
  const kind = kinds.catch('contracts').parse(params.get('kind'));
  const id = z.uuidv7().safeParse(params.get('id')).data;
  const review = z.uuidv7().safeParse(params.get('review')).data;
  const mode = params.get('mode');
  const origin = new URLSearchParams(params.get('from') ?? '');
  const originKind = origin.get('kind');
  const originId = z.uuidv7().safeParse(origin.get('id')).data;
  const originVersion = z.uuidv7().safeParse(origin.get('version')).data;
  const originTab = origin.get('tab');
  const originQuery = new URLSearchParams();
  if ((originKind === 'contracts' || originKind === 'contract-versions') && originId) {
    originQuery.set('kind', originKind);
    originQuery.set('id', originId);
    if (originVersion) originQuery.set('version', originVersion);
    if (
      originTab === 'abi' ||
      originTab === 'methods' ||
      originTab === 'events' ||
      originTab === 'participants'
    )
      originQuery.set('tab', originTab);
  }
  const assignmentBack = originQuery.size
    ? paths + '?' + originQuery
    : id
      ? paths + '?kind=contract-versions&id=' + id
      : paths;
  return (
    <>
      {(id || mode || review) && (
        <BackLink
          href={
            (mode === 'edit' || mode === 'revoke') && originQuery.size > 0
              ? assignmentBack
              : mode === 'edit' || mode === 'revoke'
                ? paths +
                  '?kind=contract-allocations&id=' +
                  id +
                  (params.get('from') ? '&from=' + encodeURIComponent(params.get('from')!) : '')
                : mode === 'assign' || (kind === 'contract-allocations' && originQuery.size > 0)
                  ? assignmentBack
                  : paths + '?kind=' + kind
          }
        >
          {(mode === 'edit' || mode === 'revoke') && originQuery.size > 0
            ? 'Contract details'
            : mode === 'edit' || mode === 'revoke'
              ? 'Assignment details'
              : mode === 'assign' || (kind === 'contract-allocations' && originQuery.size > 0)
                ? 'Contract details'
                : 'Contracts'}
        </BackLink>
      )}
      {review ? (
        <Review scope={scope} id={review} />
      ) : id && (mode === 'edit' || mode === 'revoke') && kind === 'contract-allocations' ? (
        <AllocationChange scope={scope} id={id} mode={mode} />
      ) : mode && (mode === 'create' || mode === 'assign') ? (
        <Maker
          key={kind + ':' + id}
          scope={scope}
          kind={mode === 'assign' ? 'contract-allocations' : kind}
          version={mode === 'assign' ? id : undefined}
        />
      ) : id && kind === 'contracts' ? (
        <ContractVersions scope={scope} id={id} />
      ) : id && kind === 'contract-versions' ? (
        <DeploymentDetail scope={scope} id={id} />
      ) : id ? (
        <RecordDetail scope={scope} id={id} kind={kind} />
      ) : (
        <Inventory key="contract-versions" scope={scope} kind="contract-versions" />
      )}
    </>
  );
}

function useCatalogueSearch(value: string) {
  const [search, setSearch] = useState(value);
  useEffect(() => {
    const timer = setTimeout(() => setSearch(value.trim()), 250);
    return () => clearTimeout(timer);
  }, [value]);
  return search;
}

function Inventory({ scope, kind }: { scope: readonly (string | null | undefined)[]; kind: Kind }) {
  const router = useRouter();
  const [q, setQ] = useState('');
  const search = useCatalogueSearch(q);
  const [trail, setTrail] = useState<string[]>([]);
  const [reviewId, setReviewId] = useState('');
  const query = useInScope(
    scope,
    { view: 'list', kind, q: search, ...(trail.at(-1) ? { afterId: trail.at(-1)! } : {}) },
    page,
  );
  return (
    <>
      <div className="page-head">
        <h1>Contracts</h1>
        <Button asChild unstyled className="primary">
          <Link href={paths + '?mode=create&kind=contracts'}>Register contract</Link>
        </Button>
      </div>

      <div className="mb-4 flex flex-wrap items-center gap-3">
        <TableSearch
          label="Search catalogue"
          placeholder="Search catalogue"
          value={q}
          onChange={(value) => {
            setQ(value);
            setTrail([]);
          }}
        />
        <CursorPagination
          canPrevious={trail.length > 0}
          canNext={!!query.data?.nextAfterId}
          busy={query.isFetching}
          onPrevious={() => setTrail((value) => value.slice(0, -1))}
          onNext={() => {
            if (query.data?.nextAfterId) setTrail((value) => [...value, query.data!.nextAfterId!]);
          }}
        />
      </div>
      <DataTable busy={query.isFetching}>
        <thead>
          <tr>
            <th>Name</th>
            <th>Revision</th>
            <th>Status</th>
          </tr>
        </thead>
        {query.isPending ? (
          <TableSkeleton columns={3} />
        ) : (
          <tbody>
            {query.data?.items.map((row) => (
              <tr key={row.id}>
                <td>
                  <Link href={paths + '?kind=' + kind + '&id=' + row.id}>{row.label}</Link>
                  <small>{row.secondary}</small>
                </td>
                <td>{row.revision}</td>
                <td>
                  <StatusBadge label={String(row.summary.state)} />
                </td>
              </tr>
            ))}
            {!query.data?.items.length && (
              <tr>
                <td colSpan={3}>
                  {query.isError ? (
                    <div className="flex items-center justify-between gap-3">
                      <span>Catalogue unavailable</span>
                      <Button size="sm" variant="outline" onClick={() => void query.refetch()}>
                        Try again
                      </Button>
                    </div>
                  ) : search ? (
                    'No matches'
                  ) : (
                    'No records yet'
                  )}
                </td>
              </tr>
            )}
          </tbody>
        )}
      </DataTable>
      <Collapsible.Root className="mt-5">
        <Collapsible.Trigger className="cursor-pointer text-sm text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
          Find an approval
        </Collapsible.Trigger>
        <Collapsible.Content>
          <form
            className="flex max-w-xl items-center gap-3 [&>div]:min-w-0 [&>div]:flex-1"
            onSubmit={(event) => {
              event.preventDefault();
              const parsed = z.uuidv7().safeParse(reviewId.trim());
              if (parsed.success) router.push(paths + '?review=' + parsed.data);
            }}
          >
            <FloatingInput
              label="Approval ID"
              value={reviewId}
              onChange={(event) => setReviewId(event.target.value)}
            />
            <Button
              type="submit"
              variant="outline"
              disabled={!z.uuidv7().safeParse(reviewId.trim()).success}
            >
              Open approval
            </Button>
          </form>
        </Collapsible.Content>
      </Collapsible.Root>
    </>
  );
}

const record = z.record(z.string(), z.unknown());

function DeploymentDetail({
  scope,
  id,
}: {
  scope: readonly (string | null | undefined)[];
  id: string;
}) {
  const anchor = useInScope(scope, { view: 'detail', kind: 'contract-versions', id }, record);
  if (!anchor.data)
    return anchor.isPending ? <SessionSkeleton /> : message('Deployment unavailable.');
  const identity = z
    .object({
      platform_contract_id: z.uuidv7(),
      binding: z.object({
        chainId: z.string(),
        networkId: z.string(),
        genesisDigest: z.string(),
        contractAddress: z.string(),
      }),
    })
    .safeParse(anchor.data);
  if (!identity.success) return message('Deployment identity unavailable.');
  return <ContractVersions scope={scope} id={identity.data.platform_contract_id} anchor={id} />;
}

function useContractVersions(
  scope: readonly (string | null | undefined)[],
  id: string,
  anchor?: string,
) {
  return useQuery({
    queryKey: ['platform-contract-versions', ...scope, id, anchor],
    enabled: !!id,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const found: { id: string; label: string; state: string; created: string }[] = [];
      const seen = new Set<string>();
      let afterId: string | undefined;
      do {
        const listing = page.parse(
          await get(
            {
              view: 'list',
              kind: 'contract-versions',
              platformContractId: id,
              ...(anchor ? { anchorVersionId: anchor } : {}),
              ...(afterId ? { afterId } : {}),
            },
            signal,
          ),
        );
        for (const entry of listing.items) {
          const summary = z
            .object({
              state: z.string(),
              version: z.string(),
              createdAt: z.iso.datetime({ offset: true }),
            })
            .parse(entry.summary);
          found.push({
            id: entry.id,
            label: summary.version,
            state: summary.state,
            created: summary.createdAt,
          });
        }
        afterId = listing.nextAfterId ?? undefined;
        if (afterId && seen.has(afterId)) throw Error('Version listing repeated a cursor.');
        if (afterId) seen.add(afterId);
      } while (afterId);
      await verifyPlatformSession(scope, signal);
      return found.sort(
        (left, right) =>
          right.created.localeCompare(left.created) || right.id.localeCompare(left.id),
      );
    },
  });
}

function ContractVersions({
  scope,
  id,
  anchor,
}: {
  scope: readonly (string | null | undefined)[];
  id: string;
  anchor?: string;
}) {
  const router = useRouter();
  const routeParams = useSearchParams();
  const selected = z.uuidv7().safeParse(routeParams.get('version')).data;
  const contract = useInScope(scope, { view: 'detail', kind: 'contracts', id }, record);
  const versions = useContractVersions(scope, id, anchor);
  const current = selected ?? versions.data?.[0]?.id;
  const origin = new URLSearchParams();
  for (const key of ['kind', 'id', 'version', 'tab']) {
    const value = routeParams.get(key);
    if (value) origin.set(key, value);
  }
  if (!contract.data)
    return contract.isPending ? (
      <DetailsSkeleton labels={['Identifier', 'Status']} title="" />
    ) : (
      message('Contract unavailable.')
    );
  return (
    <>
      <div className="page-head">
        <h1>{String(contract.data.display_name)}</h1>
        <div className="flex items-center gap-2">
          {versions.data?.length === 0 ? (
            <Button asChild unstyled className="primary">
              <Link href={paths + '?kind=contract-versions&mode=create&contract=' + id}>
                Register version
              </Link>
            </Button>
          ) : versions.data?.[0] ? (
            <Button asChild unstyled className="primary">
              <Link
                href={
                  paths +
                  '?kind=contract-versions&id=' +
                  versions.data[0].id +
                  '&mode=assign&contract=' +
                  id +
                  '&from=' +
                  encodeURIComponent(origin.toString())
                }
              >
                Assign to Participant
              </Link>
            </Button>
          ) : null}
          <PageActionsMenu>
            {versions.data?.length !== 0 && (
              <PageActionItem value="register-version">
                <Link href={paths + '?kind=contract-versions&mode=create&contract=' + id}>
                  Register version
                </Link>
              </PageActionItem>
            )}
            <PageActionItem value="import-abi">
              <Link href={paths + '?kind=abi-artifacts&mode=create&contract=' + id}>
                Import ABI
              </Link>
            </PageActionItem>
          </PageActionsMenu>
        </div>
      </div>

      {versions.isPending && <SessionSkeleton />}
      {versions.isError && (
        <div className="state">
          <h2>Versions unavailable</h2>
          <Button onClick={() => void versions.refetch()}>Try again</Button>
        </div>
      )}
      {versions.data?.length === 0 && <p>No versions registered.</p>}
      {current && versions.data?.some((version) => version.id === current) && (
        <RecordDetail
          scope={scope}
          kind="contract-versions"
          id={current}
          contractId={id}
          contractVersions={versions.data}
          versionControl={
            <Menu.Root positioning={{ placement: 'bottom-end' }}>
              <Menu.Trigger asChild>
                <Button variant="outline" size="sm" aria-label="Select ABI version">
                  {versions.data.find((version) => version.id === current)?.label ?? 'Version'}
                  <span aria-hidden="true">⌄</span>
                </Button>
              </Menu.Trigger>
              <Portal>
                <Menu.Positioner>
                  <Menu.Content className="z-[1000] max-h-[300px] overflow-auto rounded-md border border-[var(--ui-border)] bg-[var(--ui-surface)] p-1.5 shadow-lg">
                    {versions.data.map((version) => (
                      <Menu.Item
                        key={version.id}
                        value={version.id}
                        className="cursor-pointer rounded px-3 py-2 text-sm text-[var(--ui-text)] data-[highlighted]:bg-[var(--ui-subtle)]"
                        onClick={() => {
                          const query = new URLSearchParams(routeParams.toString());
                          query.set('version', version.id);
                          query.set('tab', 'abi');
                          router.push(paths + '?' + query);
                        }}
                      >
                        {version.label} · {version.state}
                        {version.id === current ? ' · Current' : ''}
                      </Menu.Item>
                    ))}
                  </Menu.Content>
                </Menu.Positioner>
              </Portal>
            </Menu.Root>
          }
        />
      )}
      {selected &&
        versions.data &&
        !versions.data.some((version) => version.id === selected) &&
        message('This version is unavailable for the selected contract.')}
    </>
  );
}

function useVersionAbi(
  scope: readonly (string | null | undefined)[],
  version?: Record<string, unknown>,
) {
  const id = z.uuid().safeParse(version?.platform_abi_artifact_id).data;
  return useInScope(scope, { view: 'detail', kind: 'abi-artifacts', id: id ?? '' }, record, !!id);
}
function RecordDetail({
  scope,
  id,
  kind,
  contractId,
  contractVersions,
  versionControl,
}: {
  scope: readonly (string | null | undefined)[];
  id: string;
  kind: Kind;
  contractId?: string;
  contractVersions?: { id: string; label: string; state: string; created: string }[];
  versionControl?: ReactNode;
}) {
  const query = useInScope(scope, { view: 'detail', id, kind }, record);
  const abi = useVersionAbi(scope, kind === 'contract-versions' ? query.data : undefined);
  const allocationVersionId = z
    .uuidv7()
    .safeParse(
      kind === 'contract-allocations' ? query.data?.platform_contract_version_id : undefined,
    ).data;
  const allocationVersion = useInScope(
    scope,
    { view: 'detail', kind: 'contract-versions', id: allocationVersionId ?? '' },
    record,
    !!allocationVersionId,
  );
  const params = useSearchParams();
  const tabParam = params.get('tab');
  const currentParams = new URLSearchParams(params.toString());
  currentParams.delete('tab');
  const tab =
    tabParam === 'events' || tabParam === 'methods' || (tabParam === 'participants' && contractId)
      ? tabParam
      : 'abi';
  const [expanded, setExpanded] = useState<string | null>(null);
  if (!query.data)
    return query.isPending ? (
      <DetailsSkeleton labels={['Identifier', 'Status']} title="" />
    ) : (
      message('Record unavailable.')
    );
  const row = query.data;
  const ceilingAddition =
    kind === 'contract-allocations' && row.state === 'ACTIVE'
      ? z
          .object({
            platform_context_id: z.uuidv7(),
            recipient_participant_id: z.uuidv7(),
            recipient_privacy_domain_id: z.uuidv7(),
            revision: z.string(),
            projection: z.object({ runtimeBindingId: z.uuidv7() }),
          })
          .safeParse(row).data
      : undefined;
  const definitions = z
    .array(entry)
    .catch([])
    .parse(kind === 'abi-artifacts' ? row.canonical_abi : abi.data?.canonical_abi);
  const recipient = z
    .object({
      participantId: z.uuid(),
      privacyDomainId: z.uuid(),
      participantName: z.string().nullish(),
      privacyDomainName: z.string().nullish(),
    })
    .safeParse(row.recipient).data;
  const version = z
    .object({ networkId: z.string(), contractAddress: z.string(), chainId: z.string() })
    .safeParse(row.binding).data;
  const base = paths + '?' + currentParams;
  return (
    <>
      <div className={contractId ? 'mb-5 flex items-center justify-end' : 'page-head'}>
        {!contractId && (
          <h1>
            {String(
              row.display_name ??
                row.version_label ??
                (kind === 'abi-artifacts' ? 'ABI details' : 'Participant assignment'),
            )}
          </h1>
        )}
        {!contractId && kind === 'contract-versions' && row.state === 'ACTIVE' && (
          <Button asChild unstyled className="primary">
            <Link
              href={
                paths +
                '?kind=contract-versions&id=' +
                id +
                '&mode=assign' +
                (contractId ? '&contract=' + contractId : '')
              }
            >
              Assign to Participant
            </Link>
          </Button>
        )}
        {kind === 'contract-allocations' && (row.state === 'ACTIVE' || row.state === 'REVOKED') && (
          <div className="flex items-center gap-2">
            <Button asChild unstyled className="primary">
              <Link
                href={
                  paths +
                  '?kind=contract-allocations&id=' +
                  id +
                  '&mode=edit' +
                  (params.get('from') ? '&from=' + encodeURIComponent(params.get('from')!) : '')
                }
              >
                {row.state === 'REVOKED' ? 'Restore assignment' : 'Edit access'}
              </Link>
            </Button>
            {ceilingAddition && (
              <Button asChild unstyled className="primary">
                <Link
                  href={
                    `/platform/participants/${ceilingAddition.recipient_participant_id}/ceiling?` +
                    new URLSearchParams({
                      allocation: id,
                      revision: ceilingAddition.revision,
                      platform: ceilingAddition.platform_context_id,
                      privacy: ceilingAddition.recipient_privacy_domain_id,
                      binding: `urn:openpc:resource:${ceilingAddition.projection.runtimeBindingId}`,
                    })
                  }
                >
                  Add to runtime scope
                </Link>
              </Button>
            )}
            {row.state === 'ACTIVE' && (
              <PageActionsMenu>
                <PageActionItem value="remove">
                  <Link
                    href={
                      paths +
                      '?kind=contract-allocations&id=' +
                      id +
                      '&mode=revoke' +
                      (params.get('from') ? '&from=' + encodeURIComponent(params.get('from')!) : '')
                    }
                  >
                    Remove assignment
                  </Link>
                </PageActionItem>
              </PageActionsMenu>
            )}
          </div>
        )}
      </div>
      <dl className="mb-5">
        {!contractId && (
          <DetailRow
            label="Identifier"
            help="The reference the Platform catalogue uses for this record."
          >
            <CopyValue label="Identifier" value={id} />
          </DetailRow>
        )}
        {version && (
          <>
            <DetailRow
              label="Contract address"
              help="The on-chain address recorded for this version."
            >
              <CopyValue label="Contract address" value={version.contractAddress} />
            </DetailRow>
            <DetailRow
              label="Network"
              help="The network identifier and chain ID recorded for this version."
            >
              {version.networkId}
            </DetailRow>
            <DetailRow label="Chain ID" help="The chain identifier recorded for this deployment.">
              {version.chainId}
            </DetailRow>
          </>
        )}
        {typeof row.state === 'string' && (
          <DetailRow label="Status" help="The current catalogue state of this record.">
            <StatusBadge label={row.state} />
          </DetailRow>
        )}
      </dl>
      {contractId && (
        <Collapsible.Root className="mb-4">
          <Collapsible.Trigger className="cursor-pointer text-sm text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
            View details
          </Collapsible.Trigger>
          <Collapsible.Content>
            <dl>
              <DetailRow
                label="Contract ID"
                help="The Platform catalogue identifier of this contract."
              >
                <CopyValue label="Contract ID" value={contractId} />
              </DetailRow>
              <DetailRow
                label="Version ID"
                help="The Platform catalogue identifier of this version."
              >
                <CopyValue label="Version ID" value={id} />
              </DetailRow>
            </dl>
          </Collapsible.Content>
        </Collapsible.Root>
      )}
      {(kind === 'contract-versions' || kind === 'abi-artifacts') && (
        <>
          <DetailTabs
            label="ABI entries"
            items={['abi', 'methods', 'events', ...(contractId ? ['participants'] : [])].map(
              (value) => ({
                href: base + '&tab=' + value,
                label:
                  value === 'abi'
                    ? 'ABI'
                    : value === 'methods'
                      ? 'Methods'
                      : value === 'events'
                        ? 'Events'
                        : 'Participants',
                selected: value === tab,
              }),
            )}
          />
          {tab === 'participants' && contractVersions ? (
            <ContractParticipants
              key={contractId}
              scope={scope}
              contractId={contractId!}
              versions={contractVersions}
            />
          ) : tab === 'abi' ? (
            abi.isError ? (
              message('ABI unavailable.')
            ) : abi.isPending && kind === 'contract-versions' ? (
              <SessionSkeleton />
            ) : (
              <>
                <div className="mb-2 flex items-center justify-end">{versionControl}</div>
                <dl>
                  <DetailRow
                    label="ABI digest"
                    help="The digest of the canonical ABI associated with this version."
                  >
                    <CopyValue
                      label="ABI digest"
                      value={String((kind === 'abi-artifacts' ? row : abi.data)?.abi_digest ?? '')}
                    />
                  </DetailRow>
                </dl>
                <pre
                  tabIndex={0}
                  aria-label="Canonical ABI"
                  className="max-h-[480px] overflow-auto rounded bg-[var(--ui-subtle)] p-4 text-xs"
                >
                  {JSON.stringify(
                    (kind === 'abi-artifacts' ? row : abi.data)?.canonical_abi,
                    null,
                    2,
                  )}
                </pre>
              </>
            )
          ) : abi.isError ? (
            message('ABI unavailable.')
          ) : (
            <DataTable busy={abi.isFetching}>
              <thead>
                <tr>
                  <th>{tab === 'methods' ? 'Method signature' : 'Event signature'}</th>
                  <th>{tab === 'methods' ? 'Mutability' : 'Indexed inputs'}</th>
                  {tab === 'events' && <th>Support</th>}
                </tr>
              </thead>
              {abi.isPending && kind === 'contract-versions' ? (
                <TableSkeleton columns={2} />
              ) : (
                <tbody>
                  {definitions
                    .filter((item) => item.type === (tab === 'methods' ? 'function' : 'event'))
                    .map((item) => {
                      const inputs = item.inputs ?? [];
                      const signature = `${item.name}(${inputs.map(parameterType).join(',')})`;
                      let topic = item.anonymous ? 0 : 1;
                      return (
                        <Fragment key={signature}>
                          <tr>
                            <td>
                              <Button
                                unstyled
                                type="button"
                                className="inline-flex cursor-pointer items-center gap-[8px] border-0 bg-transparent p-0 text-left font-semibold [overflow-wrap:anywhere] text-[var(--blue)] [&>svg]:shrink-0 [&>svg]:-rotate-90 [&>svg]:transition-transform [&>svg.turned]:rotate-0"
                                aria-expanded={expanded === signature}
                                onClick={() =>
                                  setExpanded(expanded === signature ? null : signature)
                                }
                              >
                                <ChevronDown
                                  size={16}
                                  aria-hidden="true"
                                  className={expanded === signature ? 'turned' : ''}
                                />
                                <span>{signature}</span>
                              </Button>
                            </td>
                            <td>
                              {tab === 'methods'
                                ? item.stateMutability
                                : `${inputs.filter((input) => input.indexed).length} of ${inputs.length}`}
                            </td>
                            {tab === 'events' && (
                              <td>
                                {(() => {
                                  const descriptors = z
                                    .array(
                                      z.object({
                                        signature: z.string(),
                                        unsupportedReason: z.string().nullable(),
                                      }),
                                    )
                                    .safeParse(
                                      (kind === 'abi-artifacts' ? row : abi.data)
                                        ?.event_descriptors,
                                    );
                                  const descriptor = descriptors.success
                                    ? descriptors.data.find(
                                        (entry) => entry.signature === signature,
                                      )
                                    : undefined;
                                  return descriptor ? (
                                    <>
                                      <StatusBadge
                                        label={
                                          descriptor.unsupportedReason ? 'Unsupported' : 'Supported'
                                        }
                                      />
                                      {descriptor.unsupportedReason && (
                                        <small>
                                          {descriptor.unsupportedReason
                                            .replaceAll('_', ' ')
                                            .toLowerCase()}
                                        </small>
                                      )}
                                    </>
                                  ) : (
                                    'Unavailable'
                                  );
                                })()}
                              </td>
                            )}
                          </tr>
                          {expanded === signature && (
                            <tr className="[&>td]:bg-[var(--ui-subtle)] [&>td]:px-[30px] [&>td]:py-[18px]">
                              <td colSpan={tab === 'events' ? 3 : 2}>
                                <ContractInputDetails
                                  event={tab === 'events'}
                                  inputs={inputs.map((input) => {
                                    const position = input.indexed ? topic++ : null;
                                    return {
                                      name: input.name,
                                      type: parameterType(input),
                                      indexed: input.indexed,
                                      topicIndex: position,
                                      hashed:
                                        !!input.indexed &&
                                        (input.type === 'string' ||
                                          input.type === 'bytes' ||
                                          input.type.includes('[') ||
                                          input.type.startsWith('tuple')),
                                    };
                                  })}
                                />
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                </tbody>
              )}
            </DataTable>
          )}
        </>
      )}
      {kind === 'contract-allocations' && (
        <dl>
          {recipient && (
            <>
              <DetailRow
                label="Participant"
                help="The Participant that receives the selected methods and events."
              >
                {recipient.participantName ?? recipient.participantId}
              </DetailRow>
              <DetailRow
                label="Privacy domain"
                help="The recipient scope in which the allocation applies."
              >
                {recipient.privacyDomainName ?? recipient.privacyDomainId}
              </DetailRow>
            </>
          )}
          <DetailRow label="Version" help="The contract version attached to this assignment.">
            {allocationVersion.isPending ? (
              <Skeleton className="inline-block h-4 w-24" />
            ) : allocationVersion.isError ? (
              'Unavailable'
            ) : (
              String(allocationVersion.data?.version_label ?? 'Unavailable')
            )}
          </DetailRow>
          <DetailRow
            label="Assigned methods"
            help="The method signatures this allocation makes available in the recipient scope."
          >
            {z.array(z.string()).catch([]).parse(row.method_signatures).join(', ') || 'None'}
          </DetailRow>
          <DetailRow
            label="Assigned events"
            help="The event signatures this allocation makes available in the recipient scope."
          >
            {z.array(z.string()).catch([]).parse(row.event_signatures).join(', ') || 'None'}
          </DetailRow>
        </dl>
      )}
    </>
  );
}

function ContractParticipants({
  scope,
  contractId,
  versions,
}: {
  scope: readonly (string | null | undefined)[];
  contractId: string;
  versions: { id: string; label: string; state: string }[];
}) {
  const routeParams = useSearchParams();
  const [expanded, setExpanded] = useState<string | null>(null);
  const [trail, setTrail] = useState<string[]>([]);
  const afterId = trail.at(-1);
  const versionKey = JSON.stringify(versions.map(({ id, label, state }) => [id, label, state]));
  const query = useQuery({
    queryKey: ['platform-contract-participants', ...scope, contractId, versionKey, afterId],
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const results: {
        id: string;
        version: string;
        versionState: string;
        state: string;
        participant: string;
        privacy: string;
        versionId: string;
        revision: string;
      }[] = [];
      const listing = page.parse(
        await get(
          {
            view: 'list',
            kind: 'contract-allocations',
            platformContractId: contractId,
            ...(afterId ? { afterId } : {}),
          },
          signal,
        ),
      );
      if (
        listing.nextAfterId &&
        (listing.nextAfterId === afterId || trail.includes(listing.nextAfterId))
      )
        throw Error('Allocation listing repeated a cursor.');
      for (const item of listing.items) {
        const summary = z
          .object({
            versionId: z.uuid(),
            state: z.string(),
            recipientId: z.uuid(),
            recipientName: z.string().nullish(),
            privacyDomainId: z.uuid(),
            privacyDomainName: z.string().nullish(),
          })
          .parse(item.summary);
        const version = versions.find((value) => value.id === summary.versionId);
        if (version)
          results.push({
            id: item.id,
            revision: item.revision,
            versionId: summary.versionId,
            version: version.label,
            versionState: version.state,
            state: summary.state,
            participant: summary.recipientName ?? summary.recipientId,
            privacy: summary.privacyDomainName ?? summary.privacyDomainId,
          });
      }
      await verifyPlatformSession(scope, signal);
      return { items: results, nextAfterId: listing.nextAfterId };
    },
  });
  return (
    <>
      {(trail.length > 0 || query.data?.nextAfterId) && (
        <Flex className="mb-3">
          <CursorPagination
            canPrevious={trail.length > 0}
            canNext={!!query.data?.nextAfterId}
            busy={query.isFetching}
            onPrevious={() => {
              setExpanded(null);
              setTrail((value) => value.slice(0, -1));
            }}
            onNext={() => {
              if (!query.data?.nextAfterId) return;
              setExpanded(null);
              setTrail((value) => [...value, query.data!.nextAfterId!]);
            }}
          />
        </Flex>
      )}
      {query.isError ? (
        <div className="state">
          <h2>Participants unavailable</h2>
          <Button onClick={() => void query.refetch()}>Try again</Button>
        </div>
      ) : (
        <DataTable busy={query.isFetching}>
          <thead>
            <tr>
              <th>Participant</th>
              <th>Privacy domain</th>
              <th>Version</th>
              <th>Assignment status</th>
              <th>
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          {query.isPending ? (
            <TableSkeleton columns={5} />
          ) : (
            <tbody>
              {query.data.items.map((row) => (
                <Fragment key={row.id}>
                  <tr>
                    <td>
                      <Button
                        unstyled
                        type="button"
                        aria-expanded={expanded === row.id}
                        aria-controls={'assignment-access-' + row.id}
                        onClick={() => setExpanded(expanded === row.id ? null : row.id)}
                        className="inline-flex cursor-pointer items-center gap-2 text-left font-semibold text-[var(--blue)]"
                      >
                        <ChevronDown
                          size={16}
                          aria-hidden="true"
                          className={expanded === row.id ? '' : '-rotate-90'}
                        />
                        {row.participant}
                      </Button>
                    </td>
                    <td>{row.privacy}</td>
                    <td>
                      {row.version}
                      {row.versionState !== 'ACTIVE' && (
                        <span className="ml-2">
                          <StatusBadge label={row.versionState} />
                        </span>
                      )}
                    </td>
                    <td>
                      <StatusBadge label={row.state} />
                    </td>
                    <td className="text-right">
                      {(row.state === 'ACTIVE' || row.state === 'REVOKED') && (
                        <PageActionsMenu>
                          <PageActionItem value="edit">
                            <Link
                              href={
                                paths +
                                '?kind=contract-allocations&id=' +
                                row.id +
                                '&mode=edit&from=' +
                                encodeURIComponent(routeParams.toString())
                              }
                            >
                              {row.state === 'REVOKED' ? 'Restore assignment' : 'Edit access'}
                            </Link>
                          </PageActionItem>
                          {row.state === 'ACTIVE' && (
                            <PageActionItem value="remove">
                              <Link
                                href={
                                  paths +
                                  '?kind=contract-allocations&id=' +
                                  row.id +
                                  '&mode=revoke&from=' +
                                  encodeURIComponent(routeParams.toString())
                                }
                              >
                                Remove assignment
                              </Link>
                            </PageActionItem>
                          )}
                        </PageActionsMenu>
                      )}
                    </td>
                  </tr>
                  {expanded === row.id && (
                    <tr id={'assignment-access-' + row.id}>
                      <td colSpan={5} className="bg-[var(--ui-subtle)]">
                        <AllocationAccessDetails
                          scope={scope}
                          id={row.id}
                          versionId={row.versionId}
                          revision={row.revision}
                          onRefresh={() => void query.refetch()}
                        />
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
              {!query.data.items.length && (
                <tr>
                  <td colSpan={5}>
                    {trail.length || query.data.nextAfterId
                      ? 'No Participant assignments on this page.'
                      : 'No Participant assignments for this contract.'}
                  </td>
                </tr>
              )}
            </tbody>
          )}
        </DataTable>
      )}
    </>
  );
}

function AllocationAccessDetails({
  scope,
  id,
  versionId,
  revision,
  onRefresh,
}: {
  scope: readonly (string | null | undefined)[];
  id: string;
  versionId: string;
  revision: string;
  onRefresh: () => void;
}) {
  const detail = useInScope(
    scope,
    { view: 'detail', kind: 'contract-allocations', id },
    z.object({
      platform_contract_version_id: z.uuid(),
      revision: z.string(),
      method_signatures: z.array(z.string()),
      event_signatures: z.array(z.string()),
    }),
  );
  if (detail.isPending) return <Text>Loading assigned access…</Text>;
  if (detail.isError)
    return <Button onClick={() => void detail.refetch()}>Retry assigned access</Button>;
  if (detail.data.revision !== revision || detail.data.platform_contract_version_id !== versionId)
    return (
      <div>
        <Text>Assignment changed. Refresh the list to view its current access.</Text>
        <Button
          onClick={() => {
            onRefresh();
            void detail.refetch();
          }}
        >
          Refresh assignments
        </Button>
      </div>
    );
  return (
    <div className="grid gap-4 md:grid-cols-2">
      {(
        [
          ['Methods', detail.data.method_signatures],
          ['Events', detail.data.event_signatures],
        ] as const
      ).map(([label, signatures]) => (
        <section
          key={label}
          aria-label={label}
          className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)]"
        >
          <h3 className="border-b border-[var(--ui-border)] px-4 py-3 font-semibold">{label}</h3>
          {signatures.length ? (
            <ul className="divide-y divide-[var(--ui-border)]">
              {signatures.map((signature) => (
                <li key={signature} className="break-all px-4 py-2">
                  {signature}
                </li>
              ))}
            </ul>
          ) : (
            <p className="px-4 py-3 text-sm text-[var(--ui-muted)]">
              No {label.toLowerCase()} assigned.
            </p>
          )}
        </section>
      ))}
    </div>
  );
}

function SignaturePicker({
  label,
  entries,
  value,
  onChange,
  disabled,
}: {
  label: string;
  entries: z.infer<typeof entry>[];
  value?: string[];
  onChange(value?: string[]): void;
  disabled: boolean;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const signatures = entries.map(
    (item) => `${item.name}(${(item.inputs ?? []).map(parameterType).join(',')})`,
  );
  const selected = value ?? signatures;
  const allChecked = signatures.length > 0 && selected.length === signatures.length;
  return (
    <section
      aria-label={label}
      className="rounded-lg border border-[var(--ui-border)] bg-[var(--ui-surface)]"
    >
      <div className="flex items-center justify-between gap-4 px-4 py-3">
        <h2 className="font-semibold">{label}</h2>
        <Checkbox.Root
          checked={allChecked ? true : selected.length ? 'indeterminate' : false}
          disabled={disabled || !signatures.length}
          onCheckedChange={({ checked }) => onChange(checked === true ? undefined : [])}
        >
          <Checkbox.HiddenInput />
          <Checkbox.Control>
            <Checkbox.Indicator />
          </Checkbox.Control>
          <Checkbox.Label>Select all</Checkbox.Label>
        </Checkbox.Root>
      </div>
      {entries.length === 0 ? (
        <p className="px-4 pb-4 text-sm text-[var(--ui-muted)]">
          No {label.toLowerCase()} in this version.
        </p>
      ) : (
        <DataTable>
          <thead>
            <tr>
              <th scope="col">Select</th>
              <th scope="col">Signature</th>
              <th scope="col">{label === 'Methods' ? 'Mutability' : 'Indexed inputs'}</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((item, index) => {
              const signature = signatures[index]!;
              const inputs = item.inputs ?? [];
              let topic = item.anonymous ? 0 : 1;
              return (
                <Fragment key={signature}>
                  <tr>
                    <td>
                      <Checkbox.Root
                        checked={selected.includes(signature)}
                        disabled={disabled}
                        onCheckedChange={({ checked }) => {
                          const next =
                            checked === true
                              ? [...selected, signature]
                              : selected.filter((item) => item !== signature);
                          onChange(next.length === signatures.length ? undefined : next);
                        }}
                      >
                        <Checkbox.HiddenInput aria-label={`Select ${signature}`} />
                        <Checkbox.Control>
                          <Checkbox.Indicator />
                        </Checkbox.Control>
                      </Checkbox.Root>
                    </td>
                    <td>
                      <Button
                        unstyled
                        type="button"
                        className="inline-flex cursor-pointer items-center gap-2 text-left font-semibold [overflow-wrap:anywhere] text-[var(--blue)]"
                        aria-expanded={expanded === signature}
                        onClick={() => setExpanded(expanded === signature ? null : signature)}
                      >
                        <ChevronDown
                          size={16}
                          aria-hidden="true"
                          className={expanded === signature ? '' : '-rotate-90'}
                        />
                        {signature}
                      </Button>
                    </td>
                    <td>
                      {label === 'Methods'
                        ? item.stateMutability
                        : `${inputs.filter((input) => input.indexed).length} of ${inputs.length}`}
                    </td>
                  </tr>
                  {expanded === signature && (
                    <tr className="[&>td]:bg-[var(--ui-subtle)] [&>td]:px-[30px] [&>td]:py-[18px]">
                      <td colSpan={3}>
                        <ContractInputDetails
                          event={label === 'Events'}
                          inputs={inputs.map((input) => ({
                            name: input.name,
                            type: parameterType(input),
                            indexed: input.indexed,
                            topicIndex: input.indexed ? topic++ : null,
                            hashed:
                              !!input.indexed &&
                              (input.type === 'string' ||
                                input.type === 'bytes' ||
                                input.type.includes('[') ||
                                input.type.startsWith('tuple')),
                          }))}
                        />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </DataTable>
      )}
    </section>
  );
}

const allocationChangeView = z.object({
  platform_contract_version_id: z.uuidv7(),
  revision: z.string(),
  state: z.string(),
  method_signatures: z.array(z.string()),
  event_signatures: z.array(z.string()),
  recipient: z.object({
    participantId: z.uuid(),
    privacyDomainId: z.uuid(),
    participantName: z.string().nullish(),
    privacyDomainName: z.string().nullish(),
  }),
});
type AllocationChangeView = z.infer<typeof allocationChangeView>;
function AllocationChange({
  scope,
  id,
  mode,
}: {
  scope: readonly (string | null | undefined)[];
  id: string;
  mode: 'edit' | 'revoke';
}) {
  const query = useInScope(
    scope,
    { view: 'detail', kind: 'contract-allocations', id },
    allocationChangeView,
  );
  if (query.isPending) return <SessionSkeleton />;
  if (query.isError || !query.data) return message('Assignment unavailable.');
  return (
    <Maker
      key={id + mode}
      scope={scope}
      kind="contract-allocation-changes"
      version={query.data.platform_contract_version_id}
      change={{ id, mode, allocation: query.data }}
    />
  );
}

function Maker({
  scope,
  kind,
  version,
  change,
}: {
  scope: readonly (string | null | undefined)[];
  kind: Kind;
  version?: string;
  change?: { id: string; mode: 'edit' | 'revoke'; allocation: AllocationChangeView };
}) {
  const router = useRouter();
  const lease = usePlatformBootstrapMakerLease();
  const initialContract = z.uuidv7().safeParse(useSearchParams().get('contract')).data;
  const [fields, setFields] = useState<Record<string, string>>(
    initialContract ? { logicalContractId: 'urn:openpc:resource:' + initialContract } : {},
  );
  const [selectedVersion, setSelectedVersion] = useState(version ?? '');
  const [methods, setMethods] = useState<string[] | undefined>(
    change?.allocation.method_signatures,
  );
  const [events, setEvents] = useState<string[] | undefined>(change?.allocation.event_signatures);
  const [checker, setChecker] = useState('');
  const [pending, setPending] = useState(false);
  const [original, setOriginal] = useState('');
  const [savedRequest, setSavedRequest] = useState<{ original: string; checker: string }>();
  const running = useRef(false);
  const [error, setError] = useState('');
  const storageKey = platformCatalogueOriginalKey;
  const custodyActor = JSON.stringify(scope);
  const blocked = usePlatformCustodyBlocked(storageKey);
  useEffect(() => {
    if (!localStorage.getItem(storageKey)) return;
    const saved = readCustody(storageKey, custodySchema);
    if (saved?.actor !== custodyActor || saved.phase === 'proposing') {
      setError('A previous proposal needs owner verification before another can start.');
    } else if (saved.phase === 'ready') {
      setOriginal(saved.original);
    } else if (saved.checker) {
      setSavedRequest({ original: saved.original, checker: saved.checker });
    }
  }, [custodyActor, storageKey]);
  const settings = useInScope(scope, { view: 'settings' }, settingsSchema);
  const initialVersion = useInScope(
    scope,
    { view: 'detail', kind: 'contract-versions', id: version ?? '' },
    record,
    !!version,
  );
  const versionIdentity = z
    .object({
      platform_contract_id: z.uuidv7(),
      binding: z.object({
        chainId: z.string(),
        networkId: z.string(),
        genesisDigest: z.string(),
        contractAddress: z.string(),
      }),
    })
    .safeParse(initialVersion.data);
  const availableVersions = useContractVersions(
    scope,
    versionIdentity.success ? versionIdentity.data.platform_contract_id : '',
    versionIdentity.success ? version : undefined,
  );
  const allocationContract = useInScope(
    scope,
    {
      view: 'detail',
      kind: 'contracts',
      id: versionIdentity.success ? versionIdentity.data.platform_contract_id : '',
    },
    record,
    (kind === 'contract-allocations' || kind === 'contract-allocation-changes') &&
      versionIdentity.success,
  );
  const versionRead = useInScope(
    scope,
    { view: 'detail', kind: 'contract-versions', id: selectedVersion },
    record,
    !!selectedVersion,
  );
  const abi = useVersionAbi(scope, versionRead.data);
  const contractSearch = useCatalogueSearch(fields.contractSearch ?? '');
  const abiSearch = useCatalogueSearch(fields.abiSearch ?? '');
  const recipientSearch = useCatalogueSearch(fields.recipientSearch ?? '');
  const contracts = useInScope(
    scope,
    { view: 'list', kind: 'contracts', q: contractSearch },
    page,
    kind === 'contract-versions',
  );
  const selectedContractId = z.uuidv7().safeParse(fields.logicalContractId?.slice(-36)).data;
  const selectedContract = useInScope(
    scope,
    { view: 'detail', kind: 'contracts', id: selectedContractId ?? '' },
    record,
    kind === 'contract-versions' && !!selectedContractId,
  );
  const abis = useInScope(
    scope,
    { view: 'list', kind: 'abi-artifacts', q: abiSearch },
    page,
    kind === 'contract-versions',
  );
  const recipients = useQuery({
    queryKey: ['platform-contracts', ...scope, 'recipients', recipientSearch],
    staleTime: 60_000,
    refetchOnWindowFocus: false,
    enabled: kind === 'contract-allocations',
    queryFn: async ({ signal }) => {
      const query = new URLSearchParams({
        kind: 'participants',
        state: 'ACTIVE',
        search: recipientSearch,
      });
      const response = await fetch('/api/v1/ui/platform-participants?' + query, {
        signal,
        cache: 'no-store',
      });
      const result = z
        .object({ items: z.array(z.object({ participantId: z.uuid(), displayName: z.string() })) })
        .parse(response.ok ? await response.json() : undefined);
      await verifyPlatformSession(scope, signal);
      return result.items;
    },
  });
  const destination =
    z.uuidv7().safeParse(fields.participant).success &&
    z.uuidv7().safeParse(fields.privacy).success;
  const adoption = useQuery({
    queryKey: [
      'platform-contracts',
      ...scope,
      'adoption',
      selectedVersion,
      fields.participant,
      fields.privacy,
    ],
    enabled: !!selectedVersion && destination,
    staleTime: 60000,
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const items: { id: string; name: string; address: string }[] = [];
      const seen = new Set<string>();
      let afterId: string | undefined;
      do {
        const response = z
          .object({
            items: z.array(z.object({ id: z.uuid(), name: z.string(), address: z.string() })),
            nextAfterId: z.uuid().nullable(),
          })
          .parse(
            await get(
              {
                view: 'adoption',
                id: selectedVersion,
                participant: fields.participant!,
                privacy: fields.privacy!,
                ...(afterId ? { afterId } : {}),
              },
              signal,
            ),
          );
        items.push(...response.items);
        afterId = response.nextAfterId ?? undefined;
        if (afterId && seen.has(afterId)) throw Error('Adoption listing repeated a cursor.');
        if (afterId) seen.add(afterId);
      } while (afterId);
      await verifyPlatformSession(scope, signal);
      return { items };
    },
  });
  const interfaceEntries = z.array(entry).catch([]).parse(abi.data?.canonical_abi);
  const set = (key: string, value: string) =>
    setFields((previous) => ({
      ...previous,
      [key]: value,
      ...(['participant', 'privacy'].includes(key) ? { existing: '' } : {}),
    }));
  const contractOptions = (contracts.data?.items ?? []).map(({ id, label }) => ({
    value: 'urn:openpc:resource:' + id,
    label,
  }));
  if (
    selectedContractId &&
    selectedContract.data &&
    typeof selectedContract.data.display_name === 'string' &&
    !contractOptions.some((option) => option.value.endsWith(selectedContractId))
  )
    contractOptions.push({
      value: 'urn:openpc:resource:' + selectedContractId,
      label: selectedContract.data.display_name,
    });
  const abiOptions = (abis.data?.items ?? []).map(({ id, label }) => ({
    value: 'urn:openpc:resource:' + id,
    label,
  }));
  const participantOptions = (recipients.data ?? []).map(({ participantId, displayName }) => ({
    value: participantId,
    label: displayName,
  }));
  const locked = pending || !!original || !!savedRequest;
  const permitted = !!settings.data;
  async function submit() {
    if (
      !lease.isHeld() ||
      custodyBlocked(storageKey) ||
      !settings.data ||
      !permitted ||
      !checker ||
      running.current ||
      savedRequest
    )
      return;
    running.current = true;
    setPending(true);
    setError('');
    try {
      await verifyPlatformSession(scope, AbortSignal.timeout(15000));
      if (!lease.isHeld()) throw Error('Another tab owns this request.');
      let retained = original;
      const reason = fields.reason?.trim();
      if (!retained) {
        if (!reason || reason.length < 10)
          throw Error('Enter at least 10 characters for the review reason.');
        if (localStorage.getItem(storageKey))
          throw Error('A previous request needs owner verification.');
        let payload: object;
        if (kind === 'abi-artifacts') {
          payload = await abiCandidate(
            {
              abiSource: fields.abiSource,
              source: fields.source,
              locator: fields.locator,
              retrievedAt: fields.retrievedAt ?? new Date().toISOString(),
            },
            reason,
            '',
            '',
          );
        } else if (kind === 'contracts') {
          payload = { logicalName: fields.logicalName, displayName: fields.displayName, reason };
        } else if (kind === 'contract-versions') {
          const {
            logicalContractId,
            abiArtifactId,
            abiVersion,
            chainId,
            networkId,
            genesisDigest,
            contractAddress,
            codeDigest,
            proxyAddress,
            implementationAddress,
            implementationCodeDigest,
          } = fields;
          if (!logicalContractId || !abiArtifactId || !fields.abiDigest)
            throw Error('Select a contract and imported ABI.');
          payload = {
            logicalContractId,
            abiArtifactId,
            abiDigest: fields.abiDigest,
            abiVersion,
            chainId,
            networkId,
            genesisDigest,
            contractAddress,
            codeDigest,
            reason,
            ...(fields.transactionPolicy?.trim()
              ? { transactionPolicy: JSON.parse(fields.transactionPolicy) }
              : {}),
            ...(proxyAddress || implementationAddress || implementationCodeDigest
              ? { proxyAddress, implementationAddress, implementationCodeDigest }
              : {}),
          };
        } else if (kind === 'contract-allocation-changes' && change) {
          if (
            (change.mode === 'revoke' && change.allocation.state !== 'ACTIVE') ||
            (change.mode === 'edit' && !['ACTIVE', 'REVOKED'].includes(change.allocation.state))
          )
            throw Error('This assignment cannot be changed.');
          if (
            change.mode === 'edit' &&
            (!versionRead.data ||
              versionRead.data.state !== 'ACTIVE' ||
              allocationContract.data?.state !== 'ACTIVE' ||
              !abi.data)
          )
            throw Error('The active version and its ABI must be available.');
          payload = {
            reason,
            allocationId: change.id,
            expectedAllocationRevision: change.allocation.revision,
            state: change.mode === 'revoke' ? 'REVOKED' : 'ACTIVE',
            ...(change.mode === 'edit'
              ? { methods: selection(methods), events: selection(events) }
              : {}),
          };
        } else {
          if (
            !selectedVersion ||
            !versionRead.data ||
            versionRead.data.state !== 'ACTIVE' ||
            allocationContract.data?.state !== 'ACTIVE' ||
            !availableVersions.data?.some((item) => item.id === selectedVersion) ||
            !abi.data ||
            !destination ||
            !adoption.isSuccess
          )
            throw Error('The version, recipient and existing binding lookup must be available.');
          payload = {
            reason,
            expectedVersionRevision: versionRead.data.revision,
            ...(fields.existing ? { adoptExistingBindingId: fields.existing } : {}),
            selection: {
              versionId: selectedVersion,
              recipientParticipantId: fields.participant,
              recipientPrivacyDomainId: fields.privacy,
              methods: selection(methods),
              events: selection(events),
            },
          };
        }
        const key = uuidV7();
        if (!lease.isHeld() || custodyBlocked(storageKey))
          throw Error('Another workflow owns this tab.');
        changeCustody(storageKey, { actor: custodyActor, phase: 'proposing', original: key });
        retained = z.object({ original: z.string() }).parse(
          await post(
            {
              command: 'PROPOSE',
              kind,
              key,
              fields: payload,
              revision: settings.data.policy.revision,
            },
            () => changeCustody(storageKey),
          ),
        ).original;
        setOriginal(retained);
        changeCustody(storageKey, { actor: custodyActor, phase: 'ready', original: retained });
      }
      await verifyPlatformSession(scope, AbortSignal.timeout(15000));
      const requesting = { original: retained, checker };
      if (!lease.isHeld() || custodyBlocked(storageKey))
        throw Error('Another workflow owns this tab.');
      changeCustody(storageKey, { actor: custodyActor, phase: 'requesting', ...requesting });
      setSavedRequest(requesting);
      const result = z
        .object({ id: z.uuidv7() })
        .parse(await post({ command: 'REQUEST', original: retained, checker }));
      changeCustody(storageKey);
      router.push(
        paths + '?review=' + result.id + (initialContract ? '&contract=' + initialContract : ''),
      );
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : 'The owner could not confirm this request.',
      );
    } finally {
      running.current = false;
      setPending(false);
    }
  }
  async function reconcile() {
    if (!savedRequest || running.current || !lease.isHeld()) return;
    running.current = true;
    setPending(true);
    setError('');
    try {
      const result = z
        .object({ id: z.uuidv7() })
        .parse(await post({ command: 'RECONCILE', ...savedRequest }));
      changeCustody(storageKey);
      router.push(
        paths + '?review=' + result.id + (initialContract ? '&contract=' + initialContract : ''),
      );
    } catch {
      setError('The owner has not confirmed the original approval request.');
    } finally {
      running.current = false;
      setPending(false);
    }
  }
  const input = (key: string, label: string, required = true) => (
    <FloatingInput
      key={key}
      label={label}
      required={required}
      value={fields[key] ?? ''}
      disabled={locked}
      onChange={(event) => set(key, event.target.value)}
    />
  );
  return (
    <>
      <div className="page-head">
        <h1>
          {kind === 'contract-allocation-changes'
            ? change?.mode === 'revoke'
              ? 'Remove assignment'
              : change?.allocation.state === 'REVOKED'
                ? 'Restore assignment'
                : 'Edit access'
            : kind === 'contract-allocations'
              ? 'Assign to Participant'
              : kind === 'contracts'
                ? 'Register contract'
                : kind === 'abi-artifacts'
                  ? 'Import ABI'
                  : 'Register version'}
        </h1>
      </div>
      {settings.isError && message('Platform catalogue authority is unavailable.')}
      {blocked && message('Finish the saved Platform request before starting another.')}
      {error && message(error)}
      {savedRequest ? (
        <div className="flex justify-end">
          <Button loading={pending} onClick={() => void reconcile()}>
            Check original request
          </Button>
        </div>
      ) : (
        <form
          className="grid gap-3 [&_[data-scope=field][data-part=root]]:my-2 [&_[data-scope=combobox][data-part=control]]:my-2"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          {kind === 'contracts' && (
            <div className="grid gap-x-4 md:grid-cols-2">
              {input('displayName', 'Display name')}
              {input('logicalName', 'Logical name')}
            </div>
          )}
          {kind === 'abi-artifacts' && (
            <>
              <ContractAbiSource
                values={fields}
                disabled={locked}
                onChange={(values) => setFields((current) => ({ ...current, ...values }))}
              />
              <div className="grid items-center gap-x-4 md:grid-cols-2">
                <FloatingChakraSelect
                  label="Source type"
                  placeholder="Select ABI source"
                  value={fields.source ?? ''}
                  options={abiProvenanceSources.map((source) => ({
                    value: source,
                    label: source
                      .replaceAll('_', ' ')
                      .toLowerCase()
                      .replace(/^./, (char) => char.toUpperCase()),
                  }))}
                  onChange={(source) => set('source', source)}
                  disabled={locked}
                  required
                />
                {input('locator', 'Source locator')}
              </div>
            </>
          )}
          {kind === 'contract-versions' && (
            <>
              <div className="grid gap-x-4 md:grid-cols-2">
                <SearchCombobox
                  label="Contract"
                  placeholder="Search contract names"
                  value={fields.logicalContractId ?? ''}
                  disabled={locked}
                  loading={
                    contracts.isFetching ||
                    selectedContract.isFetching ||
                    contractSearch !== (fields.contractSearch ?? '').trim()
                  }
                  items={
                    contractSearch === (fields.contractSearch ?? '').trim() ? contractOptions : []
                  }
                  onSearch={(term) =>
                    setFields((current) => ({
                      ...current,
                      contractSearch: term,
                      logicalContractId: '',
                    }))
                  }
                  onSelect={(value) => set('logicalContractId', value)}
                />
                <SearchCombobox
                  label="ABI"
                  placeholder="Search ABI digests or sources"
                  value={fields.abiArtifactId ?? ''}
                  disabled={locked}
                  loading={abis.isFetching || abiSearch !== (fields.abiSearch ?? '').trim()}
                  items={abiSearch === (fields.abiSearch ?? '').trim() ? abiOptions : []}
                  onSearch={(term) =>
                    setFields((current) => ({
                      ...current,
                      abiSearch: term,
                      abiArtifactId: '',
                      abiDigest: '',
                    }))
                  }
                  onSelect={(value) => {
                    const selected = abiOptions.find((option) => option.value === value);
                    if (selected)
                      setFields((current) => ({
                        ...current,
                        abiArtifactId: value,
                        abiDigest: selected.label,
                      }));
                  }}
                />
                {input('abiVersion', 'Version')}
                {input('chainId', 'Chain ID')}
                {input('networkId', 'Network')}
                {input('contractAddress', 'Contract address')}
              </div>
              {input('genesisDigest', 'Genesis digest')}
              {input('codeDigest', 'Code digest')}
              <FloatingTextarea
                label="Transaction policy JSON, if required"
                value={fields.transactionPolicy ?? ''}
                disabled={locked}
                onChange={(event) => set('transactionPolicy', event.target.value)}
              />
              <Collapsible.Root>
                <Collapsible.Trigger className="cursor-pointer text-sm text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
                  Proxy settings
                </Collapsible.Trigger>
                <Collapsible.Content>
                  <div className="grid gap-x-4 md:grid-cols-2">
                    {input('proxyAddress', 'Proxy address', false)}
                    {input('implementationAddress', 'Implementation address', false)}
                  </div>
                  {input('implementationCodeDigest', 'Implementation code digest', false)}
                </Collapsible.Content>
              </Collapsible.Root>
            </>
          )}
          {(kind === 'contract-allocations' || kind === 'contract-allocation-changes') && (
            <>
              {change ? (
                <dl>
                  <DetailRow label="Participant" help="The Participant receiving this assignment.">
                    {change.allocation.recipient.participantName ??
                      change.allocation.recipient.participantId}
                  </DetailRow>
                  <DetailRow
                    label="Privacy domain"
                    help="The privacy domain receiving this assignment."
                  >
                    {change.allocation.recipient.privacyDomainName ??
                      change.allocation.recipient.privacyDomainId}
                  </DetailRow>
                  <DetailRow label="Version" help="The contract version fixed for this assignment.">
                    {typeof versionRead.data?.version_label === 'string'
                      ? versionRead.data.version_label
                      : change.allocation.platform_contract_version_id}
                  </DetailRow>
                </dl>
              ) : (
                <>
                  <div className="grid gap-x-4 md:grid-cols-2">
                    <SearchCombobox
                      label="Participant"
                      placeholder="Search Participant names"
                      value={fields.participant ?? ''}
                      disabled={locked}
                      loading={
                        recipients.isFetching ||
                        recipientSearch !== (fields.recipientSearch ?? '').trim()
                      }
                      items={
                        recipientSearch === (fields.recipientSearch ?? '').trim()
                          ? participantOptions
                          : []
                      }
                      onSearch={(term) =>
                        setFields((current) => ({
                          ...current,
                          recipientSearch: term,
                          participant: '',
                          existing: '',
                        }))
                      }
                      onSelect={(value) => set('participant', value)}
                    />
                    {input('privacy', 'Privacy domain ID')}
                  </div>
                  {recipients.isError && message('Participant directory is unavailable.')}
                  {adoption.isError &&
                    message(
                      'The owner could not check for an existing binding at this destination.',
                    )}
                  {!!adoption.data?.items.length && (
                    <FloatingChakraSelect
                      label="Adopt existing binding"
                      placeholder="Create new binding"
                      value={fields.existing ?? ''}
                      options={[
                        { value: '', label: 'Create new binding' },
                        ...adoption.data.items.map((item) => ({
                          value: item.id,
                          label: `${item.name} · ${item.address}`,
                        })),
                      ]}
                      onChange={(value) => set('existing', value)}
                      disabled={locked}
                    />
                  )}
                </>
              )}
              {change?.mode === 'revoke' ? (
                message(
                  'After approval and commit, all methods and events in this assignment will become unavailable to this Participant.',
                )
              ) : (
                <div className="mt-4 space-y-4">
                  {change?.allocation.state === 'REVOKED' &&
                    message(
                      'After approval and commit, the selected methods and events will become available to this Participant.',
                    )}
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <h2 className="font-semibold">Contract access</h2>
                    {!change && (
                      <div className="w-full sm:w-56">
                        <FloatingChakraSelect
                          label="Version"
                          placeholder="Select version"
                          value={selectedVersion}
                          disabled={
                            !!change ||
                            locked ||
                            availableVersions.isPending ||
                            availableVersions.isError
                          }
                          options={(availableVersions.data ?? []).map((item) => ({
                            value: item.id,
                            label: `${item.label} · ${item.state}`,
                          }))}
                          onChange={(value) => {
                            setSelectedVersion(value);
                            setMethods([]);
                            setEvents([]);
                            setFields((current) => ({ ...current, existing: '' }));
                          }}
                        />
                      </div>
                    )}
                  </div>
                  {(initialVersion.isError || availableVersions.isError || versionRead.isError) &&
                    message('Versions are unavailable. Reload the page to try again.')}
                  {allocationContract.data &&
                    allocationContract.data.state !== 'ACTIVE' &&
                    message('This contract is not active and cannot be assigned.')}
                  {allocationContract.isError && message('Contract status is unavailable.')}
                  {initialVersion.data &&
                    !versionIdentity.success &&
                    message('Version identity is unavailable.')}
                  {versionRead.data &&
                    versionRead.data.state !== 'ACTIVE' &&
                    message('This version is not active. Select an active version to assign it.')}
                  {(abi.isPending || versionRead.isPending || availableVersions.isPending) && (
                    <SessionSkeleton />
                  )}
                  {abi.isError && message('Methods and events are unavailable.')}
                  {abi.data &&
                    versionRead.data &&
                    change &&
                    (methods?.length ??
                      interfaceEntries.filter((item) => item.type === 'function').length) === 0 &&
                    (events?.length ??
                      interfaceEntries.filter((item) => item.type === 'event').length) === 0 &&
                    message(
                      'After approval and commit, this contract will no longer appear in the Participant contract list.',
                    )}
                  {abi.data && versionRead.data && (
                    <>
                      <SignaturePicker
                        key={selectedVersion + ':methods'}
                        label="Methods"
                        entries={interfaceEntries.filter((item) => item.type === 'function')}
                        value={methods}
                        onChange={setMethods}
                        disabled={locked || versionRead.data.state !== 'ACTIVE'}
                      />
                      <SignaturePicker
                        key={selectedVersion + ':events'}
                        label="Events"
                        entries={interfaceEntries.filter((item) => item.type === 'event')}
                        value={events}
                        onChange={setEvents}
                        disabled={locked || versionRead.data.state !== 'ACTIVE'}
                      />
                    </>
                  )}
                </div>
              )}
            </>
          )}
          <FloatingTextarea
            label="Reason"
            value={fields.reason ?? ''}
            required={!original}
            disabled={locked}
            onChange={(event) => set('reason', event.target.value)}
          />
          <FloatingChakraSelect
            label="Checker"
            placeholder="Select an independent Checker"
            value={checker}
            options={(settings.data?.checkers ?? []).map((checker) => ({
              value: checker.principalId,
              label: checker.displayName,
            }))}
            onChange={setChecker}
            disabled={pending}
            required
          />
          <div className="flex justify-end">
            <Button
              type="submit"
              loading={pending}
              disabled={
                !permitted ||
                !checker ||
                blocked ||
                lease.state !== 'held' ||
                (kind === 'contract-allocations' &&
                  (!destination ||
                    !adoption.isSuccess ||
                    !availableVersions.isSuccess ||
                    !availableVersions.data?.some((item) => item.id === selectedVersion) ||
                    allocationContract.data?.state !== 'ACTIVE' ||
                    !versionRead.data ||
                    versionRead.data.state !== 'ACTIVE' ||
                    !abi.data)) ||
                (kind === 'contract-allocation-changes' &&
                  (!change ||
                    (change.mode === 'revoke' && change.allocation.state !== 'ACTIVE') ||
                    (change.mode === 'edit' &&
                      !['ACTIVE', 'REVOKED'].includes(change.allocation.state)) ||
                    (change.mode === 'edit' &&
                      (!versionRead.data ||
                        versionRead.data.state !== 'ACTIVE' ||
                        allocationContract.data?.state !== 'ACTIVE' ||
                        !abi.data)))) ||
                (!!error && !!original)
              }
            >
              Request approval
            </Button>
          </div>
        </form>
      )}
    </>
  );
}

const approvalActions: Record<Kind, string> = {
  'contracts': 'Register contract',
  'abi-artifacts': 'Import ABI',
  'contract-versions': 'Register version',
  'contract-allocations': 'Assign to Participant',
  'contract-allocation-changes': 'Change Participant access',
};
const approvalFields = [
  ['displayName', 'Display name', 'The name shown in the Platform catalogue.'],
  [
    'logicalName',
    'Logical name',
    'The stable name used to identify the logical contract within the Platform Root.',
  ],
  ['reason', 'Reason', 'The reason the Maker recorded for requesting this change.'],
  ['contractAddress', 'Contract address', 'The on-chain address the proposed version describes.'],
  ['chainId', 'Chain ID', 'The chain ID recorded for the deployment.'],
  ['networkId', 'Network', 'The network identifier recorded for the deployment.'],
  [
    'abiVersion',
    'Version label',
    'The version label the Maker chose for this contract and ABI pairing.',
  ],
  ['logicalContractId', 'Logical contract', 'The catalogue contract this version belongs to.'],
  ['abiArtifactId', 'ABI artifact', 'The immutable ABI record selected for this version.'],
  ['abiDigest', 'ABI digest', 'The fingerprint of the canonical ABI used by this change.'],
  [
    'genesisDigest',
    'Genesis digest',
    'The fingerprint of the chain genesis recorded for this deployment.',
  ],
  [
    'codeDigest',
    'Code digest',
    'The fingerprint of the deployed bytecode at the contract address.',
  ],
  [
    'proxyAddress',
    'Proxy address',
    'The proxy address recorded for this deployment when it uses a proxy.',
  ],
  [
    'implementationAddress',
    'Implementation address',
    'The implementation address recorded behind the proxy.',
  ],
  [
    'implementationCodeDigest',
    'Implementation code digest',
    'The fingerprint of the bytecode at the implementation address.',
  ],
  [
    'adoptExistingBindingId',
    'Original binding',
    'The existing Participant binding this allocation would preserve.',
  ],
  [
    'expectedVersionRevision',
    'Version revision',
    'The catalogue revision the Maker reviewed when choosing the version.',
  ],
  [
    'resourceId',
    'Proposed record ID',
    'The catalogue record identifier reserved for this proposal.',
  ],
  [
    'platformContextId',
    'Platform Root',
    'The Platform Root that owns the proposed catalogue change.',
  ],
] as const;

function displaySelection(value: unknown) {
  const parsed = z
    .object({ mode: z.string(), signatures: z.array(z.string()).optional() })
    .safeParse(value);
  return !parsed.success
    ? 'Unavailable'
    : parsed.data.mode === 'ALL_IN_VERSION'
      ? 'All in this version'
      : parsed.data.signatures?.join(', ') || 'None';
}

function Review({ scope, id }: { scope: readonly (string | null | undefined)[]; id: string }) {
  const contractHint = z.uuidv7().safeParse(useSearchParams().get('contract')).data;
  const query = useInScope(scope, { view: 'review', id }, reviewSchema);
  const lease = usePlatformBootstrapMakerLease();
  const client = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const key = platformCatalogueDecisionKey;
  const custodyActor = JSON.stringify(scope);
  const blocked = usePlatformCustodyBlocked(key);
  const review = query.data;
  const deciding = useRef(false);
  const [retained, setRetained] = useState(false);
  useEffect(() => {
    const saved = localStorage.getItem(key);
    if (saved && review) {
      const original = readCustody(key, retainedDecisionSchema);
      if (
        original?.actor === custodyActor &&
        original.id === id &&
        original.digest === review.candidateDigest &&
        original.state !== review.state &&
        !review.step
      ) {
        changeCustody(key);
        setRetained(false);
        return;
      }
    }
    setRetained(!!saved);
  }, [custodyActor, id, key, review]);
  async function decide() {
    if (!review?.step || deciding.current || !lease.isHeld() || custodyBlocked(key)) return;
    deciding.current = true;
    setBusy(true);
    setError('');
    try {
      if (localStorage.getItem(key))
        throw Error('Verify the existing request with the owner before retrying.');
      await performGovernedMakerStepUp({
        actor: scope.map((value) => value ?? null),
        originalRef: id,
        candidateDigest: review.candidateDigest,
        step: review.step,
        isCurrent: lease.isHeld,
        verifyCurrent: () => verifyPlatformSession(scope, AbortSignal.timeout(15000)),
      });
      if (!lease.isHeld()) throw Error('The review workspace changed.');
      changeCustody(key, {
        actor: custodyActor,
        id,
        digest: review.candidateDigest,
        state: review.state,
      });
      setRetained(true);
      await post({ command: review.checker ? 'APPROVE' : 'EXECUTE', id });
      await query.refetch({ throwOnError: true });
      await client.invalidateQueries({ queryKey: ['platform-contracts', ...scope] });
    } catch (failure) {
      setError(
        failure instanceof Error ? failure.message : 'The owner could not confirm the request.',
      );
      await query.refetch();
    } finally {
      if (!review.checker) {
        await Promise.all(
          ['assigned-methods-detail', 'method-policies', 'contract-events'].map((key) =>
            client.invalidateQueries({ queryKey: [key] }),
          ),
        );
      }
      deciding.current = false;
      setBusy(false);
    }
  }
  if (!review)
    return query.isPending ? (
      <DetailsSkeleton labels={['Approval ID', 'Candidate digest', 'Operation']} title="" />
    ) : (
      message('Approval unavailable.')
    );
  const selected = z
    .object({
      versionId: z.string(),
      recipientParticipantId: z.string(),
      recipientPrivacyDomainId: z.string(),
      methods: record,
      events: record,
    })
    .safeParse(review.body.selection).data;
  const provenance = z
    .object({
      source: z.string(),
      locator: z.string(),
      retrievedAt: z.iso.datetime({ offset: true }),
      sourceDigest: z.string(),
    })
    .safeParse(review.body.provenance).data;
  const recordId = z.uuidv7().safeParse(review.body.resourceId).data;
  const approvedAbi = z.array(entry).safeParse(review.body.abi).data;
  const targetVersion =
    review.kind === 'contract-versions'
      ? recordId
      : review.kind === 'contract-allocations'
        ? z.uuidv7().safeParse(selected?.versionId).data
        : undefined;
  const resultHref = targetVersion
    ? paths + '?kind=contract-versions&id=' + targetVersion + '&version=' + targetVersion
    : review.kind === 'contract-allocation-changes' && typeof review.body.allocationId === 'string'
      ? paths + '?kind=contract-allocations&id=' + review.body.allocationId
      : review.kind === 'abi-artifacts' && contractHint
        ? paths + '?kind=contracts&id=' + contractHint
        : paths + '?kind=' + review.kind + '&id=' + recordId;
  return (
    <>
      <div className="page-head">
        <h1>Contract approval</h1>
      </div>
      {review.assignmentStale &&
        message(
          'This assignment has changed since the request was created. The request remains available for review; approval and commit are unavailable.',
        )}
      <dl>
        <DetailRow
          label="Approval ID"
          help="The reference the Maker and Checker use to open this same approval."
        >
          <CopyValue label="Approval ID" value={id} />
        </DetailRow>
        <DetailRow label="Status" help="The current state of this approval.">
          <StatusBadge label={review.state} />
        </DetailRow>
        <DetailRow
          label="Candidate digest"
          help="The fingerprint of the exact change bound to this approval."
        >
          <CopyValue label="Candidate digest" value={review.candidateDigest} />
        </DetailRow>
        <DetailRow
          label="Operation"
          help="The catalogue action the Maker is asking the Checker to review."
        >
          {approvalActions[review.kind]}
        </DetailRow>
        {approvalFields.map(([key, label, help]) => {
          const value = review.body[key];
          return typeof value === 'string' ? (
            <DetailRow key={key} label={label} help={help}>
              {(key.endsWith('Id') && !['chainId', 'networkId'].includes(key)) ||
              key.endsWith('Digest') ||
              key.endsWith('Address') ? (
                <CopyValue label={label} value={value} />
              ) : (
                value
              )}
            </DetailRow>
          ) : null;
        })}
        {provenance && (
          <>
            <DetailRow label="Source type" help="How the Maker obtained the original ABI document.">
              {provenance.source.replaceAll('_', ' ').toLowerCase()}
            </DetailRow>
            <DetailRow
              label="Source locator"
              help="The recorded location of the original ABI document."
            >
              {provenance.locator}
            </DetailRow>
            <DetailRow
              label="Retrieved at"
              help="The recorded time the original ABI document was obtained."
            >
              {new Date(provenance.retrievedAt).toLocaleString()}
            </DetailRow>
            <DetailRow
              label="Source digest"
              help="The fingerprint of the original document bytes, including their formatting."
            >
              <CopyValue label="Source digest" value={provenance.sourceDigest} />
            </DetailRow>
          </>
        )}
        {review.kind === 'contract-allocation-changes' && review.assignment && (
          <>
            <DetailRow label="Assignment" help="The existing assignment being changed.">
              <CopyValue label="Assignment" value={String(review.body.allocationId)} />
            </DetailRow>
            <DetailRow label="Participant" help="The Participant receiving this assignment.">
              {String(
                (review.assignment.recipient as Record<string, unknown> | undefined)
                  ?.participantName ??
                  (review.assignment.recipient as Record<string, unknown> | undefined)
                    ?.participantId ??
                  '',
              )}
            </DetailRow>
            <DetailRow label="Privacy domain" help="The privacy domain receiving this assignment.">
              {String(
                (review.assignment.recipient as Record<string, unknown> | undefined)
                  ?.privacyDomainName ??
                  (review.assignment.recipient as Record<string, unknown> | undefined)
                    ?.privacyDomainId ??
                  '',
              )}
            </DetailRow>
            <DetailRow label="Version" help="The contract version attached to this assignment.">
              <CopyValue
                label="Version"
                value={String(review.assignment.platform_contract_version_id)}
              />
            </DetailRow>
            <DetailRow label="Assignment revision" help="The revision the Maker reviewed.">
              {String(review.body.expectedAllocationRevision)}
            </DetailRow>
            <DetailRow
              label="Current methods"
              help="The methods on the assignment read from the owner."
            >
              {z
                .array(z.string())
                .catch([])
                .parse(review.assignment.method_signatures)
                .join(', ') || 'None'}
            </DetailRow>
            <DetailRow
              label="Current events"
              help="The events on the assignment read from the owner."
            >
              {z.array(z.string()).catch([]).parse(review.assignment.event_signatures).join(', ') ||
                'None'}
            </DetailRow>
            <DetailRow label="Change" help="The state requested by the Maker.">
              {review.body.state === 'REVOKED' ? 'Remove assignment' : 'Edit access'}
            </DetailRow>
            {review.body.state === 'ACTIVE' && (
              <>
                <DetailRow
                  label="Proposed methods"
                  help="The method signatures requested by the Maker."
                >
                  {displaySelection(review.body.methods)}
                </DetailRow>
                <DetailRow
                  label="Proposed events"
                  help="The event signatures requested by the Maker."
                >
                  {displaySelection(review.body.events)}
                </DetailRow>
              </>
            )}
          </>
        )}
        {selected && (
          <>
            <DetailRow
              label="Participant"
              help="The Participant that receives the selected methods and events."
            >
              {selected.recipientParticipantId}
            </DetailRow>
            <DetailRow
              label="Privacy domain"
              help="The recipient scope in which the allocation applies."
            >
              {selected.recipientPrivacyDomainId}
            </DetailRow>
            <DetailRow
              label="Version"
              help="The immutable contract version from which the selected signatures are taken."
            >
              {selected.versionId}
            </DetailRow>
            <DetailRow
              label="Methods"
              help="The method signatures the proposed allocation would make available."
            >
              {selected.methods.mode === 'ALL_IN_VERSION'
                ? 'All in this version'
                : z.array(z.string()).catch([]).parse(selected.methods.signatures).join(', ') ||
                  'None'}
            </DetailRow>
            <DetailRow
              label="Events"
              help="The event signatures the proposed allocation would make available."
            >
              {selected.events.mode === 'ALL_IN_VERSION'
                ? 'All in this version'
                : z.array(z.string()).catch([]).parse(selected.events.signatures).join(', ') ||
                  'None'}
            </DetailRow>
          </>
        )}
        {review.operationRef && (
          <DetailRow
            label="Committed operation"
            help="The owner operation recorded after the approved change was applied."
          >
            <CopyValue label="Operation" value={review.operationRef} />
          </DetailRow>
        )}
      </dl>
      {review.body.transactionPolicy !== undefined && (
        <Collapsible.Root className="my-4">
          <Collapsible.Trigger className="cursor-pointer text-sm text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
            View transaction policy
          </Collapsible.Trigger>
          <Collapsible.Content>
            <pre
              tabIndex={0}
              className="max-h-[480px] overflow-auto rounded bg-[var(--ui-subtle)] p-4 text-xs"
            >
              {JSON.stringify(review.body.transactionPolicy, null, 2)}
            </pre>
          </Collapsible.Content>
        </Collapsible.Root>
      )}
      {approvedAbi && (
        <Collapsible.Root className="my-4">
          <Collapsible.Trigger className="cursor-pointer text-sm text-[var(--ui-link)] underline decoration-dashed underline-offset-4">
            View approved ABI entries
          </Collapsible.Trigger>
          <Collapsible.Content>
            <ul className="my-3 space-y-2 text-sm">
              {approvedAbi.map((definition, index) => (
                <li key={index}>
                  {definition.type}{' '}
                  {definition.name &&
                    `${definition.name}(${(definition.inputs ?? []).map(parameterType).join(',')})`}
                </li>
              ))}
            </ul>
          </Collapsible.Content>
        </Collapsible.Root>
      )}
      {review.operationRef && recordId && (
        <div className="mt-4 flex justify-end">
          <Button asChild variant="outline">
            <Link href={resultHref}>Open catalogue record</Link>
          </Button>
        </div>
      )}
      {error && message(error)}
      {blocked && message('Finish the saved Platform request before starting another.')}
      {retained && (
        <div className="flex justify-end">
          <Button variant="outline" loading={query.isFetching} onClick={() => void query.refetch()}>
            Check original operation
          </Button>
        </div>
      )}
      {review.step && !retained && (
        <div className="mt-4 flex justify-end">
          <Button
            loading={busy}
            disabled={blocked || lease.state !== 'held'}
            onClick={() => void decide()}
          >
            {review.checker ? 'Approve with authenticator' : 'Commit approved change'}
          </Button>
        </div>
      )}
    </>
  );
}
