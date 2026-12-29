import { beforeEach, expect, it, vi } from 'vitest';
import { ContractError } from './domain/errors.js';
import { participantAdministrativeReadActions } from '../../../packages/security-kernel/src/administrative-operations.js';
import { contractReadActions } from '../../../packages/security-kernel/src/contract-read-actions.js';

const mocks = vi.hoisted(() => ({
  sources: vi.fn(),
  metadata: vi.fn(),
  names: vi.fn(),
  withdrawal: vi.fn(),
  problem: vi.fn(),
}));
vi.mock('./db/event-summary-batch.js', () => ({
  readEventSummarySources: mocks.sources,
  readEventSummaryMetadata: mocks.metadata,
  readEventSummaryNames: mocks.names,
}));
vi.mock('./db/event-policy-lifecycle-read.js', () => ({
  readEventPolicyLifecycle: mocks.withdrawal,
}));
vi.mock('./public-approval-http.js', () => ({
  headers: () => ({ participantId: 'participant' }),
  scope: (
    actor: unknown,
    privacyDomainId: string,
    _h: unknown,
    actionIntentId: string,
    resourceId: string,
  ) => ({ actor, privacyDomainId, actionIntentId, authority: { actionIntentId, resourceId } }),
  problem: mocks.problem,
}));
import { registerEventSummaryRoute } from './event-summary-http.js';

const v1 = '018f0000-0000-7000-8000-000000000801';
const v2 = '018f0000-0000-7000-8000-000000000802';
const policyId = '018f0000-0000-7000-8000-000000000803';
const actor = { sessionId: 'session', participantId: 'participant', principalId: 'principal' };
const authorization = { actor, privacyDomainId: 'privacy', sessionToken: 'session-token' };
const source = {
  versionId: v1,
  policyId,
  identity: { bindingId: 'binding' },
  document: { eventComposition: { kind: 'UPSERT' } },
  scope: { authority: {} },
};
const summary = {
  policyVersionId: `urn:openpc:policy-version:${v1}`,
  policySetId: `urn:openpc:policy-set:${policyId}`,
  semanticVersion: '1.0.0',
  roleName: null,
  contractName: 'Contract',
  contractAddress: '0x123',
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.sources.mockResolvedValue([source]);
  mocks.metadata.mockResolvedValue([summary]);
  mocks.names.mockResolvedValue(new Map([[policyId, 'Policy']]));
  mocks.problem.mockReturnValue({ denied: true });
});

function handler(authorize: ReturnType<typeof vi.fn>) {
  let callback: ((request: unknown, reply: unknown) => Promise<unknown>) | undefined;
  const app = {
    get: (_path: string, value: typeof callback) => {
      callback = value;
    },
  };
  registerEventSummaryRoute(app as never, {
    pool: {} as never,
    authorize: authorize as never,
    moduleVerifier: (() => {}) as never,
  });
  return (ids: string) =>
    callback!(
      { query: { ids }, headers: {} },
      {
        header() {
          return this;
        },
        send(value: unknown) {
          return value;
        },
      },
    );
}

it('checks version, binding and policy-set authority and retains omitted source count', async () => {
  const authorize = vi.fn().mockResolvedValue(authorization);
  const result = await handler(authorize)(`${v1},${v2}`);
  expect(result).toEqual({ items: [{ ...summary, name: 'Policy' }], omitted: 1 });
  expect(
    authorize.mock.calls.some(([, input]) => input.actionIntentId === contractReadActions.binding),
  ).toBe(true);
  expect(
    authorize.mock.calls.some(
      ([, input]) => input.actionIntentId === participantAdministrativeReadActions.policySet,
    ),
  ).toBe(true);
  expect(
    authorize.mock.calls.filter(
      ([, input]) =>
        input.actionIntentId === participantAdministrativeReadActions.policyVersion &&
        input.resourceId === v1,
    ),
  ).toHaveLength(2);
});

it('omits a denied binding and does not disclose its policy name', async () => {
  const authorize = vi.fn(async (_headers, input) => {
    if (input.actionIntentId === contractReadActions.binding)
      throw new ContractError('PC-POLICY-2004');
    return authorization;
  });
  mocks.metadata.mockResolvedValue([]);
  const result = await handler(authorize)(v1);
  expect(result).toEqual({ items: [], omitted: 1 });
  expect(
    authorize.mock.calls.some(
      ([, input]) => input.actionIntentId === participantAdministrativeReadActions.policySet,
    ),
  ).toBe(false);
});

it('fails the page when the separate policy-set read is denied', async () => {
  const authorize = vi.fn(async (_headers, input) => {
    if (input.actionIntentId === participantAdministrativeReadActions.policySet)
      throw new ContractError('PC-POLICY-2004');
    return authorization;
  });
  expect(await handler(authorize)(v1)).toEqual({ denied: true });
  expect(mocks.problem).toHaveBeenCalledOnce();
});
