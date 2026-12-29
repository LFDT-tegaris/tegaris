import type { Pool } from 'pg';
import { expect, it, vi } from 'vitest';
import { createLocalIdentityAuthorizationAdapter } from './local-identity-authorization.js';
import { authorizeLocalPolicyActionForSession } from './policy-authorization.js';
import { sessionPrivacyContextForSession } from './session-privacy-context.js';
import type { IdentityKernel } from './identity-kernel.js';
import type { IdentityRuntimeCryptoAdapter } from './identity-runtime-crypto.js';

vi.mock('./policy-authorization.js', () => ({
  authorizeLocalPolicyAction: vi.fn(),
  authorizeLocalPolicyActionForSession: vi.fn(),
}));
vi.mock('./session-privacy-context.js', () => ({
  sessionPrivacyContext: vi.fn(),
  sessionPrivacyContextForSession: vi.fn(),
}));

it('binds an admitted read from one evaluation and propagates denial', async () => {
  const actor = {
    participantId: 'participant',
    principalId: 'principal',
    sessionToken: 'token',
    platform: false,
  };
  const input = {
    actor,
    actionIntentId: 'read',
    resourceId: 'resource',
    participantReadScope: 'MEMBERS' as const,
  };
  const context = {
    participantId: 'participant',
    principalId: 'principal',
    sessionId: 'session',
    sessionEpoch: '1',
    participantEpoch: '2',
    principalEpoch: '3',
    assignmentId: 'assignment',
    assignmentRowVersion: '4',
    authorityEnvelopeId: 'envelope',
    authorityEpoch: '5',
    delegationEpoch: '6',
  };
  const session = { sessionToken: 'token' };
  const sessionSnapshot = vi.fn().mockResolvedValue(session);
  vi.mocked(sessionPrivacyContextForSession).mockResolvedValue('privacy');
  vi.mocked(authorizeLocalPolicyActionForSession).mockResolvedValue(context as never);
  const adapter = createLocalIdentityAuthorizationAdapter(
    {} as Pool,
    { sessionSnapshot } as unknown as IdentityKernel,
    'unused',
    {} as IdentityRuntimeCryptoAdapter,
  );
  expect(await adapter.authorizeReadBound!(input)).toEqual({
    ...context,
    privacyDomainId: 'privacy',
  });
  expect(sessionSnapshot).toHaveBeenCalledOnce();
  expect(sessionSnapshot).toHaveBeenCalledWith('token', { recordActivity: false });
  expect(sessionPrivacyContextForSession).toHaveBeenCalledWith(expect.anything(), session);
  expect(authorizeLocalPolicyActionForSession).toHaveBeenCalledOnce();
  expect(authorizeLocalPolicyActionForSession).toHaveBeenCalledWith(
    expect.anything(),
    expect.anything(),
    expect.objectContaining({
      resourceId: 'resource',
      participantReadScope: 'MEMBERS',
      stepUpRequired: false,
    }),
    session,
  );
  vi.mocked(authorizeLocalPolicyActionForSession).mockRejectedValueOnce(new Error('denied'));
  await expect(adapter.authorizeReadBound!(input)).rejects.toThrow('denied');
});
