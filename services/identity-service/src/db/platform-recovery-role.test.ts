import { expect, it, vi } from 'vitest';
import { canonicalAuthorizationDigest } from '../contracts/authorization.js';
import { platformRecoveryFixture } from '../domain/platform-recovery.test-fixture.js';
import { platformRecoveryLeaseActions } from '../domain/platform-recovery-lease.js';
import { assertPlatformRecoveryRoles } from './platform-recovery-role.js';

function setup(failure?: string) {
  const { source, intent } = platformRecoveryFixture();
  const roles = intent.preparation.administrators.map((a) => ({
    roleId: `urn:openpc:role:${a.roleId}`,
    version: '1',
    actions: [...platformRecoveryLeaseActions],
  }));
  for (const [i, admin] of intent.preparation.administrators.entries())
    admin.roleDigest = canonicalAuthorizationDigest({
      domain: 'pc.identity.envelope-role-binding.v1',
      participantId: source.enrollment.participantId,
      role: roles[i],
    });
  if (failure === 'actions') roles[0]!.actions.pop();
  if (failure === 'revision') roles[0]!.version = '2';
  const query = vi.fn(async (_sql: string, values: string[]) => ({
    rowCount: failure === 'absent' ? 0 : 1,
    rows: [
      { role: roles[intent.preparation.administrators.findIndex((a) => a.roleId === values[1])] },
    ],
  }));
  const actions = [...platformRecoveryLeaseActions];
  if (failure === 'root') actions.splice(actions.indexOf('ACT-PARTICIPANTS_UPDATE_RESOURCE-V1'), 1);
  return { query, client: { query } as never, source, intent, actions };
}
it('checks both exact role bindings without changing a role or installing authority', async () => {
  const v = setup();
  await assertPlatformRecoveryRoles(
    v.client,
    v.source.enrollment.participantId,
    v.intent.preparation,
    v.actions,
  );
  expect(v.query).toHaveBeenCalledTimes(2);
  expect(
    v.query.mock.calls.every(([sql]) => sql.startsWith('select') && sql.includes('for share')),
  ).toBe(true);
});
it.each(['actions', 'revision', 'absent', 'root'])(
  'rejects the unusable %s boundary before a timed case',
  async (failure) => {
    const v = setup(failure);
    await expect(
      assertPlatformRecoveryRoles(
        v.client,
        v.source.enrollment.participantId,
        v.intent.preparation,
        v.actions,
      ),
    ).rejects.toThrow();
  },
);
