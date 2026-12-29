import type { PoolClient } from 'pg';
import { policyLifecycleModuleId, policySetDraftOperation } from '@openpc/security-kernel';
import { loadModuleReleaseCatalog } from '../../../module-registry/src/module-release-catalog.js';
import { requireParticipantModule } from '../../../module-registry/src/db/module-lifecycle-store.js';
import { IdentityKernelError } from './identity-errors.js';
import { onboardingErrors } from '../../../../packages/security-kernel/src/onboarding-identifiers.js';

let catalog: ReturnType<typeof loadModuleReleaseCatalog> | undefined;

/** Fence the existing verified module dependency closure before granting its policy capability. */
export async function requireScopedPolicyModule(
  client: PoolClient,
  participantId: string,
  privacyDomainId: string,
  catalogOperationId: string,
): Promise<void> {
  if (catalogOperationId !== policySetDraftOperation.catalogOperationId) return;
  const catalogPath = process.env.OPENPC_MODULE_RELEASE_CATALOG_FILE;
  const trustPath = process.env.OPENPC_MODULE_RELEASE_TRUST_FILE;
  if (!catalogPath || !trustPath)
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  try {
    catalog ??= loadModuleReleaseCatalog(catalogPath, trustPath);
    const releaseCatalog = await catalog;
    await requireParticipantModule(
      client,
      participantId,
      privacyDomainId,
      policyLifecycleModuleId,
      releaseCatalog.verifyRetained,
      true,
    );
  } catch {
    catalog = undefined;
    throw new IdentityKernelError(onboardingErrors.unavailableAuthority);
  }
}
