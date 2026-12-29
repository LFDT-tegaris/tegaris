import type { PoolClient } from 'pg';
import type { RetainedModuleReleaseVerifier } from '../../../module-registry/src/domain/module-release.js';
import { ExplorerModuleAvailability, readExplorerInstallation } from './module-availability.js';
import { readExplorerFeatureModules } from './module-features.js';
import type { ExplorerRegistration } from './registration.js';

const maximumScopeWallets = 16_384;

interface PublishedVerification {
  readonly principal_id: string;
  readonly identity_subject_id: string;
  readonly wallet_binding_id: string;
  readonly binding_epoch: string;
  readonly chain_id: string;
  readonly wallet_address: string;
  readonly direct_history: boolean;
}

export interface ApprovedExplorerPublication {
  readonly registration: ExplorerRegistration;
  readonly verifyRelease: RetainedModuleReleaseVerifier;
}

/** The Identity publisher already owns the participant fence and exact target
 * scope. Only a coherent enabled module may add this Explorer-specific
 * projection. Legacy binding and RPC lease fields retain their meaning.
 */
export async function readExplorerWalletPublication(
  client: PoolClient,
  approved: ApprovedExplorerPublication,
  target: { participantId: string; privacyDomainId: string; targetRuntimeId: string },
) {
  const scope = approved.registration.participants.find(
    (entry) =>
      entry.participant_id === target.participantId &&
      entry.privacy_domain_id === target.privacyDomainId &&
      entry.target_id === target.targetRuntimeId,
  );
  if (!scope) return undefined;
  const installation = await readExplorerInstallation(
    client,
    approved.registration,
    scope,
    approved.verifyRelease,
  );
  if (installation.status !== ExplorerModuleAvailability.VerifiedInstallation) return undefined;
  const result = await client.query<PublishedVerification>(
    `select v.principal_id, v.identity_subject_id, v.wallet_binding_id,
            v.binding_epoch::text, v.chain_id::text, v.wallet_address,
            not exists (
              select 1 from control.wallet_binding prior
              where prior.participant_id = w.participant_id
                and prior.privacy_domain_id = w.privacy_domain_id
                and prior.chain_id = w.chain_id and prior.wallet_address = w.wallet_address
                and prior.subject_id <> w.subject_id
            ) as direct_history
     from control.explorer_wallet_verification v
     join control.wallet_binding w on w.wallet_binding_id = v.wallet_binding_id
       and w.participant_id = v.participant_id and w.privacy_domain_id = v.privacy_domain_id
       and w.subject_id = v.principal_id and w.binding_epoch = v.binding_epoch
       and w.chain_id = v.chain_id and w.wallet_address = v.wallet_address
     join control.participant_membership m on m.participant_id = v.participant_id
       and m.membership_id = v.principal_id and m.identity_subject_id = v.identity_subject_id
     where v.participant_id = $1 and v.privacy_domain_id = $2 and v.chain_id = $3
       and v.invalidated_at is null and w.state = 'ACTIVE'
     order by v.wallet_binding_id limit $4`,
    [
      target.participantId,
      target.privacyDomainId,
      approved.registration.chain_id,
      maximumScopeWallets + 1,
    ],
  );
  if (result.rows.length > maximumScopeWallets) return undefined;
  const people = new Map<string, PublishedVerification[]>();
  for (const wallet of result.rows) {
    const entries = people.get(wallet.identity_subject_id) ?? [];
    entries.push(wallet);
    people.set(wallet.identity_subject_id, entries);
  }
  const features = await readExplorerFeatureModules(client, scope, approved.verifyRelease);
  const verifiedInstallation = {
    registration_id: approved.registration.registration_id,
    scope_id: approved.registration.scope_id,
    genesis_hash: approved.registration.genesis_hash,
    members: installation.members.map((member) => [...member]),
    features,
  };
  return {
    forHuman(identitySubjectId: string) {
      return {
        installation: verifiedInstallation,
        target_id: target.targetRuntimeId,
        chain_id: approved.registration.chain_id,
        verifications: (people.get(identitySubjectId) ?? []).map((wallet) => ({ ...wallet })),
      };
    },
  };
}
