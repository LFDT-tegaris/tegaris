import { createHash } from 'node:crypto';
import type { ExplorerRegistration } from './registration.js';

const ExplorerBindingFormat = 'explorer-binding.v1';
const qualifiedDigest = /^sha256:[0-9a-f]{64}$/u;

export type ExplorerInstallationMember = readonly [
  moduleId: string,
  installationId: string,
  revision: string,
  manifestDigest: string,
  configurationDigest: string,
];

type TargetRegistration = ExplorerRegistration['participants'][number];

export function explorerInstallationBinding(
  registration: Pick<
    ExplorerRegistration,
    'registration_id' | 'scope_id' | 'chain_id' | 'genesis_hash'
  >,
  scope: TargetRegistration,
  modules: readonly ExplorerInstallationMember[],
): Buffer {
  const ordered = [...modules].sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
  if (
    !ordered.length ||
    new Set(ordered.map(([id]) => id)).size !== ordered.length ||
    ordered.some(
      ([id, installation, revision, manifest, config]) =>
        !/^pc\.[a-z0-9]+(?:[.-][a-z0-9]+)*$/u.test(id) ||
        !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(installation) ||
        !/^[1-9][0-9]*$/u.test(revision) ||
        !qualifiedDigest.test(manifest) ||
        !qualifiedDigest.test(config),
    )
  )
    throw new Error('Invalid Explorer installation members');
  const input = [
    ExplorerBindingFormat,
    registration.registration_id,
    registration.scope_id,
    registration.chain_id,
    registration.genesis_hash,
    scope.participant_id,
    scope.privacy_domain_id,
    scope.target_id,
    ordered,
  ];
  return createHash('sha256').update(JSON.stringify(input), 'utf8').digest();
}
