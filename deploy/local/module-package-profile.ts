import {
  installEdges,
  installOrder,
  privacyExplorerModuleId,
} from '../../services/module-registry/src/generated/contracts.ts';

/** Closed local packaging selections. Preparing evidence grants no authority. */
export const localModulePackageProfiles = ['foundation', 'ptv', 'normal-events', 'privacy-explorer'] as const;
export type LocalModulePackageProfile = (typeof localModulePackageProfiles)[number];

export function localModulePackageIds(profile: string | undefined): readonly string[] {
  const foundation = [
    'pc.foundation.kernel',
    'pc.config.assets',
    'pc.identity',
    'pc.participant.governance',
    'pc.module.framework',
    'pc.policy.lifecycle',
  ];
  if (profile === undefined || profile === 'foundation') return foundation;
  if (profile !== 'ptv' && profile !== 'normal-events' && profile !== 'privacy-explorer')
    throw new Error('Unsupported local module package profile');
  // Preserve the retained 12-module dependency order. The event root has only
  // lifecycle/runtime dependencies; it does not enable any other catalogue root.
  const modules = [
    ...foundation,
    'pc.policy.compiler-distributor',
    'pc.runtime',
    'pc.policy.rpc-surface',
    'pc.policy.contract-method',
    'pc.policy.argument-guard',
    'pc.policy.ptv',
    ...(profile !== 'ptv' ? ['pc.policy.event-visibility'] : []),
  ];
  if (profile !== 'privacy-explorer') return modules;
  const selected = new Set<string>(modules);
  const addRequiredModules = (moduleId: string) => {
    if (selected.has(moduleId)) return;
    selected.add(moduleId);
    for (const edge of installEdges) {
      if (edge.to === moduleId) addRequiredModules(edge.from);
    }
  };
  addRequiredModules(privacyExplorerModuleId);
  return installOrder.filter((moduleId) => selected.has(moduleId));
}

/** Every packaged file is copied from this exact inspected image. The worker
 * includes Fleet, runtime-agent, PDS, Broker and Multi-RPC; runtime-target reuses
 * that image rather than providing a separately built native binary. */
export function localModulePackageFiles(profile: string | undefined) {
  const includesRuntime = localModulePackageIds(profile).includes('pc.runtime');
  return [
    ...['identity-service', 'participant-service', 'policy-service', 'control-api'].map(service => ({
      service, source: '/app/server.mjs', name: `${service}.mjs`,
    })),
    { service: 'control-api', source: '/usr/local/bin/openpc-policy-evaluator', name: 'openpc-policy-evaluator' },
    ...(includesRuntime ? [
      { service: 'control-worker', source: '/usr/local/bin/openpc-control-worker', name: 'openpc-control-worker' },
      { service: 'fact-service', source: '/usr/local/bin/openpc-fact-local-runtime', name: 'openpc-fact-local-runtime' },
    ] : []),
  ];
}
