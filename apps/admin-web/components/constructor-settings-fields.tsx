'use client';
import { Box, Button, Text } from '@chakra-ui/react';
import { useState } from 'react';
import {
  changeDeploymentDraft,
  deploymentDraftField,
  readExactConfigurationDraft,
} from '../lib/deployment-policy-draft';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { ciglSettingsDefinitionSchema } from '../../../services/control-api/src/configuration/cigl/settings-contract';
const defaults = {
  schemaVersion: '1.0',
  scope: { kind: 'CHAIN', chainId: '', networkId: '', genesisDigest: '' },
  mode: 'HYBRID_STRICT',
  enforcement: {
    ethCall: true,
    ethEstimateGas: true,
    prepareWrite: true,
    rawSubmission: true,
    deploymentConstructors: true,
    runtimeTraceForWrites: true,
    reviewedSchemaSubset: true,
    failClosed: true,
    rejectExternalStateOverrides: true,
  },
  traceLimits: { maxDepth: 16, maxFrames: 64, maxResponseBytes: 4194304, timeoutMs: 30000 },
  traceProvider: 'DEBUG_TRACE_CALL',
  readinessScope: 'METHOD',
  schemaFallbackEnabled: false,
  precompileAllowlist: [],
  systemContractAllowlist: [],
  postMine: { enabled: true, freezeOnDivergence: false },
};
export function readConstructorSettings(value: string) {
  const draft = readExactConfigurationDraft(value, defaults, true);
  if (!draft) return undefined;
  const get = (path: string) => deploymentDraftField(draft, path);
  return draft.schemaVersion === '1.0' &&
    draft.mode === 'HYBRID_STRICT' &&
    draft.traceProvider === 'DEBUG_TRACE_CALL' &&
    get('enforcement.deploymentConstructors') === true &&
    get('enforcement.failClosed') === true &&
    get('enforcement.rejectExternalStateOverrides') === true &&
    get('postMine.enabled') === true &&
    get('postMine.freezeOnDivergence') === false &&
    ['CHAIN', 'ALL_CHAINS'].includes(String(get('scope.kind')))
    ? draft
    : undefined;
}
export function ConstructorSettingsFields({
  value,
  onChange,
  disabled,
}: {
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
}) {
  const [text, setText] = useState(''),
    [error, setError] = useState(''),
    draft = readConstructorSettings(value);
  if (!draft)
    return (
      <Box role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
        The retained settings are unsupported by this constructor editor. They have not been
        changed.
      </Box>
    );
  const get = (path: string) => deploymentDraftField(draft, path),
    set = (path: string, next: unknown) => onChange(changeDeploymentDraft(draft, path, next));
  return (
    <Box className="md:col-span-2">
      <Text className="mb-3 text-sm text-[var(--ui-muted)]">
        Strict preflight and post-mine comparison are required; automatic freezing is unsupported.
        Existing method settings remain separate.
      </Text>
      <details className="text-sm">
        <summary className="cursor-pointer text-[var(--ui-link)]">
          Import supported settings
        </summary>
        <FloatingTextarea
          label="Settings JSON"
          rows={6}
          disabled={disabled}
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
        <Button
          type="button"
          className="secondary cursor-pointer"
          disabled={disabled}
          onClick={() => {
            const parsed = readConstructorSettings(text);
            if (!parsed || !ciglSettingsDefinitionSchema.safeParse(parsed).success) {
              setError(
                'The settings are malformed or outside this editor. The draft was not changed.',
              );
              return;
            }
            onChange(JSON.stringify(parsed, null, 2));
            setText('');
            setError('');
          }}
        >
          Import settings
        </Button>
        {error && (
          <Text role="alert" className="mt-2 text-[var(--ui-error)]">
            {error}
          </Text>
        )}
      </details>
      <section className="mt-6">
        <h2 className="text-base font-semibold">Environment scope</h2>
        <Text className="mt-2 text-sm text-[var(--ui-muted)]">
          Scope: {String(get('scope.kind'))}. The selected scope and existing method settings are
          retained.
        </Text>
        {get('scope.kind') === 'CHAIN' && (
          <div className="grid gap-x-4 md:grid-cols-2">
            {(
              [
                ['scope.chainId', 'Chain ID'],
                ['scope.networkId', 'Network ID'],
                ['scope.genesisDigest', 'Genesis digest'],
              ] as const
            ).map(([path, label]) => (
              <FloatingInput
                key={path}
                label={label}
                required
                disabled={disabled}
                value={String(get(path) ?? '')}
                onChange={(event) => set(path, event.target.value)}
              />
            ))}
          </div>
        )}
      </section>
      <section className="mt-6">
        <h2 className="text-base font-semibold">Trace limits</h2>
        <div className="grid gap-x-4 md:grid-cols-2">
          {(
            [
              ['maxDepth', 'Maximum nested depth', 1, 128],
              ['maxFrames', 'Maximum frames', 1, 2048],
              ['maxResponseBytes', 'Maximum trace bytes', 100000, 20000000],
              ['timeoutMs', 'Trace deadline (milliseconds)', 500, 30000],
            ] as const
          ).map(([field, label, min, max]) => (
            <FloatingInput
              key={field}
              type="number"
              label={label}
              min={min}
              max={max}
              step="1"
              required
              disabled={disabled}
              value={String(get(`traceLimits.${field}`) ?? '')}
              onChange={(event) => {
                const raw = event.target.value,
                  n = Number(raw);
                set(
                  `traceLimits.${field}`,
                  /^[0-9]+$/u.test(raw) && Number.isSafeInteger(n) ? n : raw,
                );
              }}
            />
          ))}
        </div>
      </section>
      <Text className="mt-3 text-sm text-[var(--ui-muted)]">
        Provider: DEBUG_TRACE_CALL · Post-mine comparison: required · Automatic freezing: off.
      </Text>
    </Box>
  );
}
