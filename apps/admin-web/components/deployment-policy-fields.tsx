'use client';
import { Box, Button, Checkbox, Text } from '@chakra-ui/react';
import { useState } from 'react';
import { transactionPolicySchema } from '../../../services/control-api/src/configuration/transaction-policy';
import {
  changeDeploymentDraft,
  deploymentDraftField,
  deploymentMaximumCost,
  deploymentRouteDraft,
  editableBaseDeployment,
  readStructuredDeploymentDraft,
  type DeploymentDraft,
} from '../lib/deployment-policy-draft';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { FloatingChakraSelect } from './chakra-select';
const sections = [
  [
    'Profile and environment',
    [
      ['profileId', 'Profile identifier'],
      ['profileVersion', 'Profile version'],
      ['abiArtifactId', 'ABI artifact reference'],
      ['chainId', 'Chain ID'],
      ['networkId', 'Network ID'],
      ['genesisDigest', 'Genesis digest'],
    ],
  ],
  [
    'Deployment artifact',
    [
      ['artifact.initCode', 'Exact creation bytecode'],
      ['artifact.runtimeCodeHash', 'Expected runtime code hash'],
    ],
  ],
  [
    'Transaction limits',
    [
      ['transactionPolicy.maximumGasLimit', 'Maximum gas limit'],
      ['transactionPolicy.maximumFeePerGas', 'Maximum fee per gas'],
      ['transactionPolicy.maximumPriorityFeePerGas', 'Maximum priority fee per gas'],
      ['expiresAt', 'Policy expiry (UTC)'],
    ],
  ],
] as const;
export function DeploymentPolicyFields({
  value,
  onChange,
  disabled,
}: {
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
}) {
  const [importText, setImportText] = useState(''),
    [error, setError] = useState('');
  const draft = readStructuredDeploymentDraft(value);
  if (!draft || !editableBaseDeployment(draft))
    return (
      <Box role="alert" className="mt-4 text-sm text-[var(--ui-warning)]">
        This retained definition is not supported by the structured editor. It has not been changed.
      </Box>
    );
  const set = (path: string, next: unknown) => onChange(changeDeploymentDraft(draft, path, next));
  const select = (label: string, path: string, options: { value: string; label: string }[]) => (
    <div className="my-4">
      <FloatingChakraSelect
        label={label}
        placeholder="Select an option"
        value={String(deploymentDraftField(draft, path) ?? '')}
        options={options}
        disabled={disabled}
        onChange={(value) => {
          if (path === 'route.arguments') {
            const route: DeploymentDraft = {
              ...(draft.route as DeploymentDraft),
              arguments: value,
            };
            const signature = String(route.canonicalSignature);
            route.canonicalSignature =
              signature.slice(0, signature.indexOf('(')) +
              (value === 'INIT_CODE_SALT' ? '(bytes,bytes32)' : '(bytes32,bytes)');
            set('route', route);
          } else set(path, value);
        }}
      />
    </div>
  );
  const mechanism = String(deploymentDraftField(draft, 'route.mechanism')),
    cost = deploymentMaximumCost(draft);
  return (
    <Box>
      <Text className="mb-4 text-sm text-[var(--ui-muted)]">
        Define an exact direct or factory creation profile. Publication, activation and transaction
        execution are separate.
      </Text>
      <details className="mb-4 text-sm">
        <summary className="cursor-pointer text-[var(--ui-link)]">
          Import a supported definition
        </summary>
        <FloatingTextarea
          label="Definition JSON"
          rows={6}
          value={importText}
          disabled={disabled}
          onChange={(event) => setImportText(event.target.value)}
        />
        <Button
          type="button"
          className="secondary cursor-pointer"
          disabled={disabled}
          onClick={() => {
            const parsed = readStructuredDeploymentDraft(importText);
            if (
              !parsed ||
              !editableBaseDeployment(parsed) ||
              !transactionPolicySchema.safeParse(parsed.transactionPolicy).success
            ) {
              setError(
                'The definition is malformed or outside the supported editor. The current draft was not changed.',
              );
              return;
            }
            onChange(JSON.stringify(parsed, null, 2));
            setImportText('');
            setError('');
          }}
        >
          Import definition
        </Button>
        {error && (
          <Text role="alert" className="mt-2 text-[var(--ui-error)]">
            {error}
          </Text>
        )}
      </details>
      <h2 className="mt-6 text-base font-semibold">Creation route</h2>
      <div className="grid gap-x-4 md:grid-cols-2">
        <div className="my-4">
          <FloatingChakraSelect
            label="Creation mechanism"
            placeholder="Select a mechanism"
            value={mechanism}
            disabled={disabled}
            options={[
              { value: 'TRANSACTION_CREATE', label: 'Direct transaction' },
              { value: 'CREATE', label: 'Factory CREATE' },
              { value: 'CREATE2', label: 'Factory CREATE2' },
            ]}
            onChange={(next) => set('route', deploymentRouteDraft(next, draft.route))}
          />
        </div>
        {mechanism !== 'TRANSACTION_CREATE' &&
          (
            [
              ['runtimeBindingId', 'Factory runtime binding'],
              ['canonicalSignature', 'Factory method signature'],
              ['codeHash', 'Factory code hash'],
              ['adapterDigest', 'Factory adapter digest'],
            ] as const
          ).map(([field, label]) => (
            <FloatingInput
              key={field}
              label={label}
              required
              disabled={disabled}
              value={String(deploymentDraftField(draft, `route.${field}`) ?? '')}
              onChange={(event) => set(`route.${field}`, event.target.value)}
            />
          ))}
        {mechanism === 'CREATE2' && (
          <>
            {select('Factory argument layout', 'route.arguments', [
              { value: 'INIT_CODE_SALT', label: 'Init code, salt' },
              { value: 'SALT_INIT_CODE', label: 'Salt, init code' },
            ])}
            <FloatingInput
              label="Salt namespace digest"
              required
              disabled={disabled}
              value={String(deploymentDraftField(draft, 'route.saltNamespaceDigest') ?? '')}
              onChange={(event) => set('route.saltNamespaceDigest', event.target.value)}
            />
            {select('Salt transform', 'route.saltTransform', [
              { value: 'IDENTITY', label: 'Use exact salt' },
              { value: 'KECCAK_SENDER_SALT', label: 'Keccak of sender and salt' },
            ])}
          </>
        )}
      </div>
      {sections.map(([heading, fields]) => (
        <section key={heading} className="mt-6">
          <h2 className="text-base font-semibold">{heading}</h2>
          <div className="grid gap-x-4 md:grid-cols-2">
            {fields.map(([path, label]) =>
              path === 'artifact.initCode' ? (
                <div className="md:col-span-2" key={path}>
                  <FloatingTextarea
                    label={label}
                    required
                    rows={5}
                    disabled={disabled}
                    value={String(deploymentDraftField(draft, path) ?? '')}
                    onChange={(event) => set(path, event.target.value)}
                  />
                </div>
              ) : (
                <FloatingInput
                  key={path}
                  label={label}
                  required
                  disabled={disabled}
                  value={String(deploymentDraftField(draft, path) ?? '')}
                  onChange={(event) => set(path, event.target.value)}
                />
              ),
            )}
          </div>
        </section>
      ))}
      <section className="mt-6">
        <h2 className="text-base font-semibold">Executor restrictions</h2>
        <div className="grid gap-x-4 md:grid-cols-2">
          {(
            [
              ['allowedSenders', 'Allowed sender addresses'],
              ['requiredRoles', 'Required role references'],
            ] as const
          ).map(([path, label]) => (
            <FloatingInput
              key={path}
              label={`${label} (comma-separated)`}
              required
              disabled={disabled}
              value={Array.isArray(draft[path]) ? (draft[path] as string[]).join(',') : ''}
              onChange={(event) =>
                set(
                  path,
                  event.target.value.split(',').map((part) => part.trim()),
                )
              }
              onBlur={() => {
                if (Array.isArray(draft[path])) set(path, [...(draft[path] as string[])].sort());
              }}
            />
          ))}
        </div>
        <Text className="text-sm text-[var(--ui-muted)]">
          The execution workload needs current authority covering the policy and submission.
        </Text>
      </section>
      <section className="mt-6">
        <h2 className="text-base font-semibold">Encoding and size limits</h2>
        <fieldset className="mt-4">
          <legend className="mb-3 text-sm font-medium">Allowed transaction types</legend>
          <div className="flex flex-wrap gap-4">
            {[0, 1, 2].map((type) => {
              const selected = deploymentDraftField(
                draft,
                'transactionPolicy.allowedTransactionTypes',
              );
              return (
                <Checkbox.Root
                  key={type}
                  disabled={disabled}
                  checked={Array.isArray(selected) && selected.includes(type)}
                  onCheckedChange={({ checked }) => {
                    const next = Array.isArray(selected)
                      ? selected.filter((item) => item !== type)
                      : [];
                    set(
                      'transactionPolicy.allowedTransactionTypes',
                      checked === true ? [...next, type].sort() : next,
                    );
                  }}
                >
                  <Checkbox.HiddenInput />
                  <Checkbox.Control>
                    <Checkbox.Indicator />
                  </Checkbox.Control>
                  <Checkbox.Label className="ml-2 cursor-pointer text-sm">
                    Type {type}
                  </Checkbox.Label>
                </Checkbox.Root>
              );
            })}
          </div>
        </fieldset>
        <div className="grid gap-x-4 md:grid-cols-2">
          {(
            [
              ['maximumRawTransactionBytes', 'Maximum raw transaction bytes', 131072],
              ['maximumCalldataBytes', 'Maximum calldata bytes', 32768],
              ['maximumAccessListAddresses', 'Maximum access-list addresses', 128],
              ['maximumAccessListStorageKeys', 'Maximum access-list storage keys', 1024],
            ] as const
          ).map(([field, label, max]) => (
            <FloatingInput
              key={field}
              type="number"
              min="0"
              max={max}
              step="1"
              label={label}
              required
              disabled={disabled}
              value={String(deploymentDraftField(draft, `transactionPolicy.${field}`) ?? '')}
              onChange={(event) => {
                const raw = event.target.value,
                  number = Number(raw);
                set(
                  `transactionPolicy.${field}`,
                  /^(0|[1-9][0-9]*)$/u.test(raw) && Number.isSafeInteger(number) ? number : raw,
                );
              }}
            />
          ))}
        </div>
        {cost && (
          <Text className="text-sm text-[var(--ui-muted)]">
            Maximum gas cost: {cost} wei, before any other charges.
          </Text>
        )}
      </section>
    </Box>
  );
}
