'use client';
import { Box, Button, Checkbox, Flex, Heading, Text } from '@chakra-ui/react';
import { useState } from 'react';
import { initialPtvFactProfile } from '../lib/workbench-shared/lib/ptv-fact-profile-draft';
import type { SimulationActor } from '../lib/event-simulation';
import type { useMethodOptions } from '../lib/use-method-options';
import { FloatingChakraSelect } from './chakra-select';
import { FloatingInput } from './floating-field';
import { SearchCombobox } from './search-combobox';
import { RuntimeRolePicker } from './runtime-role-picker';
import { initialPtvRecipientPolicy, PtvMethodFields } from './ptv-method-fields';

type Options = ReturnType<typeof useMethodOptions>;
export function ContractMethodFields({
  actor,
  values,
  options,
  disabled,
  suggestedMethod,
  onChange,
}: {
  actor: SimulationActor;
  values: Record<string, string>;
  options: Options;
  disabled: boolean;
  suggestedMethod: string;
  onChange: (changes: Record<string, string>) => void;
}) {
  const [methodSearch, setMethodSearch] = useState('');
  const selected = options.binding;
  const suggestion = options.suggestion;
  const choose = (binding: NonNullable<typeof selected>) => {
    setMethodSearch('');
    onChange({
      runtimeBindingId: binding.runtimeBindingId,
      abiArtifactId: binding.abiArtifactId,
      abiDigest: binding.abiDigest,
      canonicalSignature: '',
      effect: '',
    });
  };
  const records = (options.bindings.data?.items ?? []).flatMap((item) =>
    item.category === 'bindings' && item.record.state === 'BOUND' ? [item.record] : [],
  );
  if (selected && !records.some((entry) => entry.runtimeBindingId === selected.runtimeBindingId))
    records.push(selected);
  const methods = options.abi.data ?? [];
  const methodItems = methods
    .filter((method) => method.signature.toLowerCase().includes(methodSearch.trim().toLowerCase()))
    .slice(0, 10)
    .map((method) => ({
      value: method.signature,
      label: `${method.signature} · ${method.effect}`,
    }));
  const current = methods.find((method) => method.signature === values.canonicalSignature);
  if (current && !methodItems.some((item) => item.value === current.signature))
    methodItems.push({
      value: current.signature,
      label: `${current.signature} · ${current.effect}`,
    });
  let environments: string[] = [];
  try {
    const parsed: unknown = JSON.parse(values.environments || '[]');
    if (Array.isArray(parsed) && parsed.every((entry) => typeof entry === 'string'))
      environments = parsed;
  } catch {}
  const requiredRoles = values.requiredRoles ? values.requiredRoles.split('\n') : [];
  return (
    <Box>
      {suggestion &&
        suggestion.state === 'BOUND' &&
        suggestion.runtimeBindingId !== values.runtimeBindingId && (
          <Box className="mt-4 border-l-2 border-[var(--ui-link)] pl-4 text-sm">
            <Text>
              Continue from {suggestion.displayName ?? suggestion.contractAddress}. Existing draft
              values stay unchanged until selected.
            </Text>
            <Button
              variant="outline"
              size="sm"
              className="mt-2"
              disabled={disabled}
              onClick={() => choose(suggestion)}
            >
              Use linked deployment
            </Button>
          </Box>
        )}
      {options.suggestedUnavailable && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          The linked deployment could not be read. Search for it or retry this page.
        </Text>
      )}
      <SearchCombobox
        label="Deployed contract"
        placeholder="Search exact contract address"
        value={values.runtimeBindingId ?? ''}
        disabled={disabled}
        loading={
          options.bindings.isFetching ||
          options.input.trim() !== options.search ||
          options.selected.isFetching
        }
        items={records.map((binding) => ({
          value: binding.runtimeBindingId,
          label: `${binding.displayName ?? 'Contract'} · ${binding.contractAddress}`,
        }))}
        onSearch={options.setInput}
        onSelect={(id) => {
          const found = records.find((binding) => binding.runtimeBindingId === id);
          if (found) choose(found);
        }}
      />
      {options.invalidAddress && (
        <Text className="text-sm text-[var(--ui-muted)]">
          Enter a complete contract address to search the owner.
        </Text>
      )}
      {(options.bindings.isError || options.selectedUnavailable) && (
        <Text role="alert" className="text-sm text-[var(--ui-warning)]">
          Deployments could not be read in this workspace.
        </Text>
      )}
      {selected && selected.state !== 'BOUND' && (
        <Text role="alert" className="text-sm text-[var(--ui-warning)]">
          This deployment is not bound. Choose a bound deployment.
        </Text>
      )}
      <SearchCombobox
        key={values.runtimeBindingId || 'no-binding'}
        label="Contract method"
        placeholder="Search methods in this ABI"
        value={values.canonicalSignature ?? ''}
        disabled={
          disabled ||
          !selected ||
          selected.state !== 'BOUND' ||
          options.abi.isFetching ||
          options.abi.isError
        }
        loading={options.abi.isFetching}
        items={methodItems}
        onSearch={setMethodSearch}
        onSelect={(signature) => {
          const method = methods.find((entry) => entry.signature === signature);
          if (method) onChange({ canonicalSignature: method.signature, effect: method.effect });
        }}
      />
      {options.abi.isError && (
        <Text role="alert" className="text-sm text-[var(--ui-warning)]">
          The exact ABI could not be verified for this deployment.
        </Text>
      )}
      {selected && (
        <Text className="text-sm text-[var(--ui-muted)]">
          Changing the deployment does not change other draft settings. Review them for this
          deployment.
        </Text>
      )}
      {suggestedMethod &&
        options.abi.data &&
        !methods.some((method) => method.signature === suggestedMethod) && (
          <Text role="alert" className="text-sm text-[var(--ui-warning)]">
            The linked method is not present in the verified ABI. Select an available method.
          </Text>
        )}
      {suggestedMethod &&
        current?.signature !== suggestedMethod &&
        methods.some((method) => method.signature === suggestedMethod) && (
          <Button
            variant="outline"
            size="sm"
            disabled={disabled}
            onClick={() => {
              const method = methods.find((entry) => entry.signature === suggestedMethod);
              if (method) onChange({ canonicalSignature: method.signature, effect: method.effect });
            }}
          >
            Use linked method {suggestedMethod}
          </Button>
        )}
      {current && (
        <Text className="text-sm text-[var(--ui-muted)]">
          Method effect: {current.effect}. This comes from the exact ABI and does not itself grant
          access.
        </Text>
      )}
      <RuntimeRolePicker
        actor={actor}
        label="Required runtime role"
        roles={requiredRoles}
        disabled={disabled}
        onChange={(roles) => onChange({ requiredRoles: roles.join('\n') })}
      />
      <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
        {(
          [
            ['approvalRequirement', 'Execution approval', ['NONE', 'SINGLE', 'MAKER_CHECKER']],
            ['mfaRequirement', 'Execution authentication', ['NONE', 'WEBAUTHN']],
          ] as const
        ).map(([name, label, choices]) => (
          <Box key={name} className="my-4">
            <FloatingChakraSelect
              label={label}
              placeholder="Select an option"
              required
              disabled={disabled}
              value={values[name] ?? ''}
              options={choices.map((choice) => ({
                value: choice,
                label: choice.replaceAll('_', ' '),
              }))}
              onChange={(value) => onChange({ [name]: value })}
            />
          </Box>
        ))}
      </div>
      <Heading as="h2" className="mt-4 text-sm font-medium">
        Allowed environments *
      </Heading>
      <Flex className="mt-3 flex-wrap gap-x-6 gap-y-3">
        {['LOCAL', 'DEVELOPMENT', 'TEST', 'PRODUCTION'].map((environment) => (
          <Checkbox.Root
            key={environment}
            colorPalette="blue"
            checked={environments.includes(environment)}
            disabled={disabled}
            onCheckedChange={({ checked }) =>
              onChange({
                environments: JSON.stringify(
                  checked === true
                    ? [...environments, environment]
                    : environments.filter((entry) => entry !== environment),
                ),
              })
            }
          >
            <Checkbox.HiddenInput />
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            <Checkbox.Label className="ml-2 cursor-pointer text-sm">{environment}</Checkbox.Label>
          </Checkbox.Root>
        ))}
      </Flex>
      <div className="mt-2 grid grid-cols-1 gap-x-4 lg:grid-cols-2">
        {(
          [
            ['argumentRuleVersionId', 'Existing argument rule version reference', false],
            ['rpcMethodPolicyDigest', 'RPC method policy digest', true],
            ['nestedCallSetDigest', 'Nested call set digest', true],
          ] as const
        ).map(([name, label, required]) => (
          <FloatingInput
            key={name}
            label={label}
            required={required}
            disabled={disabled}
            value={values[name] ?? ''}
            onChange={(event) => onChange({ [name]: event.target.value })}
          />
        ))}
      </div>
      {(values.effect === 'WRITE' || values.ptvRecipientPolicy) && (
        <Checkbox.Root
          colorPalette="blue"
          checked={!!values.ptvRecipientPolicy}
          disabled={disabled}
          onCheckedChange={({ checked }) =>
            onChange({
              ptvRecipientPolicy: checked === true ? initialPtvRecipientPolicy : '',
              ptvFactAdmissionProfile:
                checked === true
                  ? initialPtvFactProfile(actor.participantId, actor.privacyDomainId)
                  : '',
            })
          }
        >
          <Checkbox.HiddenInput />
          <Checkbox.Control>
            <Checkbox.Indicator />
          </Checkbox.Control>
          <Checkbox.Label className="ml-2 cursor-pointer text-sm">
            Enable private transaction visibility
          </Checkbox.Label>
        </Checkbox.Root>
      )}
      {values.ptvRecipientPolicy && values.effect !== 'WRITE' && (
        <Text role="alert" className="mt-3 text-sm text-[var(--ui-warning)]">
          Private transaction visibility requires a write method. Choose a write method or turn it
          off before review.
        </Text>
      )}
      {values.ptvRecipientPolicy && (
        <PtvMethodFields
          actor={actor}
          recipient={values.ptvRecipientPolicy}
          fact={values.ptvFactAdmissionProfile ?? ''}
          disabled={disabled}
          onChange={onChange}
        />
      )}
    </Box>
  );
}
