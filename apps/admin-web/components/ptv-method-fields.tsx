'use client';
import { Accordion, Box, Button, Checkbox, Flex, Heading, Text } from '@chakra-ui/react';
import type { z } from 'zod';
import { ptvRecipientDraftSchema } from '../lib/workbench-shared/lib/ptv-method-draft';
import type { PtvFactAdmissionProfile } from '../../../services/control-api/src/configuration/ptv/fact-profile';
import { maximumPtvAdditionalViewers } from '../../../packages/security-kernel/src/ptv-audience';
import type { SimulationActor } from '../lib/event-simulation';
import { FloatingInput, FloatingTextarea } from './floating-field';
import { RuntimeRolePicker } from './runtime-role-picker';

export const initialPtvRecipientPolicy = JSON.stringify({
  version: 1,
  requiredRoles: [],
  blockedSubjects: [],
  maximumAdditionalRecipients: 16,
  namedSet: null,
});
const lines = (value: string) =>
  value === '' ? [] : value.split('\n').map((entry) => entry.trim());

export function PtvMethodFields({
  actor,
  recipient,
  fact,
  disabled,
  onChange,
}: {
  actor: SimulationActor;
  recipient: string;
  fact: string;
  disabled: boolean;
  onChange: (changes: Record<string, string>) => void;
}) {
  let policy: z.infer<typeof ptvRecipientDraftSchema>, profile: PtvFactAdmissionProfile;
  try {
    policy = ptvRecipientDraftSchema.parse(JSON.parse(recipient));
    profile = JSON.parse(fact) as PtvFactAdmissionProfile;
    if (
      (profile.version !== 1 && profile.version !== 2) ||
      !Array.isArray(profile.providers) ||
      !profile.finality
    )
      throw Error('Invalid source');
  } catch {
    return (
      <Text role="alert" className="text-sm text-[var(--ui-error)]">
        The saved private transaction settings could not be read. Preserve the draft and restore its
        original settings.
      </Text>
    );
  }
  const updatePolicy = (changes: Partial<typeof policy>) =>
    onChange({ ptvRecipientPolicy: JSON.stringify({ ...policy, ...changes }) });
  const updateProfile = (changes: Partial<PtvFactAdmissionProfile>) =>
    onChange({ ptvFactAdmissionProfile: JSON.stringify({ ...profile, ...changes }) });
  return (
    <Box className="mt-7 border-t border-[var(--ui-border)] pt-5">
      <Heading as="h2" className="text-base font-medium">
        Private transaction viewers
      </Heading>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        Viewers must satisfy these requirements and the runtime envelope. Viewer membership alone
        does not grant RPC access.
      </Text>
      <Checkbox.Root
        checked={policy.version === 1}
        disabled={disabled}
        onCheckedChange={({ checked }) => updatePolicy({ version: checked === true ? 1 : 2 })}
      >
        <Checkbox.HiddenInput />
        <Checkbox.Control>
          <Checkbox.Indicator />
        </Checkbox.Control>
        <Checkbox.Label>Require viewer eligibility from the sender to submit</Checkbox.Label>
      </Checkbox.Root>
      <RuntimeRolePicker
        actor={actor}
        label="Required viewer role"
        roles={policy.requiredRoles}
        disabled={disabled}
        onChange={(requiredRoles) => updatePolicy({ requiredRoles })}
      />
      <FloatingInput
        label="Maximum additional viewers"
        type="number"
        min={0}
        max={maximumPtvAdditionalViewers}
        required
        disabled={disabled}
        value={policy.maximumAdditionalRecipients}
        onChange={(event) =>
          updatePolicy({ maximumAdditionalRecipients: Number(event.target.value) })
        }
      />
      <Accordion.Root collapsible className="mb-4">
        <Accordion.Item value="blocked">
          <Accordion.ItemTrigger className="flex w-full cursor-pointer items-center justify-between py-2 text-left text-sm text-[var(--ui-link)]">
            Blocked identities ({policy.blockedSubjects.length}) <Accordion.ItemIndicator />
          </Accordion.ItemTrigger>
          <Accordion.ItemContent>
            <Accordion.ItemBody>
              <FloatingTextarea
                label="Blocked human identity references, one per line"
                disabled={disabled}
                value={policy.blockedSubjects
                  .filter((subject) => subject.kind === 'HUMAN')
                  .map((subject) => subject.identitySubjectId)
                  .join('\n')}
                onChange={(event) =>
                  updatePolicy({
                    blockedSubjects: [
                      ...policy.blockedSubjects.filter((subject) => subject.kind !== 'HUMAN'),
                      ...lines(event.target.value).map((identitySubjectId) => ({
                        kind: 'HUMAN' as const,
                        identitySubjectId,
                      })),
                    ],
                  })
                }
              />
              <FloatingTextarea
                label="Blocked workload references, one per line"
                disabled={disabled}
                value={policy.blockedSubjects
                  .filter((subject) => subject.kind === 'WORKLOAD')
                  .map((subject) => subject.workloadId)
                  .join('\n')}
                onChange={(event) =>
                  updatePolicy({
                    blockedSubjects: [
                      ...policy.blockedSubjects.filter((subject) => subject.kind !== 'WORKLOAD'),
                      ...lines(event.target.value).map((workloadId) => ({
                        kind: 'WORKLOAD' as const,
                        workloadId,
                      })),
                    ],
                  })
                }
              />
            </Accordion.ItemBody>
          </Accordion.ItemContent>
        </Accordion.Item>
      </Accordion.Root>
      <Checkbox.Root
        colorPalette="blue"
        checked={policy.namedSet !== null}
        disabled={disabled || policy.namedSet === null}
        onCheckedChange={({ checked }) => {
          if (checked === false && policy.namedSet !== null) updatePolicy({ namedSet: null });
        }}
      >
        <Checkbox.HiddenInput />
        <Checkbox.Control>
          <Checkbox.Indicator />
        </Checkbox.Control>
        <Checkbox.Label className="ml-2 text-sm">
          Require an exact Named Set version (not available yet)
        </Checkbox.Label>
      </Checkbox.Root>
      <Box
        role="status"
        className="mt-3 rounded-md border border-[var(--ui-warning-border)] bg-[var(--ui-warning-bg)] p-4 text-sm"
      >
        Named Set restrictions are not yet supported for private transaction simulation or
        submission.
        {policy.namedSet &&
          ' This saved selection is preserved. Remove it before requesting a new review.'}
      </Box>
      {policy.namedSet && (
        <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
          {(
            [
              ['setId', 'Set ID (UUID v7)'],
              ['version', 'Immutable version'],
              ['digest', 'Version digest (sha256)'],
            ] as const
          ).map(([name, label]) => (
            <FloatingInput
              key={name}
              label={label}
              required
              disabled
              value={policy.namedSet![name]}
              onChange={(event) =>
                updatePolicy({ namedSet: { ...policy.namedSet!, [name]: event.target.value } })
              }
            />
          ))}
        </div>
      )}
      <Heading as="h2" className="mt-8 text-base font-medium">
        Private transaction Fact source
      </Heading>
      <Text className="mt-2 text-sm text-[var(--ui-muted)]">
        The target, Fact identity and qualified providers verify mined transactions. Review and
        activation remain separate.
      </Text>
      <Checkbox.Root
        checked={profile.version === 2}
        disabled={disabled}
        onCheckedChange={({ checked }) => updateProfile({ version: checked === true ? 2 : 1 })}
      >
        <Checkbox.HiddenInput />
        <Checkbox.Control>
          <Checkbox.Indicator />
        </Checkbox.Control>
        <Checkbox.Label>
          Verify saved transaction audiences with signed chain coverage
        </Checkbox.Label>
      </Checkbox.Root>
      <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
        {(
          [
            ['profileId', 'Source profile ID (UUID v7)'],
            ['runtimeTargetId', 'Runtime target ID (UUID v7)'],
            ['factProducerWorkloadId', 'Fact service workload reference'],
            ['chainId', 'Chain ID'],
            ['networkId', 'Network ID'],
            ['genesisDigest', 'Genesis digest (64 hexadecimal characters)'],
            ['maximumStalenessMs', 'Maximum fact age (milliseconds)'],
          ] as const
        ).map(([name, label]) => (
          <FloatingInput
            key={name}
            label={label}
            type={name === 'maximumStalenessMs' ? 'number' : 'text'}
            min={name === 'maximumStalenessMs' ? 1 : undefined}
            max={name === 'maximumStalenessMs' ? Number.MAX_SAFE_INTEGER : undefined}
            required
            disabled={disabled}
            value={profile[name]}
            onChange={(event) =>
              updateProfile({
                [name]:
                  name === 'maximumStalenessMs' ? Number(event.target.value) : event.target.value,
              })
            }
          />
        ))}
      </div>
      {profile.providers.map((provider, index) => (
        <Box key={index} className="mt-3 border-t border-[var(--ui-border)] pt-3">
          <Flex className="items-center justify-between gap-3">
            <Heading as="h3" className="text-sm font-medium">
              Provider {index + 1}
            </Heading>
            {profile.providers.length > 1 && (
              <Button
                variant="ghost"
                size="sm"
                disabled={disabled}
                onClick={() =>
                  updateProfile({
                    providers: profile.providers.filter((_, position) => position !== index),
                  })
                }
              >
                Remove
              </Button>
            )}
          </Flex>
          <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
            {(
              [
                ['providerProfileId', 'Provider profile ID (UUID v7)'],
                ['providerProfileDigest', 'Provider digest (64 hexadecimal characters)'],
              ] as const
            ).map(([name, label]) => (
              <FloatingInput
                key={name}
                label={label}
                required
                disabled={disabled}
                value={provider[name]}
                onChange={(event) =>
                  updateProfile({
                    providers: profile.providers.map((entry, position) =>
                      position === index ? { ...entry, [name]: event.target.value } : entry,
                    ),
                  })
                }
              />
            ))}
          </div>
        </Box>
      ))}
      <Button
        variant="outline"
        disabled={disabled || profile.providers.length >= 16}
        onClick={() =>
          updateProfile({
            providers: [...profile.providers, { providerProfileId: '', providerProfileDigest: '' }],
          })
        }
      >
        Add provider
      </Button>
      <Heading as="h3" className="mt-6 text-sm font-medium">
        Approved finality
      </Heading>
      <div className="grid grid-cols-1 gap-x-4 lg:grid-cols-2">
        {(
          [
            ['ruleId', 'Finality rule reference'],
            ['confirmations', 'Required confirmations'],
            ['requiredObservations', 'Required independent provider observations'],
          ] as const
        ).map(([name, label]) => (
          <FloatingInput
            key={name}
            label={label}
            type={name === 'ruleId' ? 'text' : 'number'}
            min={name === 'ruleId' ? undefined : 1}
            max={
              name === 'confirmations'
                ? 2_147_483_647
                : name === 'requiredObservations'
                  ? profile.providers.length
                  : undefined
            }
            required
            disabled={disabled}
            value={profile.finality[name]}
            onChange={(event) =>
              updateProfile({
                finality: {
                  ...profile.finality,
                  [name]: name === 'ruleId' ? event.target.value : Number(event.target.value),
                },
              })
            }
          />
        ))}
      </div>
    </Box>
  );
}
