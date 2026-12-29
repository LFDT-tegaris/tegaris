'use client';

import { Box, Text } from '@chakra-ui/react';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { z } from 'zod';
import { ciglAnalysisResponseSchema } from '../../../services/control-api/src/configuration/cigl/analysis-contract';
import {
  sameSimulationActor,
  simulationActor,
  type SimulationActor,
} from '../lib/event-simulation';
import { verifySessionActor } from '../lib/verify-session-actor';
import { FloatingInput } from './floating-field';

const resource = /^urn:openpc:resource:([0-9a-f-]{36})$/u;
const bytes = z.array(z.number().int().min(0).max(255)).length(4);

export function CiglReviewFields({
  actor,
  target,
  revision,
  active,
  disabled,
  onChange,
  onEdit,
}: {
  actor: SimulationActor;
  target: string;
  revision: string;
  active: boolean;
  disabled: boolean;
  onChange: (definition: string) => void;
  onEdit: () => void;
}) {
  const [limits, setLimits] = useState<Record<string, string>>({});
  const match = resource.exec(target.trim());
  const id = match?.[1];
  const validId = z.uuidv7().safeParse(id).success;
  const analysis = useQuery({
    queryKey: [
      'cigl-action-review-source',
      actor.sessionId,
      actor.principalId,
      actor.participantId,
      actor.privacyDomainId,
      actor.contextEpoch,
      id,
    ],
    enabled: active && validId && revision === '2',
    refetchOnWindowFocus: false,
    queryFn: async ({ signal }) => {
      const params = new URLSearchParams({ kind: 'cigl-analysis', resourceId: id! });
      const response = await fetch(`/api/v1/ui/transaction-workbench?${params}`, {
        cache: 'no-store',
        signal,
      });
      const value = z
        .object({
          actor: simulationActor,
          kind: z.literal('cigl-analysis'),
          result: ciglAnalysisResponseSchema,
        })
        .parse(response.ok ? await response.json() : undefined);
      const observation = value.result.observation;
      if (
        !sameSimulationActor(actor, value.actor) ||
        value.result.analysisId !== target.trim() ||
        value.result.state !== 'OBSERVED' ||
        value.result.revision !== '2' ||
        !observation ||
        observation.unresolvedCount !== 0
      )
        throw Error('Observed analysis is unavailable for review');
      const interactions = z
        .array(z.object({ callKind: z.string(), selector: bytes.nullable() }))
        .max(2048)
        .parse(observation.analysis.interactions);
      if (
        observation.actions.length !== interactions.length ||
        new Set(observation.actions.map((action) => action.actionDigest)).size !==
          observation.actions.length ||
        new Set(observation.actions.map((action) => action.interactionIndex)).size !==
          observation.actions.length ||
        observation.actions.some((action) => action.interactionIndex >= interactions.length)
      )
        throw Error('Observed actions are incomplete');
      await verifySessionActor(actor, 'PARTICIPANT', signal);
      return {
        digest: observation.analysisDigest,
        expiresAt: value.result.expiresAt,
        actions: observation.actions.map((action) => ({
          ...action,
          interaction: interactions[action.interactionIndex]!,
        })),
      };
    },
  });

  useEffect(() => {
    if (!validId || revision !== '2' || !analysis.data || analysis.isError || analysis.isFetching) {
      onChange('');
      return;
    }
    const actions = analysis.data.actions.map((action) => {
      const value = (limits[action.actionDigest] ?? '').trim();
      if (!/^0x[0-9a-f]{1,64}$/iu.test(value)) return undefined;
      const padded = value.slice(2).toLowerCase().padStart(64, '0');
      return {
        actionDigest: action.actionDigest,
        maximumValue: Array.from({ length: 32 }, (_, index) =>
          Number.parseInt(padded.slice(index * 2, index * 2 + 2), 16),
        ),
      };
    });
    onChange(
      actions.every((action) => action !== undefined)
        ? JSON.stringify({ analysisDigest: analysis.data.digest, actions, program: null })
        : '',
    );
  }, [analysis.data, analysis.isError, analysis.isFetching, limits, onChange, revision, validId]);

  if (!validId || revision !== '2')
    return (
      <Text className="md:col-span-2 text-sm text-[var(--ui-muted)]">
        Enter an observed analysis reference and revision 2 to load its actions.
      </Text>
    );
  if (analysis.isLoading || analysis.isFetching)
    return <Text className="md:col-span-2">Loading observed actions…</Text>;
  if (analysis.isError || !analysis.data)
    return (
      <Text role="status" className="md:col-span-2 text-sm text-[var(--ui-warning)]">
        The observed actions could not be loaded for this review. Check the analysis or use the
        advanced definition.
      </Text>
    );
  return (
    <Box className="md:col-span-2">
      {Date.parse(analysis.data.expiresAt) < Date.now() && (
        <Text className="text-sm text-[var(--ui-warning)]">
          The analysis is past its expiry according to the device clock. The owner checks validity.
        </Text>
      )}
      {analysis.data.actions.map((action) => {
        const selector = action.interaction.selector
          ? `0x${action.interaction.selector.map((value) => value.toString(16).padStart(2, '0')).join('')}`
          : 'no selector';
        return (
          <FloatingInput
            key={action.actionDigest}
            label={`Action ${action.interactionIndex + 1} maximum (hex) · ${action.interaction.callKind} · ${selector}`}
            placeholder="0x0"
            required
            disabled={disabled}
            value={limits[action.actionDigest] ?? ''}
            onChange={(event) => {
              onEdit();
              onChange('');
              setLimits((previous) => ({ ...previous, [action.actionDigest]: event.target.value }));
            }}
          />
        );
      })}
      {analysis.data.actions.length === 0 && (
        <Text className="text-sm text-[var(--ui-muted)]">No actions were observed.</Text>
      )}
    </Box>
  );
}
