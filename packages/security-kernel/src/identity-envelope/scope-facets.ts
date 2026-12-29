import { factArtifactUpdateOperation } from '../fact-types.js';
import type { EnvelopeProposal, EnvelopeScope } from './types.js';

/** Visibility-only authority has scope even without an invocation capability. */
export function hasRuntimeScope(scope: EnvelopeScope): boolean {
  return Object.values(scope.runtime).some((values) => values.length !== 0);
}

export function usesRuntimeCeiling(scope: EnvelopeScope): boolean {
  return (
    hasRuntimeScope(scope) ||
    scope.administration.actionIntentIds.includes(factArtifactUpdateOperation.actionIntentId)
  );
}

/** Both child facets must resolve the same terminal privacy scope. Narrowing
 * and the single-facet projection are checked separately by their owners. */
export function runtimeCeilingPrivacyIds(
  proposal: Pick<EnvelopeProposal, 'usable' | 'grantable'>,
): string[] {
  return [
    ...new Set(
      [proposal.usable, proposal.grantable].flatMap((scope) =>
        hasRuntimeScope(scope)
          ? scope.runtime.privacyDomainIds
          : scope.administration.privacyDomainIds,
      ),
    ),
  ].sort();
}

/** The only service facet admitted by this terminal contribution. It grants
 * nothing until a separate signed child and governed assignment exist. */
export function factProducerScope(
  participantId: string,
  privacyDomainId: string,
  resourceIds: readonly string[],
): EnvelopeScope['administration'] {
  const empty = resourceIds.length === 0;
  return {
    participantIds: empty ? [] : [participantId],
    privacyDomainIds: empty ? [] : [privacyDomainId],
    resourceIds: [...resourceIds],
    dataClasses: [],
    targetProfileIds: [],
    riskClasses: empty ? [] : ['STANDARD'],
    actionIntentIds: empty ? [] : [factArtifactUpdateOperation.actionIntentId],
  };
}

/** Validate decoded stored scope as well as newly requested transport inputs. */
export function assertFactProducerCeilingFacet(
  scope: EnvelopeScope,
  participantId: string,
  privacyDomainId: string,
): void {
  const resources = scope.administration.resourceIds;
  if (
    resources.length > 256 ||
    resources.some(
      (resource, index) =>
        !/^urn:openpc:resource:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
          resource,
        ) ||
        (index > 0 && resources[index - 1]! >= resource),
    )
  )
    throw new Error('Invalid Fact producer ceiling resources');
  const expected = factProducerScope(participantId, privacyDomainId, resources);
  for (const key of Object.keys(expected) as (keyof typeof expected)[]) {
    if (JSON.stringify(scope.administration[key]) !== JSON.stringify(expected[key]))
      throw new Error('Invalid Fact producer ceiling facet');
  }
}
