import type { FastifyInstance } from 'fastify';
import { boundedReadMap } from '../../identity-service/src/bounded-read-map.js';
import { z } from 'zod';
import { participantAdministrativeReadActions } from '../../../packages/security-kernel/src/administrative-operations.js';
import { contractReadActions } from '../../../packages/security-kernel/src/contract-read-actions.js';
import { ConfigurationRepositoryError } from '../../control-api/src/configuration/persistence/types.js';
import { canonicalJson } from './domain/canonical-json.js';
import { ContractError, policyErrors } from './domain/errors.js';
import { readEventPolicyLifecycle } from './db/event-policy-lifecycle-read.js';
import {
  readEventSummaryMetadata,
  readEventSummaryNames,
  readEventSummarySources,
  type EventSummaryAdmission,
} from './db/event-summary-batch.js';
import type { RetainedModuleReleaseVerifier } from './db/module-release-store.js';
import {
  headers,
  problem,
  scope,
  type PublicApprovalRouteOptions,
} from './public-approval-http.js';

/** One bounded summary for an already selected version page; exact reads remain unchanged. */
export function registerEventSummaryRoute(
  app: FastifyInstance,
  options: PublicApprovalRouteOptions & { readonly moduleVerifier?: RetainedModuleReleaseVerifier },
) {
  app.get('/api/v1/policy-versions/event-summaries', async (request, reply) => {
    reply.header('Cache-Control', 'no-store');
    try {
      const query = z.strictObject({ ids: z.string().min(1).max(1000) }).safeParse(request.query);
      if (!query.success) throw new ContractError(policyErrors.invalidInput);
      const ids = query.data.ids.split(',');
      if (
        ids.length > 25 ||
        new Set(ids).size !== ids.length ||
        ids.some((id) => !z.uuidv7().safeParse(id).success)
      )
        throw new ContractError(policyErrors.invalidInput);
      const h = headers(request, false);
      type Selection = {
        versionId: string;
        scope: ReturnType<typeof scope>;
        authorization: Awaited<ReturnType<typeof options.authorize>>;
      };
      const candidates = await boundedReadMap(
        ids,
        async (versionId): Promise<Selection | undefined> => {
          try {
            const authorization = await options.authorize(request.headers, {
              actionIntentId: participantAdministrativeReadActions.policyVersion,
              resourceId: versionId,
              stepUpRequired: false,
            });
            return {
              versionId,
              authorization,
              scope: scope(
                authorization.actor,
                authorization.privacyDomainId,
                h,
                participantAdministrativeReadActions.policyVersion,
                versionId,
              ),
            };
          } catch (error) {
            if (
              error instanceof ContractError &&
              ['PC-POLICY-2001', 'PC-POLICY-2004', 'PC-POLICY-2005'].includes(error.code)
            )
              return undefined;
            throw error;
          }
        },
      );
      const selected = candidates.filter((item): item is Selection => item !== undefined);
      if (!selected.length) return reply.send({ items: [], omitted: ids.length });
      const base = selected[0]!.authorization;
      const sameActor = (other: typeof base) =>
        other.sessionToken === base.sessionToken &&
        other.privacyDomainId === base.privacyDomainId &&
        other.actor.participantId === base.actor.participantId &&
        other.actor.principalId === base.actor.principalId &&
        other.actor.sessionId === base.actor.sessionId;
      if (selected.some((item) => !sameActor(item.authorization)))
        throw new ContractError(policyErrors.unavailableAuthority);
      const sources = await readEventSummarySources(options.pool, selected);
      const admitted: EventSummaryAdmission[] = [];
      const withdrawals = new Map<string, Awaited<ReturnType<typeof readEventPolicyLifecycle>>>();
      const bindingIds = [...new Set(sources.map((source) => source.identity.bindingId))];
      const bindings = await boundedReadMap(bindingIds, async (bindingId) => {
        try {
          return await options.authorize(request.headers, {
            actionIntentId: contractReadActions.binding,
            resourceId: bindingId,
            stepUpRequired: false,
          });
        } catch (error) {
          if (
            error instanceof ContractError &&
            ['PC-POLICY-2001', 'PC-POLICY-2004', 'PC-POLICY-2005'].includes(error.code)
          )
            return undefined;
          throw error;
        }
      });
      const bindingCache = new Map(bindingIds.map((id, index) => [id, bindings[index]]));
      for (const source of sources) {
        const binding = bindingCache.get(source.identity.bindingId);
        if (!binding) continue;
        if (!sameActor(binding)) throw new ContractError(policyErrors.unavailableAuthority);
        if (source.document.eventComposition?.kind === 'WITHDRAW') {
          try {
            withdrawals.set(
              source.versionId,
              await readEventPolicyLifecycle(options.pool, source.scope, source.versionId),
            );
          } catch (error) {
            if (
              (error instanceof ContractError &&
                ['PC-POLICY-2001', 'PC-POLICY-2003', 'PC-POLICY-2004', 'PC-POLICY-2005'].includes(
                  error.code,
                )) ||
              error instanceof ConfigurationRepositoryError ||
              error instanceof z.ZodError
            )
              continue;
            throw error;
          }
        }
        admitted.push({
          source,
          bindingAuthority: scope(
            binding.actor,
            binding.privacyDomainId,
            h,
            contractReadActions.binding,
            source.identity.bindingId,
          ).authority,
        });
      }
      const projected = await readEventSummaryMetadata(options.pool, admitted);
      const projectedIds = new Set(projected.map((item) => item.policyVersionId.slice(-36)));
      const policyIds = [
        ...new Set(
          admitted
            .filter((item) => projectedIds.has(item.source.versionId))
            .map((item) => item.source.policyId),
        ),
      ];
      const policies = await boundedReadMap(policyIds, (policyId) =>
        options.authorize(request.headers, {
          actionIntentId: participantAdministrativeReadActions.policySet,
          resourceId: policyId,
          stepUpRequired: false,
        }),
      );
      const policyCache = new Map(policyIds.map((id, index) => [id, policies[index]!]));
      const named = [];
      for (const item of admitted) {
        if (!projectedIds.has(item.source.versionId)) continue;
        const policy = policyCache.get(item.source.policyId)!;
        if (!sameActor(policy)) throw new ContractError(policyErrors.unavailableAuthority);
        named.push({
          source: item.source,
          policyAuthority: scope(
            policy.actor,
            policy.privacyDomainId,
            h,
            participantAdministrativeReadActions.policySet,
            item.source.policyId,
          ).authority,
        });
      }
      const names = await readEventSummaryNames(options.pool, named, options.moduleVerifier);
      const byId = new Map(projected.map((item) => [item.policyVersionId.slice(-36), item]));
      const results = await boundedReadMap(selected, async (item) => {
        const value = byId.get(item.versionId);
        if (!value) return undefined;
        const current = await options.authorize(request.headers, {
          actionIntentId: participantAdministrativeReadActions.policyVersion,
          resourceId: item.versionId,
          stepUpRequired: false,
        });
        if (canonicalJson(current) !== canonicalJson(item.authorization))
          throw new ContractError(policyErrors.unavailableAuthority);
        const withdrawal = withdrawals.get(item.versionId);
        const name = names.get(value.policySetId.slice(-36));
        if (!name) throw new ContractError(policyErrors.unavailableAuthority);
        return withdrawal
          ? {
              ...value,
              name,
              roleName: withdrawal.roleName,
              contractName: withdrawal.metadata.contractName,
              contractAddress: withdrawal.metadata.contractAddress,
            }
          : { ...value, name };
      });
      const items = results.filter((item) => item !== undefined);
      return reply.send({ items, omitted: ids.length - items.length });
    } catch (error) {
      return problem(reply, error, String(request.headers['x-request-id'] ?? ''));
    }
  });
}
