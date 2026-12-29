import { isDeepStrictEqual } from 'node:util';
import type { PoolClient } from 'pg';
import { contractReadActions } from '../../../../packages/security-kernel/src/contract-read-actions.js';
import { PolicyDocumentRejection } from '../domain/errors.js';
import { validatePolicySemantics } from '../domain/policy-semantics.js';
import { readEventAuthoringBase } from './event-authoring-base.js';
import { assertEventAuthoringSourceReads } from './event-authoring-authority.js';
import type { PublicApprovalScope } from './public-approval-store.js';
import { resourceReadAuthoritySql } from './resource-read-authority.js';

// Ordinary edits inherit every Event owner, including roles authored before
// the latest composition. Only Event authoring can change those contributions.
export async function eventPreservingSuccessor(
  client: PoolClient,
  scope: PublicApprovalScope,
  policyId: string,
  input: unknown,
) {
  const candidate = validatePolicySemantics(input).document;
  const composition = candidate.eventComposition;
  if (
    composition?.ownerPolicyId !== policyId ||
    composition.kind !== 'UPSERT' ||
    !composition.identity ||
    !composition.predecessor
  )
    throw new PolicyDocumentRejection();
  const { predecessor } = composition;
  await assertEventAuthoringSourceReads(client, scope, {
    runtimeBindingId: composition.identity.runtimeBindingId,
    predecessor,
  });
  const base = await readEventAuthoringBase(client, scope, predecessor);
  if (!base.eventComposition || base.eventComposition.ownerPolicyId !== policyId)
    throw new PolicyDocumentRejection();
  const inherited = { ...base, eventComposition: { ...base.eventComposition, predecessor } };
  const frozen = (doc: typeof candidate) => ({
    ...doc,
    contractPolicies: undefined,
    rpcPolicies: doc.rpcPolicies.filter(
      (p) =>
        p.eventScope ||
        p.rules.some((rule) =>
          ['eth_getLogs', 'eth_subscribe', 'eth_unsubscribe'].includes(rule.method),
        ),
    ),
    visibilityPolicies: doc.visibilityPolicies?.filter(
      (p) => p.ownerPolicyId || !['TRANSACTION_READ', 'RECEIPT_READ'].includes(p.purpose),
    ),
  });
  if (!isDeepStrictEqual(frozen(inherited), frozen(candidate))) throw new PolicyDocumentRejection();

  // Preserve the link between the executable WRITE and its approved PTV
  // source. A coverage upgrade has its own stricter equivalence check below.
  const sources = (doc: typeof candidate) => doc.contractPolicies.filter((ref) => ref.ptvSource);
  const before = sources(base);
  const after = sources(candidate);
  if (isDeepStrictEqual(before, after)) {
    const methods = [...base.contractPolicies, ...candidate.contractPolicies].filter(
      (ref) =>
        !(
          base.contractPolicies.some((old) => isDeepStrictEqual(old, ref)) &&
          candidate.contractPolicies.some((next) => isDeepStrictEqual(next, ref))
        ),
    );
    if (methods.length) {
      const ids = [...new Set(methods.map((ref) => ref.contractMethodPolicyId))];
      const selected = await client.query(
        `select m.contract_method_policy_id as id, m.revision::text as revision
           from control.contract_method_policy m
          where m.participant_id=$1 and m.privacy_domain_id=$2
            and m.contract_method_policy_id=any($3::uuid[]) and m.state='ACTIVE'
            and m.effect in ('READ','WRITE') and m.ptv_recipient_policy is null
            and ${resourceReadAuthoritySql(contractReadActions.method, 'm.contract_method_policy_id')}
          order by m.contract_method_policy_id for share of m`,
        [
          scope.participantId,
          scope.privacyDomainId,
          ids,
          scope.principalId,
          scope.authority.sessionId,
        ],
      );
      if (
        !methods.every((ref) =>
          selected.rows.some(
            (row) => row.id === ref.contractMethodPolicyId && row.revision === ref.revision,
          ),
        )
      )
        throw new PolicyDocumentRejection();
    }
    return candidate;
  }
  const changes = base.contractPolicies.flatMap((ref, index) => {
    const next = candidate.contractPolicies[index]?.ptvSource;
    return ref.ptvSource &&
      next &&
      next.contractMethodPolicyId !== ref.ptvSource.contractMethodPolicyId
      ? [{ index, old: ref.ptvSource, next }]
      : [];
  });
  const change = changes[0];
  if (changes.length !== 1 || !change) throw new PolicyDocumentRejection();
  const expected = {
    ...inherited,
    contractPolicies: base.contractPolicies.map((ref, index) =>
      index === change.index ? { ...ref, ptvSource: change.next } : ref,
    ),
  };
  if (!isDeepStrictEqual(expected, candidate)) throw new PolicyDocumentRejection();
  const result = await client.query(
    `select m.contract_method_policy_id as id, m.revision::text as revision,
            m.ptv_fact_admission_profile->'version' as version,
            m.ptv_fact_admission_profile-'version' as profile,
            to_jsonb(m)-array['contract_method_policy_id','created_at','revision',
              'policy_generation_digest','ptv_fact_admission_profile'] as rules
       from control.contract_method_policy m
      where m.participant_id=$1 and m.privacy_domain_id=$2 and m.contract_method_policy_id=any($3::uuid[])
        and m.state='ACTIVE' and m.effect='WRITE' and m.ptv_recipient_policy is not null
        and ${resourceReadAuthoritySql(contractReadActions.method, 'm.contract_method_policy_id')}
      order by m.contract_method_policy_id for share of m`,
    [
      scope.participantId,
      scope.privacyDomainId,
      [change.old.contractMethodPolicyId, change.next.contractMethodPolicyId],
      scope.principalId,
      scope.authority.sessionId,
    ],
  );
  const [old, next] = [change.old, change.next].map((ref) =>
    result.rows.find(
      (row) => row.id === ref.contractMethodPolicyId && row.revision === ref.revision,
    ),
  );
  if (
    old?.version !== 1 ||
    next?.version !== 2 ||
    !isDeepStrictEqual(old.rules, next.rules) ||
    !isDeepStrictEqual(old.profile, next.profile)
  )
    throw new PolicyDocumentRejection();
  return expected;
}
