import type { PoolClient } from 'pg';
import { ContractError, policyErrors } from '../domain/errors.js';
import { validatePolicySemantics } from '../domain/policy-semantics.js';
import { isPolicySemanticSchemaDigest } from '../domain/policy-semantic-schema.js';

/** Fence the signed event edit against the exact target policy source. Original
 * activation continuation/refresh can already have installed this same release;
 * neither case permits overwriting a different, intervening source. */
export async function assertEventCompositionActivation(
  client: PoolClient,
  scope: { participantId: string; privacyDomainId: string },
  release: {
    policyId: string;
    policyVersionId: string;
    manifestDigest: Buffer;
    schemaDigest: Buffer;
  },
  targets: readonly { policyGenerationDigest: string | null }[],
) {
  if (!isPolicySemanticSchemaDigest(release.schemaDigest)) return;
  const selected = await client.query<{ semanticCbor: Buffer; semanticDigest: Buffer }>(
    `select semantic_cbor as "semanticCbor",semantic_digest as "semanticDigest"
       from control.policy_version where participant_id=$1 and privacy_domain_id=$2 and policy_version_id=$3`,
    [scope.participantId, scope.privacyDomainId, release.policyVersionId],
  );
  const row = selected.rows[0];
  if (selected.rowCount !== 1 || !row)
    throw new ContractError(policyErrors.invalidSemantics, 'Event version source unavailable');
  const source = validatePolicySemantics(Array.from(row.semanticCbor), 'DECODE_SEMANTICS');
  if (!source.digest.equals(row.semanticDigest))
    throw new ContractError(policyErrors.invalidSemantics, 'Event version identity changed');
  const composition = source.document.eventComposition;
  if (!composition) return;
  if (composition.ownerPolicyId !== release.policyId)
    throw new ContractError(policyErrors.invalidSemantics, 'Event composition owner mismatch');
  const candidateDigest = `sha256:${release.manifestDigest.toString('hex')}`;
  const prior = composition.predecessor;
  if (
    targets.some(
      (target) =>
        target.policyGenerationDigest !== candidateDigest &&
        target.policyGenerationDigest !== (prior?.generationDigest ?? null),
    )
  )
    throw new ContractError(
      policyErrors.invalidSemantics,
      'Target policy changed; review a successor from its current source',
    );
  if (prior && targets.some((target) => target.policyGenerationDigest !== candidateDigest)) {
    const current = await client.query(
      `select 1 from control.policy_generation where participant_id=$1 and privacy_domain_id=$2
        and policy_generation_id=$3 and generation_digest=$4 and policy_version_id=$5
        and state='ACTIVE' and active for share`,
      [
        scope.participantId,
        scope.privacyDomainId,
        prior.generationId,
        Buffer.from(prior.generationDigest.slice(7), 'hex'),
        prior.policyVersionId,
      ],
    );
    if (current.rowCount !== 1)
      throw new ContractError(
        policyErrors.invalidSemantics,
        'Event predecessor is no longer current',
      );
  }
}
