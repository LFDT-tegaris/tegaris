import type { PoolClient } from 'pg';
import { AuthorityFenceError } from '../../../identity-service/src/db/authority-fence.js';
import { readEnvelopeCreation } from '../../../identity-service/src/db/identity-envelope-readback.js';
import {
  envelopeSigningScope,
  inEnvelopeSigningScope,
} from '../../../identity-service/src/db/identity-envelope-target-signing.js';
import type { EnvelopeGovernanceScope } from '../../../identity-service/src/db/identity-envelope-proposal.js';
import type { EnvelopeRow } from '../domain/authority-records.js';

/** Only the target of the issuer-owned, committed activation is selected.
 * Caller authorization precedes this read; the journal supplies no permission. */
export async function readActivatedEnvelopeTarget(
  client: PoolClient,
  owner: EnvelopeGovernanceScope,
  envelopeId: string,
) {
  const { stored } = await readEnvelopeCreation(client, owner, envelopeId);
  const journal = await client.query<{ cose: Buffer }>(
    `select cose_sign1 as cose from control.identity_envelope_activation
    where participant_id=$1 and privacy_domain_id=$2 and envelope_id=$3 and proposal_digest=$4
      and state='COMMITTED' and row_version=4`,
    [owner.participantId, owner.privacyDomainId, envelopeId, stored.digest],
  );
  if (journal.rowCount !== 1 || !journal.rows[0]?.cose.length) throw new AuthorityFenceError();
  const target = envelopeSigningScope(owner, stored);
  return inEnvelopeSigningScope(client, owner, target, async () => {
    const result = await client.query<EnvelopeRow>(
      `select * from control.authority_envelope
      where participant_id=$1 and authority_envelope_id=$2 and state='ACTIVE' and row_version=4
        and issuer_participant_id=$3 and issuer_privacy_domain_id=$4 and semantic_digest=$5 and cose_sign1=$6`,
      [
        target.participantId,
        envelopeId,
        owner.participantId,
        owner.privacyDomainId,
        stored.digest,
        journal.rows[0]!.cose,
      ],
    );
    if (result.rowCount !== 1 || !result.rows[0]) throw new AuthorityFenceError();
    return result.rows[0];
  });
}
