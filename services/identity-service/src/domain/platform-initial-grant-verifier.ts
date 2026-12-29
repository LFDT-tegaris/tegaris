import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import type { PoolClient } from 'pg';
import { evidenceKeyId } from '../../../../packages/security-kernel/src/business-transition/cose.js';
import { IdentityKernelError } from './identity-errors.js';
import {
  decodePlatformSuperAdminGrant,
  verifyPlatformSuperAdminGrant,
} from './platform-super-admin-grant.js';
import {
  encodeInitialPlatformTrust,
  initialPlatformTrustSchema,
  verifyInitialPlatformTrust,
} from './platform-initial-trust.js';
import {
  initialAuthorityLifetimeMs,
  readInitialProvisioningPolicy,
  type PlatformProvisioningPolicy,
} from './platform-provisioning-policy.js';
import { platformProvisioningResourceScope } from './platform-provisioning-scope.js';

const denied = () => new IdentityKernelError('PC-AUTH-0002');
const hash = (value: Buffer) => createHash('sha256').update(value).digest();

/** A local initial grant is only usable while its exact signed bytes and
 * database projection still agree. Ordinary governed grants remain separate. */
export async function verifyCurrentInitialPlatformGrant(
  client: PoolClient,
  input: {
    participantId: string;
    principalId: string;
    envelopeId: string;
    assignmentId: string;
    trustKeyFile?: string;
    scopedRead?: boolean;
  },
): Promise<{ policy: PlatformProvisioningPolicy | undefined; policyDigest: string } | undefined> {
  const records = await client.query<{
    representation: string;
    platform_context_id: string | null;
    platform_authority_epoch: string | null;
    participant_epoch: string;
    principal_epoch: string;
    principal_id: string | null;
    authority_epoch: string;
    delegation_epoch: string;
    semantic_cbor: Buffer;
    semantic_digest: Buffer;
    cose_sign1: Buffer;
    privacy_domain_ids: string[];
    action_intent_ids: string[];
    runtime_capability_ids: string[];
    resource_ids: string[];
    risk_classes: string[];
    maker_checker_required: boolean;
    step_up_required: boolean;
    onward_delegation_depth: number;
    valid_from: Date;
    valid_until: Date | null;
    assignment_principal: string;
    assignment_envelope: string;
    assignment_digest: Buffer;
    assignment_privacy: string[];
    assignment_actions: string[];
    assignment_runtime: string[];
    assignment_resources: string[];
    assignment_risks: string[];
    assignment_maker_checker: boolean;
    assignment_step_up: boolean;
    assignment_depth: number;
    assignment_valid_from: Date;
    assignment_valid_until: Date | null;
    assignment_role: string | null;
    assignment_group: string | null;
    assignment_delegation_epoch: string;
  }>(
    `select e.representation,e.platform_context_id,e.platform_authority_epoch::text,
      p.authority_epoch::text principal_epoch,pt.authority_epoch::text participant_epoch,
      e.principal_id,e.authority_epoch::text,e.delegation_epoch::text,
      e.semantic_cbor,e.semantic_digest,e.cose_sign1,e.privacy_domain_ids,e.action_intent_ids,e.runtime_capability_ids,
      e.resource_ids,e.risk_classes,e.maker_checker_required,e.step_up_required,e.onward_delegation_depth,e.valid_from,e.valid_until,
      a.principal_id assignment_principal,a.authority_envelope_id assignment_envelope,a.scope_digest assignment_digest,
      a.privacy_domain_ids assignment_privacy,a.action_intent_ids assignment_actions,a.runtime_capability_ids assignment_runtime,
      a.resource_ids assignment_resources,a.risk_classes assignment_risks,a.maker_checker_required assignment_maker_checker,
      a.step_up_required assignment_step_up,a.onward_delegation_depth assignment_depth,lower(a.valid_during) assignment_valid_from,
      upper(a.valid_during) assignment_valid_until,a.role_id assignment_role,a.authority_group_id assignment_group,
      a.delegation_epoch::text assignment_delegation_epoch
     from control.authority_envelope e join control.assignment a on a.participant_id=e.participant_id
      and a.authority_envelope_id=e.authority_envelope_id
     join control.principal p on p.participant_id=a.participant_id and p.principal_id=a.principal_id
     join control.participant pt on pt.participant_id=e.participant_id
     where e.participant_id=$1 and e.authority_envelope_id=$2 and a.assignment_id=$3`,
    [input.participantId, input.envelopeId, input.assignmentId],
  );
  if (records.rowCount !== 1) throw denied();
  const row = records.rows[0]!;
  const provisioningScope = platformProvisioningResourceScope;
  const hasProvisioningScope =
    row.resource_ids.includes(provisioningScope) ||
    row.assignment_resources.includes(provisioningScope);
  if (row.representation !== 'LEGACY' || !row.platform_context_id) {
    if (hasProvisioningScope) throw denied();
    return;
  }
  if (!input.scopedRead) await client.query('set local role openpc_platform_initial_runtime');
  const roots = await client.query<{
    document: unknown;
    semantic_cbor: Buffer;
    semantic_digest: Buffer;
    cose_sign1: Buffer;
    state: string;
    credential_id: string | null;
  }>(
    `select i.document,i.semantic_cbor,i.semantic_digest,i.cose_sign1,i.state,o.credential_id
     from control.platform_initial_installation i left join control.platform_initial_operator o
      on o.installation_id=i.installation_id and o.participant_id=i.participant_id and o.principal_id=$3 and o.state='ENROLLED'
     where i.participant_id=$1 and i.platform_context_id=$2`,
    [input.participantId, row.platform_context_id, input.principalId],
  );
  if (!input.scopedRead) await client.query('reset role');
  if (roots.rowCount === 0) {
    // A provisioning-scope grant is never an ordinary legacy grant. If its
    // installation is missing or hidden, fail closed instead of skipping its signature check.
    if (hasProvisioningScope) throw denied();
    return;
  }
  if (roots.rowCount !== 1 || !input.trustKeyFile) throw denied();
  const root = roots.rows[0]!;
  const parsedTrust = initialPlatformTrustSchema.safeParse(root.document);
  if (!parsedTrust.success) throw denied();
  const trust = parsedTrust.data;
  const encodedTrust = encodeInitialPlatformTrust(trust);
  const installationKey = await readFile(input.trustKeyFile).catch(() => undefined);
  if (
    !installationKey ||
    root.state !== 'ACTIVE' ||
    !root.credential_id ||
    !trust.operators.some((operator) => operator.principalId === input.principalId) ||
    !root.semantic_cbor.equals(encodedTrust) ||
    !root.semantic_digest.equals(hash(encodedTrust)) ||
    !verifyInitialPlatformTrust(trust, installationKey, root.cose_sign1)
  )
    throw denied();
  const publicKey = await readFile(
    join(dirname(input.trustKeyFile), 'platform_initial_grant_public_key'),
  ).catch(() => undefined);
  if (
    !publicKey ||
    trust.platformGrantSignerKeyId !== evidenceKeyId(publicKey) ||
    !row.semantic_digest.equals(hash(row.semantic_cbor))
  )
    throw denied();
  let grant;
  try {
    grant = decodePlatformSuperAdminGrant(row.semantic_cbor);
  } catch {
    throw denied();
  }
  const credential = await client.query(
    `select 1 from control.credential where participant_id=$1 and principal_id=$2 and credential_id=$3
      and credential_epoch=$4 and kind='WEBAUTHN' and state='ACTIVE' and valid_from<=clock_timestamp()
      and (valid_until is null or valid_until>clock_timestamp())`,
    [input.participantId, input.principalId, grant.credentialId, grant.credentialEpoch],
  );
  if (credential.rowCount !== 1) throw denied();
  const expectedActions = trust.actionIntentIds,
    expectedPrivacy = [grant.privacyDomainId];
  const expectedResources = [trust.resourceScope],
    expectedRisks = ['HIGH', 'LOW', 'STANDARD'];
  if (
    !verifyPlatformSuperAdminGrant(grant, publicKey, row.cose_sign1) ||
    grant.installationId !== trust.installationId ||
    grant.installationDigest !== `sha256:${root.semantic_digest.toString('hex')}` ||
    grant.platformContextId !== trust.platformContextId ||
    grant.authorityClass !== trust.authorityClass ||
    grant.participantId !== input.participantId ||
    grant.privacyDomainId !== trust.privacyDomainId ||
    grant.principalId !== input.principalId ||
    grant.credentialId !== root.credential_id ||
    row.participant_epoch !== grant.participantEpoch ||
    row.principal_epoch !== grant.principalEpoch ||
    row.authority_epoch !== grant.principalEpoch ||
    row.platform_authority_epoch !== grant.platformAuthorityEpoch ||
    grant.envelopeId !== input.envelopeId ||
    grant.assignmentId !== input.assignmentId ||
    grant.validUntilMs !== trust.issuedAtMs + initialAuthorityLifetimeMs ||
    grant.validFromMs < trust.issuedAtMs ||
    row.principal_id !== grant.principalId ||
    row.assignment_principal !== grant.principalId ||
    row.assignment_envelope !== grant.envelopeId ||
    row.valid_from.getTime() !== grant.validFromMs ||
    row.valid_until?.getTime() !== grant.validUntilMs ||
    row.assignment_valid_from.getTime() !== grant.validFromMs ||
    row.assignment_valid_until?.getTime() !== grant.validUntilMs ||
    !row.assignment_digest.equals(row.semantic_digest) ||
    row.delegation_epoch !== '0' ||
    row.assignment_delegation_epoch !== '0' ||
    row.assignment_role !== null ||
    row.assignment_group !== null ||
    row.onward_delegation_depth !== 0 ||
    row.assignment_depth !== 0 ||
    !row.maker_checker_required ||
    !row.step_up_required ||
    !row.assignment_maker_checker ||
    !row.assignment_step_up ||
    !isDeepStrictEqual(row.privacy_domain_ids, expectedPrivacy) ||
    !isDeepStrictEqual(row.assignment_privacy, expectedPrivacy) ||
    !isDeepStrictEqual(row.action_intent_ids, expectedActions) ||
    !isDeepStrictEqual(row.assignment_actions, expectedActions) ||
    !isDeepStrictEqual(row.resource_ids, expectedResources) ||
    !isDeepStrictEqual(row.assignment_resources, expectedResources) ||
    !isDeepStrictEqual(row.risk_classes, expectedRisks) ||
    !isDeepStrictEqual(row.assignment_risks, expectedRisks) ||
    row.runtime_capability_ids.length !== 0 ||
    row.assignment_runtime.length !== 0
  )
    throw denied();
  const provisioning = await readInitialProvisioningPolicy(input.trustKeyFile, trust);
  return {
    policy:
      provisioning?.digest === grant.provisioningPolicyDigest ? provisioning.policy : undefined,
    policyDigest: grant.provisioningPolicyDigest,
  };
}
