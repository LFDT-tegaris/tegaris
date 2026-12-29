import type { PublicApprovalScope } from './public-approval-store.js';
import { assertEventAuthoringSourceReads } from './event-authoring-authority.js';
import type { RetainedModuleReleaseVerifier } from '../domain/module-release.js';
import type { PoolClient } from 'pg';
import { authorityRoleClasses } from '../../../../packages/security-kernel/src/authority-role-classes.js';
import { readBoundAbi } from '../../../control-api/src/configuration/contract-abi/read-events.js';
import { assertAllocatedSignature } from '../../../control-api/src/configuration/platform-contract-catalogue/allocation-ceiling.js';
import { describeAbiEvents } from '../../../control-api/src/configuration/contract-abi/event-catalogue.js';
import { ConfigurationRepositoryError } from '../../../control-api/src/configuration/persistence/types.js';
import { eventPolicyAuthoringSchema, type EventPolicyAuthoring } from '../event-policy-contract.js';
import { encodeEventPredicates } from '../domain/event-predicate-codec.js';
import { ContractError, policyErrors } from '../domain/errors.js';
import { composeEventPolicy } from '../domain/event-policy-composition.js';
import { readEventAuthoringBase } from './event-authoring-base.js';
import { readEventAuthoringModules } from './event-authoring-modules.js';

/** Called after original-intent reservation, inside the governance transaction. */
export async function materializeEventPolicy(
  client: PoolClient,
  scope: PublicApprovalScope,
  policyId: string,
  input: EventPolicyAuthoring,
  verifyModules: RetainedModuleReleaseVerifier,
) {
  const parsed = eventPolicyAuthoringSchema.safeParse(input);
  if (!parsed.success)
    throw new ContractError(policyErrors.invalidInput, 'Event authoring input rejected');
  await assertEventAuthoringSourceReads(client, scope, parsed.data);
  const role = await client.query(
    `select role_id from control.authority_role where participant_id=$1 and role_id=$2
      and state='ACTIVE' and role_class=$3 for share`,
    [scope.participantId, input.roleId, authorityRoleClasses.runtime],
  );
  if (role.rowCount !== 1)
    throw new ContractError(policyErrors.unavailableAuthority, 'Current runtime role unavailable');
  const bindingId = input.runtimeBindingId.slice(-36);
  let binding;
  try {
    binding = await readBoundAbi(client, { ...scope, runtimeBindingId: bindingId }, true);
    for (const event of input.events)
      await assertAllocatedSignature(
        client,
        { ...scope, runtimeBindingId: bindingId },
        'EVENT',
        event.signature,
      );
  } catch (error) {
    if (error instanceof ConfigurationRepositoryError)
      throw new ContractError(policyErrors.invalidSemantics, 'Bound event source unavailable');
    throw error;
  }
  if (binding.revision !== input.bindingRevision || binding.abi_digest !== input.abiDigest)
    throw new ContractError(policyErrors.invalidSemantics, 'Bound event source changed');
  const descriptors = describeAbiEvents(binding.canonical_abi);
  const events = input.events.map((event) => {
    const descriptor = descriptors.find((descriptor) => descriptor.signature === event.signature);
    if (!descriptor || descriptor.unsupportedReason !== null)
      throw new ContractError(policyErrors.invalidSemantics, 'Event layout unsupported');
    const filter = encodeEventPredicates({
      canonicalAbi: binding.canonical_abi,
      eventSignature: event.signature,
      predicates: event.predicates,
      ...(event.fromBlock === undefined ? {} : { fromBlock: event.fromBlock }),
      ...(event.toBlock === undefined ? {} : { toBlock: event.toBlock }),
    });
    return {
      signature: descriptor.signature,
      fields: descriptor.inputs.map((input) => `inputs[${input.inputIndex}]`),
      filter,
    };
  });
  const base = await readEventAuthoringBase(client, scope, input.predecessor);
  const moduleBindings = await readEventAuthoringModules(client, base, verifyModules);
  return composeEventPolicy({
    policyId,
    base,
    moduleBindings,
    predecessor: input.predecessor,
    runtimeBindingId: bindingId,
    bindingRevision: input.bindingRevision,
    abiDigest: input.abiDigest,
    roleId: input.roleId,
    events,
  });
}
