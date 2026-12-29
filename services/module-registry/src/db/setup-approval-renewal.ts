import { configurationMutationOperation } from '../../../../packages/security-kernel/src/configuration-operations.js';
import {
  moduleRegistrationOperation,
  moduleLifecycleOperations,
} from '../../../../packages/security-kernel/src/module-mutation-operations.js';

const operations = [
  moduleRegistrationOperation,
  moduleLifecycleOperations.find((operation) => operation.catalogOperationId === 'MOD-OP-INSTALL')!,
  ...(
    [
      'CFG-OP-CREATE-PROVIDER-PROFILE',
      'CFG-OP-CREATE-ABI-ARTIFACT',
      'CFG-OP-CREATE-LOGICAL-CONTRACT',
      'CFG-OP-CREATE-RUNTIME-BINDING',
      'CFG-OP-CREATE-METHOD-POLICY',
    ] as const
  ).map(configurationMutationOperation),
];
export function isSetupRenewalOperation(value: {
  catalogOperationId: string;
  actionIntentId: string;
  resourceType: string;
  operationClass: string;
}) {
  return operations.some(
    (operation) =>
      operation.catalogOperationId === value.catalogOperationId &&
      operation.actionIntentId === value.actionIntentId &&
      operation.resourceType === value.resourceType &&
      operation.operationClass === value.operationClass,
  );
}
/** Closed owner identifiers only; caller data remains parameterized. */
export function setupRenewalOperationSql(alias: 'c' | 'old_attempt' | 'NEW') {
  if (!['c', 'old_attempt', 'NEW'].includes(alias))
    throw new Error('Invalid setup renewal SQL alias');
  const tuples = operations
    .map(
      (operation) =>
        `('${operation.catalogOperationId}','${operation.actionIntentId}','${operation.resourceType}','${operation.operationClass}')`,
    )
    .join(',');
  return `(${alias}.catalog_operation_id,${alias}.action_intent_id,${alias}.resource_type,${alias}.operation_class) IN (${tuples})`;
}
/** Eligibility is not authority: mutation still fences current grants and proves no effect. */
export function setupSessionChangeSql(mode: 'READ' | 'INSERT' | 'AUTHORIZE') {
  const c = mode === 'INSERT' ? 'old_attempt' : 'c';
  const principal = mode === 'AUTHORIZE' ? '$5' : mode === 'READ' ? '$9' : 'NEW.maker_principal_id';
  const session = mode === 'AUTHORIZE' ? '$6' : mode === 'READ' ? '$10' : 'NEW.maker_session_id';
  const epoch = mode === 'AUTHORIZE' ? '$7' : mode === 'READ' ? '$11' : 'NEW.maker_session_epoch';
  const approval =
    mode === 'AUTHORIZE' ? '$3' : mode === 'READ' ? '$8' : 'NEW.predecessor_approval_id';
  return `(${setupRenewalOperationSql(c)} AND ${c}.maker_principal_id=${principal}
    AND (${c}.maker_session_id,${c}.maker_session_epoch) IS DISTINCT FROM (${session}::uuid,${epoch}::bigint)
    AND ${c}.state='APPROVAL_REQUESTED' AND ${c}.consumed_operation_id IS NULL
    AND NOT EXISTS(SELECT 1 FROM control.mutation_candidate child WHERE child.predecessor_candidate_id=${c}.mutation_candidate_id)
    AND EXISTS(SELECT 1 FROM control.approval_request pending WHERE pending.participant_id=${c}.participant_id
      AND pending.privacy_domain_id=${c}.privacy_domain_id AND pending.approval_request_id=${approval}
      AND pending.subject_type='CONFIGURATION_CANDIDATE' AND pending.subject_id=${c}.mutation_candidate_id
      AND pending.subject_digest=${c}.candidate_digest AND pending.subject_version=${c}.expected_revision
      AND pending.maker_principal_id=${principal} AND pending.state='OPEN'
      AND NOT EXISTS(SELECT 1 FROM control.approval_decision_record decision WHERE decision.participant_id=pending.participant_id
        AND decision.privacy_domain_id=pending.privacy_domain_id AND decision.approval_request_id=pending.approval_request_id)))`;
}
