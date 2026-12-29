import { contractReadActions } from '../../../../../packages/security-kernel/src/contract-read-actions.js';

/** Source for the forward, data-only catalogue-read registration migration. */
export function contractBindingCatalogueRegistrationSql(): string {
  return `-- Contract binding discovery only; no runtime grant or existing authority is changed.
DO $contract_binding_catalogue_read$
DECLARE
  registered_action constant text := '${contractReadActions.bindings}';
  registered_resource constant text := 'contract-runtime-bindings';
BEGIN
  INSERT INTO control.action_intent
    (action_intent_id,resource_type,operation_class,risk_class,
     maker_checker_required,step_up_required,idempotency_required,
     existence_disclosure,payload_disclosure,evidence_class)
  VALUES (registered_action,registered_resource,'READ','LOW',false,false,false,
          'AUTHORIZED_ONLY','AUTHORIZED_FULL','RUNTIME_CONFIGURATION_READ')
  ON CONFLICT DO NOTHING;
  IF NOT EXISTS (
    SELECT 1 FROM control.action_intent WHERE
      (action_intent_id,resource_type,operation_class,risk_class,
       maker_checker_required,step_up_required,idempotency_required,
       existence_disclosure,payload_disclosure,evidence_class) =
      (registered_action,registered_resource,'READ','LOW',false,false,false,
       'AUTHORIZED_ONLY','AUTHORIZED_FULL','RUNTIME_CONFIGURATION_READ')
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P0001',
      MESSAGE='CONTRACT-CATALOGUE-ACTION-REGISTRATION-MISMATCH';
  END IF;
END
$contract_binding_catalogue_read$;
`;
}

/** ABI discovery registration; does not grant any caller read authority. */
export function abiCatalogueRegistrationSql(): string {
  return `-- ABI reuse discovery only; no runtime grant or existing authority is changed.
DO $abi_catalogue_read$
DECLARE
  registered_action constant text := '${contractReadActions.abis}';
  registered_resource constant text := 'abi-artifacts';
BEGIN
  INSERT INTO control.action_intent
    (action_intent_id,resource_type,operation_class,risk_class,
     maker_checker_required,step_up_required,idempotency_required,
     existence_disclosure,payload_disclosure,evidence_class)
  VALUES (registered_action,registered_resource,'READ','LOW',false,false,false,
          'AUTHORIZED_ONLY','AUTHORIZED_FULL','RUNTIME_CONFIGURATION_READ')
  ON CONFLICT DO NOTHING;
  IF NOT EXISTS (
    SELECT 1 FROM control.action_intent WHERE
      (action_intent_id,resource_type,operation_class,risk_class,
       maker_checker_required,step_up_required,idempotency_required,
       existence_disclosure,payload_disclosure,evidence_class) =
      (registered_action,registered_resource,'READ','LOW',false,false,false,
       'AUTHORIZED_ONLY','AUTHORIZED_FULL','RUNTIME_CONFIGURATION_READ')
  ) THEN
    RAISE EXCEPTION USING ERRCODE='P0001',
      MESSAGE='ABI-CATALOGUE-ACTION-REGISTRATION-MISMATCH';
  END IF;
END
$abi_catalogue_read$;
`;
}

/** Register discovery actions only; live Foundation/Participant authority remains required. */
export function contractAdministrationCatalogueRegistrationSql(): string {
  return [
    [contractReadActions.logicalContracts, 'logical-contract-assets'],
    [contractReadActions.methods, 'contract-method-policies'],
  ]
    .map(
      ([action, resource]) => `DO $contract_administration_catalogue$
BEGIN
  INSERT INTO control.action_intent
    (action_intent_id,resource_type,operation_class,risk_class,maker_checker_required,
     step_up_required,idempotency_required,existence_disclosure,payload_disclosure,evidence_class)
  VALUES ('${action}','${resource}','READ','LOW',false,false,false,
          'AUTHORIZED_ONLY','AUTHORIZED_FULL','RUNTIME_CONFIGURATION_READ') ON CONFLICT DO NOTHING;
  IF NOT EXISTS (SELECT 1 FROM control.action_intent WHERE
    (action_intent_id,resource_type,operation_class,risk_class,maker_checker_required,
     step_up_required,idempotency_required,existence_disclosure,payload_disclosure,evidence_class) =
    ('${action}','${resource}','READ','LOW',false,false,false,
     'AUTHORIZED_ONLY','AUTHORIZED_FULL','RUNTIME_CONFIGURATION_READ')) THEN
    RAISE EXCEPTION USING ERRCODE='P0001', MESSAGE='CONTRACT-CATALOGUE-ACTION-REGISTRATION-MISMATCH';
  END IF;
END $contract_administration_catalogue$;`,
    )
    .join('\n');
}
