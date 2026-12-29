/** Management authority to admit an explicit terminal runtime bound. This
 * operation never supplies an actor's runtime assignment or policy permission. */
export const runtimeCeilingOperation = Object.freeze({
  catalogOperationId: 'CFG-OP-ADMIT-RUNTIME-CEILING',
  actionIntentId: 'ACT-PARTICIPANTS_UPDATE_RESOURCE-V1',
  resourceType: 'participant',
  operationClass: 'UPDATE',
  makerCheckerRequired: true,
  stepUpRequired: true,
  aggregateType: 'runtime-ceiling',
} as const);
