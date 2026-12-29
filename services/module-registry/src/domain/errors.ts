export const policyRejectionReasons = {
  moduleLineageUnavailable: 'MODULE_SUCCESSOR_LINEAGE_UNAVAILABLE',
} as const;
export type PolicyRejectionReason =
  (typeof policyRejectionReasons)[keyof typeof policyRejectionReasons];

export type ModuleErrorCode =
  `PC-MODULE-${7000 | 7001 | 7002 | 7003 | 7004 | 7005 | 7006 | 7007 | 7008 | 7009}`;
/** Canonical wire values shared by the touched module owners. */
export const moduleErrors = Object.freeze({
  invalidInput: 'PC-MODULE-7000',
  unavailableDependency: 'PC-MODULE-7001',
  incompatibleRelease: 'PC-MODULE-7003',
  untrustedEvidence: 'PC-MODULE-7008',
  staleState: 'PC-MODULE-7009',
} as const satisfies Readonly<Record<string, ModuleErrorCode>>);

export const policyErrors = Object.freeze({
  invalidInput: 'PC-POLICY-2000',
  invalidSemantics: 'PC-POLICY-2003',
  unavailableAuthority: 'PC-POLICY-2004',
  capacityExceeded: 'PC-POLICY-2005',
} as const);

export type PolicyErrorCode = `PC-POLICY-${2000 | 2001 | 2002 | 2003 | 2004 | 2005}`;

/** Only exhausted, known-aborted PostgreSQL serialization/deadlock attempts. */
export class PolicyTransactionConflict extends Error {
  constructor() {
    super('Policy transaction conflict');
    this.name = 'PolicyTransactionConflict';
  }
}

/** Identity transport failure does not establish an authorization decision. */
export class PolicyIdentityUnavailable extends Error {
  constructor() {
    super('Identity authorization unavailable');
    this.name = 'PolicyIdentityUnavailable';
  }
}

export class ContractError extends Error {
  constructor(
    readonly code: ModuleErrorCode | PolicyErrorCode,
    readonly detail?: string,
    readonly rejectionReason?: PolicyRejectionReason,
  ) {
    super(code);
    this.name = 'ContractError';
  }
}

/** A semantic document rejected before creation. Only the transaction owner can
 * attest a confirmed pre-COMMIT rollback; transport errors never establish it. */
export class PolicyDocumentRejection extends ContractError {
  constructor(
    readonly rollbackConfirmed = false,
    reason?: PolicyRejectionReason,
  ) {
    super(policyErrors.invalidSemantics, undefined, reason);
    this.name = 'PolicyDocumentRejection';
  }
}
