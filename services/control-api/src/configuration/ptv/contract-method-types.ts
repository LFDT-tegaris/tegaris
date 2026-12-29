import type { PtvFactAdmissionProfile } from './fact-profile.js';
import type { PtvRecipientPolicy } from './recipient-policy.js';
export interface ContractMethodPolicyRecord {
  readonly contractMethodPolicyId: string;
  readonly runtimeBindingId: string;
  readonly abiArtifactId: string;
  readonly canonicalSignature: string;
  readonly selector: string;
  readonly effect: string;
  readonly requiredRoles: readonly string[];
  readonly approvalRequirement: string;
  readonly mfaRequirement: string;
  readonly environments: readonly string[];
  readonly argumentRuleVersionId: string | null;
  readonly rpcMethodPolicyDigest: string;
  readonly nestedCallSetDigest: string;
  readonly ptvRecipientPolicy: PtvRecipientPolicy | null;
  readonly ptvFactAdmissionProfile: PtvFactAdmissionProfile | null;
  readonly state: string;
  readonly policyGenerationDigest: string | null;
  readonly revision: string;
  readonly createdAt: string;
}
