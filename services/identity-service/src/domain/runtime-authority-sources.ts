/** Typed owning-query projections; no raw credential secrets are selected. */
export type SourceValue =
  | null
  | boolean
  | number
  | string
  | readonly SourceValue[]
  | {
      readonly [key: string]: SourceValue;
    };
export interface AuthoritySource {
  readonly id: string;
  readonly principalId: string;
  readonly parentId: string | null;
  readonly parentKind: 'ASSIGNMENT' | 'DELEGATION' | null;
  readonly envelopeId: string | null;
  readonly roleId: string | null;
  readonly source: { readonly [key: string]: SourceValue };
}
export interface PrincipalSource {
  readonly id: string;
  readonly kind: string;
  readonly source: { readonly [key: string]: SourceValue };
}
export interface CredentialSource {
  readonly principalId: string;
  readonly workloadId: string;
  readonly source: { readonly [key: string]: SourceValue };
}

export interface WalletBindingSource {
  readonly principalId: string;
  readonly source: { readonly [key: string]: SourceValue };
}
export interface HumanMembershipSource {
  readonly principalId: string;
  readonly identitySubjectId: string;
  readonly source: { readonly [key: string]: SourceValue };
}
export interface RuntimeRoleSource {
  readonly roleId: string;
  readonly source: { readonly [key: string]: SourceValue };
}
