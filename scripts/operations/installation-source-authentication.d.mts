export type OperationsSourceProfile = 'local' | 'development' | 'test' | 'staging' | 'production';
export interface OperationsSourceCustody {
  readonly version: 1;
  readonly receiptId: string;
  readonly archiveDigest: string;
  readonly manifestHex: string;
  readonly schemaHex: string;
  readonly profileHex: string;
}
export interface OperationsSourceIdentity {
  readonly receiptId: string;
  readonly archiveDigest: string;
  readonly manifestDigest: string;
  readonly profile: OperationsSourceProfile;
  readonly configurationSchemaDigest: string;
  readonly namedProfileDigest: string;
}
export const operationsSourceAnchor: Readonly<{
  receiptId: string;
  packageId: string;
  archiveDigest: string;
  archiveBytes: number;
  manifestDigest: string;
  manifestBytes: number;
  schemaPath: string;
  schemaDigest: string;
  schemaBytes: number;
}>;
export const operationsSourceProfiles: Readonly<
  Record<
    OperationsSourceProfile,
    Readonly<{
      path: string;
      digest: string;
      bytes: number;
      canonicalDigest: string;
    }>
  >
>;
/** custody is PRIVATE installation data; never return it from status/readback. */
export function authenticateOperationsSources(input: {
  receiptBytes: Uint8Array;
  manifestBytes: Uint8Array;
  schemaBytes: Uint8Array;
  profileBytes: Uint8Array;
  profile: OperationsSourceProfile;
}): Readonly<{ identity: OperationsSourceIdentity; custody: OperationsSourceCustody }>;

export interface PublicOperationsSourceCustody {
  readonly version: 1;
  readonly kind: 'PUBLIC_OPERATIONS_SOURCE_V1';
  readonly schemaHex: string;
  readonly profileHex: string;
}
export function authenticatePublicOperationsSources(input: {
  schemaBytes: Uint8Array;
  profileBytes: Uint8Array;
  profile: OperationsSourceProfile;
}): Readonly<{
  identity: Readonly<
    Pick<
      OperationsSourceIdentity,
      'profile' | 'configurationSchemaDigest' | 'namedProfileDigest'
    > & { kind: PublicOperationsSourceCustody['kind'] }
  >;
  custody: PublicOperationsSourceCustody;
}>;
