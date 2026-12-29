import { z } from 'zod';
import { digestSchema, resourceUrnSchema } from '../resource-contracts.js';
const decimal = z.string().regex(/^(0|[1-9][0-9]*)$/u);
export const installedDeploymentContextSchema = z.strictObject({
  identity: z.literal('PC-DEPLOYMENT-CONTEXT-1'),
  authority: z.literal('NONE'),
  workloadId: z.string().regex(/^urn:openpc:workload:[0-9a-f-]{36}$/u),
  deployments: z
    .array(
      z.strictObject({
        deploymentPolicyId: resourceUrnSchema,
        definitionDigest: digestSchema,
        chainId: decimal,
        networkId: z.string(),
        genesisDigest: digestSchema,
        requiredRoles: z.array(z.string()),
        expiresAt: z.string(),
        constructorCiglSupported: z.boolean(),
        constructorSettingsId: resourceUrnSchema.nullable(),
        constructorProfileDigest: digestSchema.nullable(),
        constructorLimits: z
          .strictObject({
            maxDepth: z.number().int().positive(),
            maxFrames: z.number().int().positive(),
            maxResponseBytes: z.number().int().positive(),
            timeoutMs: z.number().int().positive(),
          })
          .nullable(),
      }),
    )
    .max(256),
  providers: z
    .array(z.strictObject({ providerProfileId: resourceUrnSchema, artifactDigest: digestSchema }))
    .max(256),
});
export const deploymentContextResponseSchema = z.strictObject({
  authority: z.literal('NONE'),
  targetRef: resourceUrnSchema,
  revision: decimal,
  nativeState: z.string(),
  desiredCapsuleDigest: digestSchema.nullable(),
  activeCapsuleDigest: digestSchema.nullable(),
  policyGenerationDigest: digestSchema.nullable(),
  configurationDigest: digestSchema.nullable(),
  custodyMatched: z.boolean(),
  rpcHealth: z.literal('NOT_OBSERVED'),
  credentialQualification: z.literal('NOT_OBSERVED'),
  installed: installedDeploymentContextSchema.nullable(),
});
