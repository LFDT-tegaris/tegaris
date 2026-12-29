import { readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { controlMigrationGenerationArguments } from '../src/db/control-migration-generation.mjs';

const generationArguments = controlMigrationGenerationArguments(process.argv.slice(2));
const issuerContinuationOnly = process.argv.slice(2)[0] === '--issuer-continuation-only';
const issuerReplacementOnly = process.argv.slice(2)[0] === '--issuer-replacement-only';
const platformInitialOnly = process.argv.slice(2)[0] === '--platform-initial-only';
const platformInitialConfirmation = process.argv.slice(2)[0] === '--platform-initial-confirmation';
const platformInitialActivation = process.argv.slice(2)[0] === '--platform-initial-activation';
const platformInitialReenrollment = process.argv.slice(2)[0] === '--platform-initial-reenrollment';
const participantBootstrapPair = process.argv.slice(2)[0] === '--participant-bootstrap-pair';
const foundationPolicy = process.argv.slice(2)[0] === '--foundation-policy';
const participantAdministrationRoot =
  process.argv.slice(2)[0] === '--participant-administration-root';
const participantRoleGrant = process.argv.slice(2)[0] === '--participant-role-grant';
const participantRoleAssignment = process.argv.slice(2)[0] === '--participant-role-assignment';

const directory = new URL('../../../migrations/postgres/identity/', import.meta.url);
const identifiers = spawnSync(
  process.execPath,
  ['--import', 'tsx', 'src/db/validate-control-migration.ts'],
  { stdio: 'inherit' },
);
if (identifiers.error || identifiers.status !== 0)
  throw new Error('Control constraint identifiers rejected before generation');
const before = new Set(await readdir(directory));
const generated = spawnSync(
  'pnpm',
  ['exec', 'drizzle-kit', ...generationArguments, '--config', 'drizzle.config.ts'],
  { stdio: 'inherit' },
);
if (generated.error || generated.status !== 0) throw new Error('Control schema generation failed');
const added = (await readdir(directory)).filter(
  (name) => name.endsWith('.sql') && !before.has(name),
);
// Some Drizzle failures return status zero. Never let a failed/no-change generation rewrite history.
if (added.length !== 1)
  throw new Error('Expected one new Drizzle migration; refusing to rewrite historical SQL');
if (process.argv.slice(2)[0] === '--contract-administration-catalogues') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectContractCatalogue}=await import("./src/db/contract-catalogue-migration.mjs");await projectContractCatalogue(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw Error('Contract catalogue projection failed');
} else if (process.argv.slice(2)[0] === '--explorer-oidc-context') {
  const { projectExplorerOidcContext } = await import('../src/db/explorer-identity-migration.mjs');
  await projectExplorerOidcContext(added[0]);
} else if (process.argv.slice(2)[0] === '--explorer-identity-storage') {
  const { projectExplorerIdentityStorage } = await import('../src/db/explorer-identity-migration.mjs');
  await projectExplorerIdentityStorage(added[0]);
} else if (process.argv.slice(2)[0] === '--foundation-review-renewal') {
  const projected=spawnSync(process.execPath,['--import','tsx','--input-type=module','--eval',
    'const {projectFoundationReviewRenewal}=await import("./src/db/foundation-review-renewal-migration.mjs");await projectFoundationReviewRenewal(process.argv[1]);',added[0]],{stdio:'inherit'});
  if(projected.error||projected.status!==0)throw Error('Foundation review renewal projection failed');
} else if (process.argv[2] === '--wallet-recovery-witness') {
  const { projectWalletRecoveryWitness } = await import('../src/db/wallet-rpc-migration.mjs');
  await projectWalletRecoveryWitness(added[0]);
} else if (process.argv.slice(2)[0] === '--runtime-ceiling-scoped-grants') {
  const { projectRuntimeCeilingScopedGrants } = await import('../src/db/runtime-ceiling-migration.mjs');
  await projectRuntimeCeilingScopedGrants(added[0]);
} else if (process.argv.slice(2)[0] === '--runtime-ceiling-readmission') {
  const projected = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval',
    'const {projectRuntimeCeilingReadmission}=await import("./src/db/runtime-ceiling-migration.mjs");await projectRuntimeCeilingReadmission(process.argv[1]);', added[0]], {stdio: 'inherit'});
  if (projected.error || projected.status !== 0) throw Error('Runtime ceiling readmission projection failed');
} else if (process.argv.slice(2)[0] === '--participant-envelope-activation-scope') {
  const projected = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval',
    'const {projectParticipantEnvelopeActivationScope}=await import("./src/db/participant-envelope-signing-migration.mjs");await projectParticipantEnvelopeActivationScope(process.argv[1]);', added[0]], {stdio: 'inherit'});
  if (projected.error || projected.status !== 0) throw Error('Participant envelope activation scope projection failed');
} else if (process.argv.slice(2)[0] === '--participant-envelope-activation-binding') {
  const projected = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval',
    'const {projectParticipantEnvelopeActivationBinding}=await import("./src/db/participant-envelope-signing-migration.mjs");await projectParticipantEnvelopeActivationBinding(process.argv[1]);', added[0]], {stdio: 'inherit'});
  if (projected.error || projected.status !== 0) throw Error('Participant envelope activation binding projection failed');
} else if (process.argv.slice(2)[0] === '--participant-envelope-signing') {
  const projected = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval',
    'const {projectParticipantEnvelopeSigning}=await import("./src/db/participant-envelope-signing-migration.mjs");await projectParticipantEnvelopeSigning(process.argv[1]);', added[0]], {stdio: 'inherit'});
  if (projected.error || projected.status !== 0) throw Error('Participant envelope signing projection failed');
} else if (process.argv.slice(2)[0] === '--setup-approval-renewal') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectSetupApprovalRenewal}=await import("./src/db/setup-approval-renewal-migration.mjs");await projectSetupApprovalRenewal(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw Error('Setup approval renewal projection failed');
} else if (process.argv.slice(2)[0] === '--wallet-rpc') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectWalletRpc}=await import("./src/db/wallet-rpc-migration.mjs");await projectWalletRpc(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0) throw new Error('Wallet RPC projection failed');
} else if (process.argv.slice(2)[0] === '--runtime-publication') {
  const { projectRuntimePublication } = await import('../src/db/runtime-publication-migration.mjs');
  await projectRuntimePublication(added[0]);
} else if (process.argv.slice(2)[0] === '--runtime-roles') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectRuntimeRoles}=await import("./src/db/runtime-role-migration.mjs");await projectRuntimeRoles(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0) throw new Error('Runtime role projection failed');
} else if (process.argv.slice(2)[0] === '--fact-producer-authority') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectFactProducerAuthority}=await import("./src/db/fact-producer-authority-migration.mjs");await projectFactProducerAuthority(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw new Error('Fact producer authority projection failed');
} else if (process.argv.slice(2)[0] === '--runtime-envelope-activation') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectRuntimeEnvelopeActivation}=await import("./src/db/runtime-envelope-activation-migration.mjs");await projectRuntimeEnvelopeActivation(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw new Error('Runtime activation projection failed');
} else if (process.argv.slice(2)[0] === '--runtime-ceiling-scope-grants') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectRuntimeCeilingScopeGrants}=await import("./src/db/runtime-ceiling-migration.mjs");await projectRuntimeCeilingScopeGrants(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw new Error('Runtime ceiling scope grant projection failed');
} else if (process.argv.slice(2)[0] === '--runtime-ceiling-signing-attempt') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectRuntimeCeilingSigningAttempt}=await import("./src/db/runtime-ceiling-migration.mjs");await projectRuntimeCeilingSigningAttempt(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw new Error('Runtime ceiling signing projection failed');
} else if (process.argv.slice(2)[0] === '--runtime-ceiling') {
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectRuntimeCeiling}=await import("./src/db/runtime-ceiling-migration.mjs");await projectRuntimeCeiling(process.argv[1]);',
      added[0],
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw new Error('Runtime ceiling projection failed');
} else if (process.argv.slice(2)[0] === '--module-successor-operation') {
  const { projectModuleSuccessorOperation } =
    await import('../src/db/module-successor-operation-migration.mjs');
  await projectModuleSuccessorOperation(added[0]);
} else if (
  [
    '--module-successor-receipts',
    '--module-successor-inventory-bound',
    '--module-successor-signing-attempt',
    '--module-successor-authority-snapshot',
  ].includes(process.argv.slice(2)[0])
) {
  // This owner imports typed receipt registries with .js source specifiers.
  // Use the same source loader as the ordinary security-tail projection.
  const projected = spawnSync(
    process.execPath,
    [
      '--import',
      'tsx',
      '--input-type=module',
      '--eval',
      'const {projectModuleSuccessorReceipts}=await import("./src/db/module-successor-identity-migration.mjs");await projectModuleSuccessorReceipts(process.argv[1],process.argv[2]);',
      added[0],
      process.argv.slice(2)[0].slice('--module-successor-'.length),
    ],
    { stdio: 'inherit' },
  );
  if (projected.error || projected.status !== 0)
    throw new Error('Module successor receipt projection failed');
} else if (process.argv.slice(2)[0] === '--test-ttl') {
  const { projectTestTtlPolicy } = await import('../src/db/test-ttl-migration.mjs');
  await projectTestTtlPolicy(added[0]);
} else if (participantRoleAssignment) {
  const { projectParticipantRoleAssignment } =
    await import('../src/db/participant-role-assignment-migration.mjs');
  await projectParticipantRoleAssignment(added[0]);
} else if (participantRoleGrant) {
  const { projectParticipantRoleGrant } =
    await import('../src/db/participant-role-grant-migration.mjs');
  await projectParticipantRoleGrant(added[0]);
} else if (participantAdministrationRoot) {
  const { projectParticipantAdministrationRoot } =
    await import('../src/db/participant-administration-root-migration.mjs');
  await projectParticipantAdministrationRoot(added[0]);
} else if (foundationPolicy) {
  const { projectFoundationPolicy } = await import('../src/db/foundation-policy-migration.mjs');
  await projectFoundationPolicy(added[0]);
} else if (participantBootstrapPair) {
  const { projectParticipantBootstrapPair } =
    await import('../src/db/participant-bootstrap-pair-migration.mjs');
  await projectParticipantBootstrapPair(added[0]);
} else if (platformInitialActivation) {
  const { projectPlatformInitialActivation } =
    await import('../src/db/platform-initial-migration.mjs');
  await projectPlatformInitialActivation(added[0]);
} else if (platformInitialConfirmation) {
  const { projectPlatformInitialConfirmation } =
    await import('../src/db/platform-initial-migration.mjs');
  await projectPlatformInitialConfirmation(added[0]);
} else if (platformInitialReenrollment) {
  const { projectPlatformInitialReenrollment } =
    await import('../src/db/platform-initial-migration.mjs');
  await projectPlatformInitialReenrollment(added[0]);
} else if (platformInitialOnly) {
  const { projectPlatformInitialMigration } =
    await import('../src/db/platform-initial-migration.mjs');
  await projectPlatformInitialMigration(added[0]);
} else if (issuerContinuationOnly) {
  const { projectIdentityEnvelopeContinuationScopeMigration } =
    await import('../src/db/identity-envelope-issuer-replacement-migration.mjs');
  await projectIdentityEnvelopeContinuationScopeMigration(added[0]);
} else if (issuerReplacementOnly) {
  const { projectIdentityEnvelopeIssuerReplacementGuardMigration } =
    await import('../src/db/identity-envelope-issuer-replacement-migration.mjs');
  await projectIdentityEnvelopeIssuerReplacementGuardMigration(added[0]);
} else {
  const secured = spawnSync(
    process.execPath,
    ['--import', 'tsx', 'src/db/generate-security-tail.mjs', '--new-migration', added[0]],
    {
      stdio: 'inherit',
    },
  );
  if (secured.error || secured.status !== 0)
    throw new Error('Control migration security projection failed');
}
