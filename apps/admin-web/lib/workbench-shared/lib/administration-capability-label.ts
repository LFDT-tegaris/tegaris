import { onboardingOperations } from '../../../../../packages/security-kernel/src/onboarding-identifiers';
import { policyActivationRecoveryOperation } from '../../../../../packages/security-kernel/src/policy-activation-recovery-operation';
import { participantPermissionLabel } from './participant-administration-permissions';

const onboardingLabels: Readonly<Record<string, string>> = {
  [policyActivationRecoveryOperation.catalogOperationId]: 'Recover approved policy activations',
  'CFG-OP-CREATE-ABI-ARTIFACT': 'Import contract ABIs',
  'CFG-OP-CREATE-LOGICAL-CONTRACT': 'Register logical contracts',
  'CFG-OP-CREATE-RUNTIME-BINDING': 'Bind deployed contracts',
  'CFG-OP-CREATE-METHOD-POLICY': 'Configure contract methods',
  'CFG-OP-CREATE-PROVIDER-PROFILE': 'Register RPC providers',
  'CFG-OP-UPDATE-PROVIDER-PROFILE': 'Renew RPC provider observations',
  'CFG-OP-QUALIFY-PROVIDER-PROFILE': 'Qualify RPC providers',
  'CFG-OP-CREATE-RUNTIME-TARGET': 'Register runtime targets',
  'CFG-OP-UPDATE-RUNTIME-TARGET': 'Configure runtime targets',
  'CFG-OP-ADMIT-RUNTIME-CEILING': 'Admit Participant runtime ceilings',
  'MOD-OP-REGISTER': 'Register module releases',
  'MOD-OP-INSTALL': 'Install modules',
  'MOD-OP-ENABLE': 'Enable installed modules',
  'MOD-OP-DISABLE': 'Disable modules',
  'MOD-OP-UPGRADE': 'Upgrade module groups',
  'ID-OP-ENVELOPE-CREATE': 'Create Participant permission envelopes',
  'ID-OP-ENVELOPE-ACTIVATE': 'Activate Participant permission envelopes',
  'ID-OP-WALLET-BINDING-CREATE': 'Bind participant wallets',
  [onboardingOperations.provisionPrincipal]: 'Register Participant principals',
  [onboardingOperations.activatePrincipal]: 'Activate Participant principals',
  [onboardingOperations.issueWorkload]: 'Issue workload credentials',
  [onboardingOperations.rotateWorkload]: 'Renew workload certificates',
  'POL-OP-CREATE-VERSION': 'Create immutable policy versions',
  'SIM-OP-EVALUATE': 'Simulate policy versions',
  'POL-OP-CREATE-RELEASE-BUNDLE': 'Prepare policy releases',
  'POL-OP-RELEASE': 'Publish approved policy releases',
  'POL-OP-CREATE-ACTIVATION-OCCURRENCE': 'Prepare policy activation',
  'POL-OP-ACTIVATE': 'Activate prepared policy generations',
  [onboardingOperations.createParticipant]: 'Create Participants',
  [onboardingOperations.acceptInitialAdministrator]: 'Accept first-administrator invitations',
  [onboardingOperations.rotateInitialAdministrator]: 'Rotate first-administrator invitations',
  [onboardingOperations.revokeInitialAdministrator]: 'Revoke first-administrator invitations',
};
/** Display labels only. Canonical identifiers remain the authorization inputs. */
export function administrationCapabilityLabel(operationId: string): string {
  return onboardingLabels[operationId] ?? participantPermissionLabel(operationId);
}
