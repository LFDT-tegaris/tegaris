import { expect, it } from 'vitest';
import {
  localEnvelopeSigningCallerBinding,
  localSigningProviderCredentialBindings,
} from '../../../../scripts/operations/local-signing-provider-runtime.js';
const credential = '01990000-0000-7000-8000-000000000901',
  workload = '01990000-0000-7000-8000-000000000902';
const configured = {
  OPENPC_SIGNING_PROVIDER_ENVELOPE_API_CREDENTIAL_ID: credential,
  OPENPC_SIGNING_PROVIDER_ENVELOPE_API_WORKLOAD_ID: workload,
  OPENPC_SIGNING_PROVIDER_ENVELOPE_API_CERTIFICATE_FILE: 'envelope_recovery_client_cert',
};
it('preserves the normal provider client and the legacy default while configuring only the purpose371 transport', () => {
  expect(localEnvelopeSigningCallerBinding({})).toBeUndefined();
  expect(localEnvelopeSigningCallerBinding(configured)).toEqual({
    credentialId: credential,
    workloadId: workload,
    certificateFile: 'envelope_recovery_client_cert',
  });
  expect(localSigningProviderCredentialBindings(configured)).toEqual(
    localSigningProviderCredentialBindings({}),
  );
});
it.each([
  {},
  { OPENPC_SIGNING_PROVIDER_ENVELOPE_API_CREDENTIAL_ID: 'bad' },
  { OPENPC_SIGNING_PROVIDER_ENVELOPE_API_CERTIFICATE_FILE: '../private' },
  { OPENPC_SIGNING_PROVIDER_ENVELOPE_API_CERTIFICATE_FILE: '/foreign/key' },
  { OPENPC_SIGNING_PROVIDER_ENVELOPE_API_CERTIFICATE_FILE: '' },
])('rejects partial or invalid transport bindings %j', (change) => {
  const input = { ...configured, ...change };
  if (Object.keys(change).length === 0)
    delete (input as Partial<typeof configured>).OPENPC_SIGNING_PROVIDER_ENVELOPE_API_WORKLOAD_ID;
  expect(() => localEnvelopeSigningCallerBinding(input)).toThrow(
    'LOCAL_PROVIDER_CONFIGURATION_INVALID',
  );
});
