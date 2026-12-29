import { createPrivateKey } from 'node:crypto';
import { chownSync, chmodSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { readModuleCaller } from '../participant-module-upgrade/material.js';

/** Same retained mTLS identity, projected for the Participant service's UID.
 * Keep the source key private and reject any differing existing projection. */
export function publishParticipantEnvelopeTransport(
  root: string,
  caller: ReturnType<typeof readModuleCaller>,
) {
  const credentialRoot = join(root, 'credentials');
  const privateKey = readFileSync(
    join(credentialRoot, 'control-api/participant_module_client_key'),
  );
  try {
    if (!caller.certificate.checkPrivateKey(createPrivateKey(privateKey)))
      throw new Error('Participant envelope transport key differs');
    const entries: [string, Buffer][] = [
      ['participant_envelope_client_key', privateKey],
      ['participant_envelope_client_cert', Buffer.from(caller.certificate.toString())],
      [
        'participant_envelope_provider_ca',
        readFileSync(join(credentialRoot, 'control-api/business_provider_ca')),
      ],
      [
        'participant_envelope_server_cert',
        readFileSync(join(credentialRoot, 'signing-provider/business_provider_server_cert')),
      ],
    ];
    for (const [name, bytes] of entries) {
      const destination = join(credentialRoot, 'participant-service', name);
      if (existsSync(destination)) {
        if (!readFileSync(destination).equals(bytes))
          throw new Error('Participant envelope credential projection differs');
      } else writeFileSync(destination, bytes, { mode: 0o400, flag: 'wx' });
      chownSync(destination, 100, 101);
      chmodSync(destination, 0o400);
    }
  } finally {
    privateKey.fill(0);
  }
}
