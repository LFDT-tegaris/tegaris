import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Pool } from 'pg';
import { activateInitialPlatform } from '../../services/identity-service/src/domain/platform-initial-activation.js';
import {
  prepareCeremony,
  prepareKeys,
  preparePlatformGrantKeys,
  root,
} from './platform-initial-material.js';

// Run explicitly after both authenticators confirm. Never called by Compose startup.
const installationKeys = prepareKeys();
try {
  const grantKeys = preparePlatformGrantKeys(false);
  try {
    const ceremony = await prepareCeremony(installationKeys.privateKey, installationKeys.publicKey);
    const pool = new Pool({
      host: 'control-pg',
      port: 5432,
      database: 'openpc_control',
      user: 'openpc_control',
      password: readFileSync(join(root, 'secrets/control_pg_password'), 'utf8').trim(),
    });
    try {
      const trust = ceremony.trust;
      const result = await activateInitialPlatform(
        pool,
        {
          participantId: trust.participantId,
          privacyDomainId: trust.privacyDomainId,
          issuer: trust.issuer,
          audience: trust.audience,
          origin: trust.origin,
          trustKeyFile: join(
            root,
            'credentials/identity-service/platform_initial_trust_public_key',
          ),
        },
        trust,
        installationKeys.publicKey,
        grantKeys,
      );
      console.log(`Initial Platform installation activated for ${result.operators} operators.`);
    } finally {
      await pool.end();
    }
  } finally {
    grantKeys.privateKey.fill(0);
  }
} finally {
  installationKeys.privateKey.fill(0);
}
