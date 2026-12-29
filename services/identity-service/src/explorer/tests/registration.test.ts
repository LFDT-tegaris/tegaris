import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { explorerRegistrationSchema, matchesExplorerClient, readExplorerRegistration } from '../registration.js';

const id = (tail: string) => `018f0000-0000-7000-8000-0000000000${tail}`;
const mapping = {
  participant_id: id('11'),
  privacy_domain_id: id('12'),
  target_id: id('13'),
};
const provider = { issuer: 'https://idp.example.test/realm', clientId: 'tegaris' };
const registration = {
  version: 3,
  registration_id: 'demo-1',
  client_id: 'openos-pilot',
  scope_id: 'demo-net',
  chain_id: '31337',
  genesis_hash: '0x' + '00'.repeat(32),
  redirect_uri: 'https://explorer.example.test/api/explorer-session/callback',
  issuer: 'https://login.openpc.example.test',
  oidc_issuer: provider.issuer,
  oidc_client_id: provider.clientId,
  audience: 'reader-demo',
  operation: 'explorer-read.v3',
  ui_peer: 'urn:openpc:workload:admin-ui',
  session_peer: 'urn:openos:workload:session-pilot',
  core_peer: 'urn:openos:workload:core-pilot',
  core_leaf_sha256: Buffer.alloc(32).toString('base64url'),
  signing_key_id: 'demo-key-1',
  participants: [mapping],
};

describe('Explorer deployment registration', () => {
  it('defaults off and does not load a supplied file while disabled', async () => {
    await expect(readExplorerRegistration(undefined, '/missing', provider)).resolves.toEqual({ status: 'disabled' });
    await expect(readExplorerRegistration('0', '/missing', provider)).resolves.toEqual({ status: 'disabled' });
  });

  it('loads only an explicitly enabled valid registration', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'explorer-registration-'));
    try {
      const path = join(directory, 'reader.json');
      await writeFile(path, JSON.stringify(registration));
      await expect(readExplorerRegistration('1', path, provider)).resolves.toEqual({
        status: 'configured',
        registration,
      });
      await expect(readExplorerRegistration('1', path, { ...provider, clientId: 'other' })).resolves.toEqual({ status: 'unavailable' });
      await writeFile(path, '{');
      await expect(readExplorerRegistration('1', path, provider)).resolves.toEqual({ status: 'unavailable' });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
    await expect(readExplorerRegistration('1', undefined, provider)).resolves.toEqual({ status: 'unavailable' });
    await expect(readExplorerRegistration('true', '/missing', provider)).resolves.toEqual({ status: 'unavailable' });
  });

  it('matches the configured callback as exact text', () => {
    const parsed = explorerRegistrationSchema.parse(registration);
    expect(matchesExplorerClient(parsed, registration)).toBe(true);
    for (const suffix of ['?', '#', '/', '?source=other']) {
      expect(matchesExplorerClient(parsed, { ...registration, redirect_uri: registration.redirect_uri + suffix })).toBe(false);
    }
    expect(matchesExplorerClient(parsed, { ...registration, scope_id: 'wrong-scope' })).toBe(false);
    expect(matchesExplorerClient(parsed, { ...registration, client_id: 'wrong-client' })).toBe(false);
  });

  it.each([
    { redirect_uri: 'http://explorer.example.test/callback' },
    { redirect_uri: 'https://explorer.example.test/callback?extra=1' },
    { redirect_uri: 'https://explorer.example.test/callback?' },
    { redirect_uri: 'https://explorer.example.test/callback#' },
    { redirect_uri: 'https://explorer.example.test/callback#extra' },
    { chain_id: '0' },
    { chain_id: '031337' },
    { chain_id: '18446744073709551616' },
    { redirect_uri: 'not a URL' },
    { genesis_hash: '0x12' },
    { operation: 'transaction-detail.v1' },
    { session_peer: registration.core_peer },
    { ui_peer: registration.session_peer },
    { core_leaf_sha256: 'A'.repeat(42) + 'B' },
    { participants: [{ participant_id: mapping.participant_id, target_id: mapping.target_id }] },
    { participants: [mapping, { ...mapping, privacy_domain_id: id('14'), target_id: id('15') }] },
    { participants: [mapping, { ...mapping, participant_id: id('14') }] },
    { participants: [{ ...mapping, enabled: true }] },
  ])('rejects malformed or ambiguous inputs %#', (change) => {
    expect(explorerRegistrationSchema.safeParse({ ...registration, ...change }).success).toBe(false);
  });
});
