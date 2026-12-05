/**
 * @file Cryptographic and protocol checks using an isolated, in-memory identity provider.
 * Uses synthetic identities and test fixtures only; no real provider or network credentials.
 */
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import type { CustomFetch } from 'openid-client';
import { test } from './testHarness';
import { DiscoveryOidcClient } from '../src/adapters/http/adminApi/auth/oidcClient';
import { OidcTransactions } from '../src/adapters/http/adminApi/auth/oidcTransactions';
import type { OidcSettings } from '../src/config/oidc';

const settings: OidcSettings = {
  issuer: 'https://idp.example.test/',
  clientId: 'test-client',
  clientSecret: 'test-only',
  redirectUri: 'https://audio.example.test/admin/api/auth/oidc/callback',
  adminGroup: 'admins',
  groupsClaim: 'groups',
  scope: 'openid profile',
  sessionSeconds: 3600,
};

// A disposable, in-memory test identity provider. No network or real accounts.
const key = generateKeyPairSync('rsa', { modulusLength: 2048 });
const unrelatedKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
/** Create a JSON response matching the test provider's HTTP contract. */
const json = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });
/** Encode a JWT test segment without padding. */
const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

/** Build a disposable signed-token fixture with injectable invalid claims or signature. */
function fixture(overrides: Record<string, unknown> = {}, invalidSignature = false) {
  const tx = new OidcTransactions().begin()!;
  /** Emulate discovery, signing keys and the token endpoint without external requests. */
  const fetch: CustomFetch = async (url, options) => {
    switch (new URL(url).pathname) {
      case '/.well-known/openid-configuration':
        return json({
          issuer: settings.issuer,
          authorization_endpoint: settings.issuer + 'authorize',
          token_endpoint: settings.issuer + 'token',
          jwks_uri: settings.issuer + 'keys',
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['RS256'],
          token_endpoint_auth_methods_supported: ['client_secret_basic'],
          code_challenge_methods_supported: ['S256'],
        });
      case '/keys':
        return json({ keys: [{ ...key.publicKey.export({ format: 'jwk' }), kid: 'test', alg: 'RS256', use: 'sig' }] });
      case '/token': {
        const body = new URLSearchParams(String(options.body));
        assert.equal(body.get('code_verifier'), tx.verifier);
        assert.equal(body.get('redirect_uri'), settings.redirectUri);
        const now = Math.floor(Date.now() / 1000);
        const claims = {
          iss: settings.issuer,
          sub: 'subject',
          aud: settings.clientId,
          iat: now,
          exp: now + 600,
          nonce: tx.nonce,
          groups: ['admins'],
          preferred_username: 'test-admin',
          ...overrides,
        };
        const input = encode({ alg: 'RS256', kid: 'test' }) + '.' + encode(claims);
        const signature = sign('RSA-SHA256', Buffer.from(input), invalidSignature ? unrelatedKey.privateKey : key.privateKey);
        return json({ access_token: 'test-token', token_type: 'Bearer', id_token: input + '.' + signature.toString('base64url') });
      }
      default:
        throw new Error('Unexpected mocked endpoint');
    }
  };
  const client = new DiscoveryOidcClient(settings, fetch);
  const callback = new URL(settings.redirectUri);
  callback.searchParams.set('code', 'test-code');
  callback.searchParams.set('state', tx.state);
  return { client, tx, callback };
}

test('OIDC protocol validates signed identity and uses S256 PKCE', async () => {
  const { client, tx, callback } = fixture();
  const url = await client.authorizationUrl(tx);
  assert.equal(url.searchParams.get('nonce'), tx.nonce);
  assert.equal(url.searchParams.get('state'), tx.state);
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('code_challenge'), createHash('sha256').update(tx.verifier).digest('base64url'));
  assert.deepEqual(await client.authenticate(callback, tx), { subject: 'subject', username: 'test-admin' });
});

test('OIDC protocol rejects invalid signature, issuer, audience, expiry and nonce', async () => {
  for (const { client, tx, callback } of [
    fixture({}, true),
    fixture({ iss: 'https://wrong.example.test/' }),
    fixture({ aud: 'wrong-client' }),
    fixture({ exp: Math.floor(Date.now() / 1000) - 600 }),
    fixture({ nonce: 'wrong-nonce' }),
  ]) {
    await assert.rejects(client.authenticate(callback, tx));
  }
});

test('OIDC protocol denies a correctly signed account without the required group', async () => {
  const { client, tx, callback } = fixture({ groups: ['listeners'] });
  assert.equal(await client.authenticate(callback, tx), null);
});
