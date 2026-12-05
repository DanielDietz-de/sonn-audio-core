/**
 * @file OIDC configuration, group policy and browser transaction regression tests.
 * Uses synthetic identities and test fixtures only; no real provider or network credentials.
 */
import assert from 'node:assert/strict';
import { test } from './testHarness';
import { readOidcSettings } from '../src/config/oidc';
import { authorizedIdentity } from '../src/adapters/http/adminApi/auth/oidcClient';
import { OidcTransactions, oidcTransactionCookie } from '../src/adapters/http/adminApi/auth/oidcTransactions';
import { oidcCallbackUrl } from '../src/adapters/http/adminApi/auth/oidcHandlers';

const env = {
  SONN_OIDC_ENABLED: 'true',
  SONN_OIDC_ISSUER: 'https://idp.example.test/application/o/sonn/',
  SONN_OIDC_CLIENT_ID: 'sonn-test',
  SONN_OIDC_CLIENT_SECRET: 'test-only',
  SONN_OIDC_REDIRECT_URI: 'https://audio.example.test/admin/api/auth/oidc/callback',
  SONN_OIDC_ADMIN_GROUP: 'audio-admins',
};
const settings = readOidcSettings(env)!;

test('OIDC is disabled by default and rejects incomplete or insecure settings', () => {
  assert.equal(readOidcSettings({}), null);
  assert.throws(() => readOidcSettings({ SONN_OIDC_ENABLED: 'true' }));
  assert.throws(() => readOidcSettings({ ...env, SONN_OIDC_ISSUER: 'http://idp.example.test' }));
  assert.throws(() => readOidcSettings({ ...env, SONN_OIDC_REDIRECT_URI: 'https://audio.example.test/other' }));
  assert.throws(() => readOidcSettings({ ...env, SONN_OIDC_ADMIN_GROUP: '' }));
  assert.throws(() => readOidcSettings({ ...env, SONN_OIDC_SESSION_SECONDS: '0' }));
  assert.throws(() => readOidcSettings({ ...env, SONN_OIDC_SCOPE: 'openid offline_access' }));
  assert.equal(settings.sessionSeconds, 3600);
  assert.equal(settings.trustLoopbackProxy, false);
  assert.throws(() => readOidcSettings({ ...env, SONN_OIDC_TRUST_LOOPBACK_PROXY: 'yes' }));
});

test('OIDC transactions are browser-bound, single-use and expire', () => {
  const store = new OidcTransactions();
  const transaction = store.begin(1000)!;
  assert.ok(transaction.state && transaction.nonce && transaction.verifier);
  assert.equal(store.consume(transaction.state, 'other-browser', 1001), null);
  assert.deepEqual(store.consume(transaction.state, transaction.browserSecret, 1002), transaction);
  assert.equal(store.consume(transaction.state, transaction.browserSecret, 1003), null);
  const expired = store.begin(2000)!;
  assert.equal(store.consume(expired.state, expired.browserSecret, 302000), null);
  assert.ok(oidcTransactionCookie('test').includes('Secure; HttpOnly; SameSite=Lax'));
  assert.ok(oidcTransactionCookie('', true).endsWith('Max-Age=0'));
});

test('OIDC transaction storage is bounded and recovers after expiry', () => {
  const store = new OidcTransactions();
  for (let i = 0; i < 256; i++) assert.ok(store.begin(0, 'client-' + i));
  assert.equal(store.begin(1), null);
  assert.ok(store.begin(300000));
});

test('OIDC requires an exact administrator group and a verified subject', () => {
  const claims = { iss: settings.issuer, sub: 'subject-123', preferred_username: 'admin', groups: ['audio-admins'] };
  assert.deepEqual(authorizedIdentity(claims, settings), { subject: 'subject-123', username: 'admin' });
  assert.equal(authorizedIdentity({ ...claims, groups: 'audio-admins' }, settings), null);
  assert.equal(authorizedIdentity({ ...claims, groups: ['audio-admins-extra'] }, settings), null);
  assert.equal(authorizedIdentity({ ...claims, sub: '' }, settings), null);
  assert.equal(authorizedIdentity({ ...claims, iss: 'https://other.example.test' }, settings), null);
  assert.equal(authorizedIdentity({ ...claims, groups: undefined }, settings), null);
});

test('OIDC callback origin is taken from configuration', () => {
  const callback = oidcCallbackUrl('/admin/api/auth/oidc/callback?code=example&state=state', settings.redirectUri);
  assert.equal(callback.origin, 'https://audio.example.test');
  assert.equal(callback.pathname, '/admin/api/auth/oidc/callback');
  assert.equal(callback.searchParams.get('code'), 'example');
});

test('One client cannot exhaust the shared OIDC login transaction pool', () => {
  const store = new OidcTransactions();
  for (let i = 0; i < 8; i++) assert.ok(store.begin(0, 'client-a'));
  assert.equal(store.begin(1, 'client-a'), null);
  assert.ok(store.begin(1, 'client-b'));
  assert.ok(store.begin(300000, 'client-a'));
});
