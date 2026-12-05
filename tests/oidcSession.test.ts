import assert from 'node:assert/strict';
import { mkdtempSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { test } from './testHarness';
import { AdminSessionStore, isPublicAdminApiRoute } from '../src/adapters/http/adminApi/auth/adminSessionStore';
import { buildAuthRoutes } from '../src/adapters/http/adminApi/auth/authHandlers';
import { buildOidcRoutes } from '../src/adapters/http/adminApi/auth/oidcHandlers';
import { readOidcSettings } from '../src/config/oidc';
import { isAdminLoginRequired } from '../src/application/auth/localUsers';
import type { AudioServerConfig } from '../src/domain/config/types';
import type { ConfigPort } from '../src/ports/ConfigPort';

const env = {
  SONN_OIDC_ENABLED: 'true',
  SONN_OIDC_ISSUER: 'https://idp.example.test/',
  SONN_OIDC_CLIENT_ID: 'test-client',
  SONN_OIDC_CLIENT_SECRET: 'test-only',
  SONN_OIDC_REDIRECT_URI: 'https://audio.example.test/admin/api/auth/oidc/callback',
  SONN_OIDC_ADMIN_GROUP: 'admins',
};
const settings = readOidcSettings(env)!;

function configFixture() {
  const config = {
    system: { audioserver: { setupComplete: false, paired: false, loxoneEnabled: false }, users: [] },
  } as unknown as AudioServerConfig;
  const configPort = {
    getConfig: () => config,
    updateConfig: async (fn: (value: AudioServerConfig) => void) => fn(config),
  } as unknown as ConfigPort;
  return { config, configPort };
}

function request(url: string, cookie?: string, authorization?: string): IncomingMessage {
  return { url, headers: { cookie, authorization }, socket: {} } as unknown as IncomingMessage;
}

function response() {
  const headers = new Map<string, unknown>();
  const raw = {
    statusCode: 0,
    setHeader(name: string, value: unknown) {
      headers.set(name.toLowerCase(), value);
    },
    end() {},
  };
  return { raw, headers, res: raw as unknown as ServerResponse };
}

test('OIDC sessions are Secure, cookie-only, memory-resident and revocable', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sonn-oidc-session-'));
  const path = join(dir, 'sessions.json');
  try {
    const store = new AdminSessionStore(path);
    const session = store.create('test-admin', { oidcSubject: 'subject', ttlMs: 300000 });
    const cookie = store.buildCookie(request('/admin/api/auth/me'), session);
    assert.ok(cookie.includes('Secure'));
    const req = request('/admin/api/auth/me', cookie.split(';')[0]);
    assert.deepEqual(store.getFromRequest(req), session);
    assert.equal(store.getFromRequest(request('/admin/api/auth/me', undefined, 'Bearer ' + session.id)), null);
    assert.equal(store.getFromRequest(request('/admin/api/auth/me?token=' + session.id)), null);
    assert.equal(existsSync(path), false);
    assert.equal(new AdminSessionStore(path).getFromRequest(req), null);
    store.clearFromRequest(req);
    assert.equal(store.getFromRequest(req), null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('OIDC fresh-server gate rejects unauthenticated local-admin setup', async () => {
  const saved = Object.fromEntries(Object.keys(env).map((key) => [key, process.env[key]]));
  const dir = mkdtempSync(join(tmpdir(), 'sonn-oidc-gate-'));
  try {
    Object.assign(process.env, env);
    const { configPort } = configFixture();
    assert.equal(isAdminLoginRequired(configPort), true);
    assert.equal(isPublicAdminApiRoute('/auth/oidc/callback', 'POST'), false);
    let status = 0;
    const routes = buildAuthRoutes({
      configPort,
      sessionStore: new AdminSessionStore(join(dir, 'sessions.json')),
      miniserverAuthClient: {} as never,
      log: {} as never,
      readJsonBody: async () => {
        throw new Error('anonymous setup must not read credentials');
      },
      sendJson: (_res, code) => {
        status = code;
      },
    });
    const setup = routes.find((route) => route.pattern.test('/auth/setup'))!;
    await setup.handler(request('/admin/api/auth/setup'), response().res, [] as unknown as RegExpMatchArray, '/auth/setup');
    assert.equal(status, 409);
  } finally {
    for (const [key, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

test('OIDC callback rejects an unrelated browser and replay and completes authorized first-run', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sonn-oidc-callback-'));
  try {
    const { config, configPort } = configFixture();
    const sessionStore = new AdminSessionStore(join(dir, 'sessions.json'));
    const routes = buildOidcRoutes({ configPort, sessionStore, log: { warn() {} } as never, sendJson() {} }, settings, {
      authorizationUrl: async (tx) => new URL('https://idp.example.test/authorize?state=' + tx.state),
      authenticate: async () => ({ subject: 'verified-subject', username: 'test-admin' }),
    });
    const login = routes.find((route) => route.pattern.test('/auth/oidc/login'))!;
    const callback = routes.find((route) => route.pattern.test('/auth/oidc/callback'))!;
    const first = response();
    await login.handler(request('/auth/oidc/login'), first.res, [] as unknown as RegExpMatchArray, '/auth/oidc/login');
    const state = new URL(String(first.headers.get('location'))).searchParams.get('state');
    const cookie = String(first.headers.get('set-cookie')).split(';')[0];
    const url = '/admin/api/auth/oidc/callback?code=example&state=' + state;
    const wrong = response();
    await callback.handler(request(url), wrong.res, [] as unknown as RegExpMatchArray, '/auth/oidc/callback');
    assert.match(String(wrong.headers.get('location')), /invalid-transaction$/);
    const success = response();
    await callback.handler(request(url, cookie), success.res, [] as unknown as RegExpMatchArray, '/auth/oidc/callback');
    assert.equal(success.raw.statusCode, 303);
    assert.equal(success.headers.get('location'), '/admin/');
    assert.equal(config.system.audioserver.setupComplete, true);
    assert.deepEqual(config.system.users, []);
    const cookies = success.headers.get('set-cookie') as string[];
    const session = sessionStore.getFromRequest(request('/admin/api/auth/me', cookies[1]!.split(';')[0]));
    assert.equal(session?.oidcSubject, 'verified-subject');
    const replay = response();
    await callback.handler(request(url, cookie), replay.res, [] as unknown as RegExpMatchArray, '/auth/oidc/callback');
    assert.match(String(replay.headers.get('location')), /invalid-transaction$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
