/**
 * @file HTTP callback and session lifecycle tests, including anonymous first-run denial.
 * Uses synthetic identities and test fixtures only; no real provider or network credentials.
 */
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
import { isOidcRequestAllowed, oidcClientKey } from '../src/adapters/http/adminApi/auth/oidcRequestPolicy';
import { AUTH_COOKIE_NAME, OIDC_AUTH_COOKIE_NAME } from '../src/adapters/http/adminApi/auth/types';
import { isAdminLoginRequired } from '../src/application/auth/localUsers';
import type { AudioServerConfig } from '../src/domain/config/types';
import type { ConfigPort } from '../src/ports/ConfigPort';
import type { StoragePort } from '../src/ports/StoragePort';
import { ConfigRepository } from '../src/application/config/configRepository';
import { ConfigAdapter } from '../src/adapters/config/ConfigAdapter';

const env = {
  SONN_OIDC_ENABLED: 'true',
  SONN_OIDC_ISSUER: 'https://idp.example.test/',
  SONN_OIDC_CLIENT_ID: 'test-client',
  SONN_OIDC_CLIENT_SECRET: 'test-only',
  SONN_OIDC_REDIRECT_URI: 'https://audio.example.test/admin/api/auth/oidc/callback',
  SONN_OIDC_ADMIN_GROUP: 'admins',
};
const settings = readOidcSettings(env)!;

/** Build an in-memory first-run configuration without touching a real installation. */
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

/** Construct the minimal incoming request required by the route and session tests. */
function request(url: string, cookie?: string, authorization?: string): IncomingMessage {
  return { url, headers: { cookie, authorization }, socket: {} } as unknown as IncomingMessage;
}

/** Capture response headers and status without binding a network port. */
function response() {
  const headers = new Map<string, unknown>();
  const raw = {
    statusCode: 0,
    /** Capture one response header for assertions. */
    setHeader(name: string, value: unknown) {
      headers.set(name.toLowerCase(), value);
    },
    /** Complete the synthetic response without opening a socket. */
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
    assert.ok(cookie.startsWith(OIDC_AUTH_COOKIE_NAME + '='));
    assert.ok(cookie.includes('Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='));
    assert.equal(store.getFromRequest(request('/admin/api/auth/me', AUTH_COOKIE_NAME + '=' + session.id)), null);
    assert.ok(
      store
        .buildExpiredCookies(request('/admin/api/auth/logout'))
        .some((value) => value.startsWith(OIDC_AUTH_COOKIE_NAME + '=') && value.endsWith('Max-Age=0')),
    );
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
    const routes = buildOidcRoutes(
      {
        configPort,
        sessionStore,
        log: {
          /** Discard synthetic diagnostic messages. */
          warn() {},
        } as never,
        /** Ignore unused JSON responses in the redirect-only fixture. */ sendJson() {},
      },
      settings,
      {
        authorizationUrl: async (tx) => new URL('https://idp.example.test/authorize?state=' + tx.state),
        authenticate: async () => ({ subject: 'verified-subject', username: 'test-admin' }),
      },
    );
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
    assert.equal(config.system.audioserver.oidcEnrollmentComplete, true);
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

test('OIDC admin mutations reject sibling domains and missing browser origin evidence', () => {
  const cookie = OIDC_AUTH_COOKIE_NAME + '=test-session';
  const base = request('/admin/api/auth/logout', cookie);
  assert.equal(isOidcRequestAllowed(base, 'GET', env), true);
  assert.equal(isOidcRequestAllowed(base, 'POST', env), false);
  assert.equal(
    isOidcRequestAllowed({ ...base, headers: { cookie, origin: 'https://other.example.test' } } as IncomingMessage, 'POST', env),
    false,
  );
  assert.equal(
    isOidcRequestAllowed({ ...base, headers: { cookie, origin: 'https://audio.example.test:8443' } } as IncomingMessage, 'POST', env),
    false,
  );
  assert.equal(
    isOidcRequestAllowed({ ...base, headers: { cookie, origin: 'https://audio.example.test' } } as IncomingMessage, 'POST', env),
    true,
  );
  assert.equal(
    isOidcRequestAllowed({ ...base, headers: { cookie, 'sec-fetch-site': 'same-site' } } as IncomingMessage, 'POST', env),
    false,
  );
  assert.equal(
    isOidcRequestAllowed({ ...base, headers: { cookie, 'sec-fetch-site': 'same-origin' } } as IncomingMessage, 'POST', env),
    true,
  );
  assert.equal(isOidcRequestAllowed(request('/admin/api/auth/logout', AUTH_COOKIE_NAME + '=local'), 'POST', env), true);
  assert.equal(isOidcRequestAllowed(base, 'POST', { SONN_OIDC_ENABLED: 'false' }), true);
});

test('Expired OIDC browser state does not shadow a valid local recovery session', () => {
  const dir = mkdtempSync(join(tmpdir(), 'sonn-oidc-local-recovery-'));
  try {
    const store = new AdminSessionStore(join(dir, 'sessions.json'));
    const local = store.create('recovery');
    const oidc = store.create('sso', { oidcSubject: 'subject', ttlMs: 300000 });
    const legacy = AUTH_COOKIE_NAME + '=' + local.id;
    const current = OIDC_AUTH_COOKIE_NAME + '=' + oidc.id;
    const stale = OIDC_AUTH_COOKIE_NAME + '=unknown';
    assert.deepEqual(store.getFromRequest(request('/admin/api/auth/me', stale + '; ' + legacy)), local);
    assert.deepEqual(store.getFromRequest(request('/admin/api/auth/me', current + '; ' + legacy)), oidc);
    assert.equal(store.getFromRequest(request('/admin/api/auth/me', current, 'Bearer ' + oidc.id)), null);
    assert.equal(store.getFromRequest(request('/admin/api/auth/me', legacy, 'Bearer unknown')), null);
    const cookies = store.buildLocalLoginCookies(request('/admin/api/auth/login', stale), local);
    assert.ok(
      Array.isArray(cookies) && cookies.some((value) => value.startsWith(OIDC_AUTH_COOKIE_NAME + '=') && value.endsWith('Max-Age=0')),
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('OIDC admission trusts forwarded addresses only at the configured loopback proxy', () => {
  const req = request('/admin/api/auth/oidc/login');
  const forwarded = { 'x-forwarded-for': '192.0.2.5' };
  const direct = { ...req, headers: forwarded, socket: { remoteAddress: '192.0.2.8' } } as unknown as IncomingMessage;
  const proxy = { ...req, headers: forwarded, socket: { remoteAddress: '::ffff:127.0.0.1' } } as unknown as IncomingMessage;
  assert.equal(oidcClientKey(direct, true), '192.0.2.8');
  assert.equal(oidcClientKey(proxy, false), '127.0.0.1');
  assert.equal(oidcClientKey(proxy, true), '192.0.2.5');
  assert.equal(
    oidcClientKey({ ...proxy, headers: { 'x-forwarded-for': '192.0.2.5, 192.0.2.6' } } as unknown as IncomingMessage, true),
    '127.0.0.1',
  );
});

test('Completed OIDC enrollment stays closed after the provider is disabled', async () => {
  const saved = process.env.SONN_OIDC_ENABLED;
  const dir = mkdtempSync(join(tmpdir(), 'sonn-oidc-disabled-'));
  try {
    process.env.SONN_OIDC_ENABLED = 'false';
    const { config, configPort } = configFixture();
    config.system.audioserver.setupComplete = true;
    // The durable marker distinguishes OIDC enrollment from older standalone
    // configurations whose legacy welcome flag alone did not require a login.
    assert.equal(isAdminLoginRequired(configPort), false);
    config.system.audioserver.oidcEnrollmentComplete = true;
    assert.equal(isAdminLoginRequired(configPort), true);
    config.system.audioserver.setupComplete = false;
    assert.equal(isAdminLoginRequired(configPort), true);
    let status = 0;
    const routes = buildAuthRoutes({
      configPort,
      sessionStore: new AdminSessionStore(join(dir, 'sessions.json')),
      miniserverAuthClient: {} as never,
      log: {} as never,
      readJsonBody: async () => {
        throw new Error('anonymous enrollment recovery must not read credentials');
      },
      sendJson: (_res, code) => {
        status = code;
      },
    });
    const setup = routes.find((route) => route.pattern.test('/auth/setup'))!;
    await setup.handler(request('/admin/api/auth/setup'), response().res, [] as unknown as RegExpMatchArray, '/auth/setup');
    assert.equal(status, 409);
    assert.deepEqual(config.system.users, []);
    assert.equal(
      routes.some((route) => route.pattern.test('/auth/oidc/login')),
      false,
    );
  } finally {
    if (saved === undefined) delete process.env.SONN_OIDC_ENABLED;
    else process.env.SONN_OIDC_ENABLED = saved;
    rmSync(dir, { recursive: true, force: true });
  }
});

test('OIDC enrollment survives configuration serialization and a new process-local repository', async () => {
  const saved = process.env.SONN_OIDC_ENABLED;
  let serialized: string | undefined;
  const storage: StoragePort = {
    /** Read a serialized configuration, without sharing mutable references across repositories. */
    async readJson<T>(_path: string, fallback: T): Promise<T> {
      return serialized === undefined ? fallback : (JSON.parse(serialized) as T);
    },
    /** Persist only a JSON snapshot, as the real storage adapter does. */
    async writeJson(_path: string, data: unknown): Promise<void> {
      serialized = JSON.stringify(data);
    },
    /** This single-document test does not enumerate storage. */
    async list(): Promise<string[]> {
      return [];
    },
    /** Model deletion of the persisted configuration if requested. */
    async remove(): Promise<void> {
      serialized = undefined;
    },
  };
  try {
    process.env.SONN_OIDC_ENABLED = 'false';
    const original = new ConfigAdapter(new ConfigRepository(storage));
    await original.load();
    await original.updateConfig((config) => {
      config.system.audioserver.setupComplete = true;
      config.system.audioserver.oidcEnrollmentComplete = true;
    });
    const restarted = new ConfigAdapter(new ConfigRepository(storage));
    await restarted.load();
    assert.equal(restarted.getConfig().system.audioserver.oidcEnrollmentComplete, true);
    assert.equal(isAdminLoginRequired(restarted), true);
  } finally {
    if (saved === undefined) delete process.env.SONN_OIDC_ENABLED;
    else process.env.SONN_OIDC_ENABLED = saved;
  }
});

test('OIDC retries durable enrollment after a configuration write fails', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sonn-oidc-enrollment-write-'));
  let serialized: string | undefined;
  let failWrites = false;
  let writeAttempts = 0;
  const storage: StoragePort = {
    /** Read the last durable snapshot, never the repository's mutable object. */
    async readJson<T>(_path: string, fallback: T): Promise<T> {
      return serialized === undefined ? fallback : (JSON.parse(serialized) as T);
    },
    /** Simulate a storage error without changing the last durable snapshot. */
    async writeJson(_path: string, data: unknown): Promise<void> {
      writeAttempts++;
      if (failWrites) throw new Error('test storage unavailable');
      serialized = JSON.stringify(data);
    },
    /** The isolated repository uses just one configuration document. */
    async list(): Promise<string[]> {
      return [];
    },
    /** Remove the synthetic durable snapshot. */
    async remove(): Promise<void> {
      serialized = undefined;
    },
  };
  try {
    const configPort = new ConfigAdapter(new ConfigRepository(storage));
    await configPort.load();
    const sessionStore = new AdminSessionStore(join(dir, 'sessions.json'));
    const routes = buildOidcRoutes(
      {
        configPort,
        sessionStore,
        log: {
          /** Discard expected diagnostic warnings from the failing callback. */
          warn() {},
        } as never,
        /** Unused in this redirect-only test. */
        sendJson() {},
      },
      settings,
      {
        authorizationUrl: async (tx) => new URL('https://idp.example.test/authorize?state=' + tx.state),
        authenticate: async () => ({ subject: 'verified-subject', username: 'test-admin' }),
      },
    );
    const login = routes.find((route) => route.pattern.test('/auth/oidc/login'))!;
    const callback = routes.find((route) => route.pattern.test('/auth/oidc/callback'))!;
    /** Execute a fresh synthetic browser transaction using the actual route handlers. */
    async function attempt() {
      const first = response();
      await login.handler(request('/auth/oidc/login'), first.res, [] as unknown as RegExpMatchArray, '/auth/oidc/login');
      const state = new URL(String(first.headers.get('location'))).searchParams.get('state');
      const cookie = String(first.headers.get('set-cookie')).split(';')[0];
      const result = response();
      await callback.handler(
        request('/admin/api/auth/oidc/callback?code=example&state=' + state, cookie),
        result.res,
        [] as unknown as RegExpMatchArray,
        '/auth/oidc/callback',
      );
      return result;
    }
    failWrites = true;
    const rejected = await attempt();
    assert.equal(rejected.headers.get('location'), '/admin/?oidc_error=failed');
    assert.ok(!String(rejected.headers.get('set-cookie')).includes(OIDC_AUTH_COOKIE_NAME));
    assert.equal(configPort.getConfig().system.audioserver.oidcEnrollmentComplete, true, 'repository retains failed in-memory mutation');
    assert.notEqual(JSON.parse(serialized!).system.audioserver.oidcEnrollmentComplete, true);
    const previousAttempts = writeAttempts;
    // A second failed write must also refuse a session despite the in-memory flag.
    const rejectedAgain = await attempt();
    assert.equal(rejectedAgain.headers.get('location'), '/admin/?oidc_error=failed');
    assert.ok(!String(rejectedAgain.headers.get('set-cookie')).includes(OIDC_AUTH_COOKIE_NAME));
    assert.equal(writeAttempts, previousAttempts + 1);
    failWrites = false;
    const recovered = await attempt();
    assert.equal(recovered.headers.get('location'), '/admin/');
    assert.ok(String(recovered.headers.get('set-cookie')).includes(OIDC_AUTH_COOKIE_NAME));
    assert.equal(writeAttempts, previousAttempts + 2);
    const restarted = new ConfigAdapter(new ConfigRepository(storage));
    await restarted.load();
    assert.equal(restarted.getConfig().system.audioserver.oidcEnrollmentComplete, true);
    assert.equal(isAdminLoginRequired(restarted), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
