/**
 * @file OIDC deployment configuration.
 * Validates opt-in, endpoint identity, administrator policy and session bounds.
 * Secrets belong to the deployment environment, not the application configuration or repository.
 */
import { readFileSync } from 'node:fs';

/** Deployment-owned settings. No identity-provider secrets are written to application config. */
export interface OidcSettings {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  adminGroup: string;
  groupsClaim: string;
  scope: string;
  sessionSeconds: number;
  /** Accept a single forwarded client address only from an explicitly trusted loopback proxy. */
  trustLoopbackProxy?: boolean;
}

/** Report the explicit OIDC opt-in without reading a secret file. */
export function isOidcEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.SONN_OIDC_ENABLED === 'true';
}

/** Return a non-empty deployment setting; name the missing setting, never its value. */
function required(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new Error('Missing OIDC setting: ' + name);
  return value;
}

/** Parse an absolute HTTPS endpoint without embedded credentials or URL parameters. */
function httpsUrl(value: string, name: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error('Invalid OIDC URL: ' + name);
  }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new Error('OIDC URL requires HTTPS without credentials, query or fragment: ' + name);
  }
  return url;
}

/**
 * Load and validate the confidential client settings at startup.
 *
 * @param env Deployment environment, injectable for deterministic configuration tests.
 * @returns Validated settings, or null when the operator explicitly leaves OIDC disabled.
 * @throws On invalid settings or an unreadable secret; never fall back to an open admin API.
 */
export function readOidcSettings(env: NodeJS.ProcessEnv = process.env): OidcSettings | null {
  if (env.SONN_OIDC_ENABLED && !['true', 'false'].includes(env.SONN_OIDC_ENABLED)) {
    throw new Error('SONN_OIDC_ENABLED must be true or false');
  }
  if (!isOidcEnabled(env)) return null;
  const issuer = required(env, 'SONN_OIDC_ISSUER');
  httpsUrl(issuer, 'SONN_OIDC_ISSUER');
  const redirectUri = httpsUrl(required(env, 'SONN_OIDC_REDIRECT_URI'), 'SONN_OIDC_REDIRECT_URI');
  if (redirectUri.pathname !== '/admin/api/auth/oidc/callback') {
    throw new Error('OIDC redirect must end in /admin/api/auth/oidc/callback');
  }
  if (env.SONN_OIDC_CLIENT_SECRET && env.SONN_OIDC_CLIENT_SECRET_FILE) {
    throw new Error('Configure only one OIDC client secret source');
  }
  const clientSecret = env.SONN_OIDC_CLIENT_SECRET_FILE
    ? readFileSync(env.SONN_OIDC_CLIENT_SECRET_FILE, 'utf8').trim()
    : required(env, 'SONN_OIDC_CLIENT_SECRET');
  if (!clientSecret) throw new Error('OIDC client secret is empty');
  const scope = env.SONN_OIDC_SCOPE?.trim() || 'openid profile';
  if (!scope.split(/\s+/).includes('openid') || scope.split(/\s+/).includes('offline_access')) {
    throw new Error('OIDC scope must include openid and must not request offline_access');
  }
  if (env.SONN_OIDC_TRUST_LOOPBACK_PROXY && !['true', 'false'].includes(env.SONN_OIDC_TRUST_LOOPBACK_PROXY)) {
    throw new Error('SONN_OIDC_TRUST_LOOPBACK_PROXY must be true or false');
  }
  const sessionSeconds = Number(env.SONN_OIDC_SESSION_SECONDS ?? '3600');
  if (!Number.isInteger(sessionSeconds) || sessionSeconds < 300 || sessionSeconds > 43200) {
    throw new Error('OIDC session lifetime must be 300 to 43200 seconds');
  }
  return {
    issuer,
    clientId: required(env, 'SONN_OIDC_CLIENT_ID'),
    clientSecret,
    redirectUri: redirectUri.href,
    adminGroup: required(env, 'SONN_OIDC_ADMIN_GROUP'),
    groupsClaim: env.SONN_OIDC_GROUPS_CLAIM?.trim() || 'groups',
    scope,
    sessionSeconds,
    trustLoopbackProxy: env.SONN_OIDC_TRUST_LOOPBACK_PROXY === 'true',
  };
}
