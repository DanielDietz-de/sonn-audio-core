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
}

export function isOidcEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.SONN_OIDC_ENABLED === 'true';
}

function required(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name]?.trim();
  if (!value) throw new Error('Missing OIDC setting: ' + name);
  return value;
}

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

/** Fail closed at startup rather than silently reverting to unauthenticated first-run mode. */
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
  };
}
