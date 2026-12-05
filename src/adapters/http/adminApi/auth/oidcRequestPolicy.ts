/**
 * @file OIDC browser request-origin policy.
 * SameSite alone does not distinguish sibling subdomains. For state-changing admin API
 * requests carrying an OIDC session cookie, require the registered console origin.
 * Legacy local/peer bearer authentication is unchanged.
 */
import type { IncomingMessage } from 'node:http';
import { isOidcEnabled } from '@/config/oidc';
import { parseCookies } from '@/adapters/http/adminApi/auth/adminSessionStore';
import { OIDC_AUTH_COOKIE_NAME } from '@/adapters/http/adminApi/auth/types';

/**
 * Decide whether the OIDC browser request may reach the admin router.
 * @param req Incoming HTTP request, including browser-controlled Origin and Fetch Metadata.
 * @param method Normalized HTTP method.
 * @param env Deployment configuration; injected in unit tests.
 * @returns False for unsafe cookie-bearing cross-origin requests or missing origin evidence.
 */
export function isOidcRequestAllowed(req: IncomingMessage, method: string, env: NodeJS.ProcessEnv = process.env): boolean {
  if (!isOidcEnabled(env) || !parseCookies(req)[OIDC_AUTH_COOKIE_NAME]) return true;
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return true;
  const redirectUri = env.SONN_OIDC_REDIRECT_URI;
  if (!redirectUri) return false;
  try {
    const expected = new URL(redirectUri).origin;
    if (req.headers.origin !== undefined) return req.headers.origin === expected;
    // Some same-origin browser requests omit Origin. Fetch Metadata cannot be set by page scripts.
    return req.headers['sec-fetch-site'] === 'same-origin';
  } catch {
    return false;
  }
}
