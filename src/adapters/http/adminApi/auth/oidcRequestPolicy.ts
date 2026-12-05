/**
 * @file OIDC browser request-origin policy.
 * SameSite alone does not distinguish sibling subdomains. For state-changing admin API
 * requests carrying an OIDC session cookie, require the registered console origin.
 * Legacy local/peer bearer authentication is unchanged.
 */
import type { IncomingMessage } from 'node:http';
import { isIP } from 'node:net';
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

/** Normalize network addresses so alternate representations cannot create separate admission buckets. */
function normalizeClientAddress(raw: string | undefined): string | null {
  const value = raw?.trim().toLowerCase();
  if (!value) return null;
  const mapped = /^::ffff:(.+)$/.exec(value)?.[1];
  if (mapped && isIP(mapped) === 4) return mapped;
  if (isIP(value) === 4) return value;
  if (isIP(value) === 6) {
    try {
      return new URL('http://[' + value + ']/').hostname;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Derive a bounded-admission client identity from the actual socket peer.
 * A forwarded address is used only if the operator explicitly trusts a loopback
 * reverse proxy that replaces incoming X-Forwarded-For with one validated address.
 * Direct network clients cannot select their own admission bucket with headers.
 */
export function oidcClientKey(req: IncomingMessage, trustLoopbackProxy = false): string {
  const peer = normalizeClientAddress(req.socket.remoteAddress) ?? 'unknown';
  if (!trustLoopbackProxy || (peer !== '127.0.0.1' && peer !== '[::1]')) return peer;
  const forwarded = req.headers['x-forwarded-for'];
  return typeof forwarded === 'string' ? (normalizeClientAddress(forwarded) ?? peer) : peer;
}
