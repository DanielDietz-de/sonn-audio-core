/**
 * @file Admin session lifecycle and pre-authentication route policy.
 * Local sessions retain peer-server compatibility; OIDC sessions are isolated, bounded by expiry
 * and never restored after restart. Authorization tokens are not provider credentials.
 */
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import type { IncomingMessage } from 'node:http';
import path from 'node:path';
import { isOidcEnabled } from '@/config/oidc';
import { AUTH_COOKIE_NAME, OIDC_AUTH_COOKIE_NAME, SESSION_TTL_MS, type AdminServerSession } from '@/adapters/http/adminApi/auth/types';

// Sessions live next to the config so they survive a server restart — otherwise
// every restart would force a re-login. Random 32-byte ids, same trust level as
// the config file (a LAN admin tool); expired entries are pruned on load.
const SESSIONS_PATH = path.resolve(process.cwd(), 'data', 'sessions.json');

/** Decode request cookies without interpreting their values as trusted identities. */
export function parseCookies(req: IncomingMessage): Record<string, string> {
  const raw = req.headers.cookie;
  if (!raw) return {};
  const cookies: Record<string, string> = {};
  for (const entry of raw.split(';')) {
    const [key, ...rest] = entry.split('=');
    const name = key?.trim();
    if (!name) continue;
    const value = rest.join('=').trim();
    try {
      cookies[name] = decodeURIComponent(value);
    } catch {
      cookies[name] = value;
    }
  }
  return cookies;
}

/**
 * Extract an explicit legacy bearer or query credential.
 * Explicit credentials never fall back to a cookie if validation fails.
 *
 * The cookie is HttpOnly + SameSite=Lax — secure for same-origin use, but a Lax cookie is not sent
 * on cross-site fetch/XHR, so the admin UI of one audioserver cannot call a peer's /admin/api with
 * it. The bearer token (the same session id, returned in the login response body) carries the
 * session cross-origin instead. Same-origin requests keep using the cookie; only cross-server
 * switching needs the token. Header takes precedence so an explicit token always wins.
 */
function extractExplicitSessionId(req: IncomingMessage): string | undefined {
  const auth = req.headers.authorization;
  if (auth) {
    const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
    if (match?.[1]) {
      return match[1].trim();
    }
  }
  // EventSource/WebSocket can't set headers, so cross-origin streams pass the token as a query
  // param. (It can end up in access logs — acceptable for the LAN admin tool, stream-only use.)
  if (req.url) {
    const q = req.url.indexOf('?');
    if (q >= 0) {
      const token = new URLSearchParams(req.url.slice(q + 1)).get('token');
      if (token?.trim()) {
        return token.trim();
      }
    }
  }
  return undefined;
}

/** Extract a presented session identifier for revocation and stale-session detection, not authentication. */
export function extractSessionId(req: IncomingMessage): string | undefined {
  const cookies = parseCookies(req);
  return extractExplicitSessionId(req) || cookies[OIDC_AUTH_COOKIE_NAME] || cookies[AUTH_COOKIE_NAME];
}

/** Store local/peer sessions on disk and keep OIDC sessions in memory only. */
export class AdminSessionStore {
  private readonly sessions = new Map<string, AdminServerSession>();

  /** Load existing local sessions; a separate path allows isolated session-store tests. */
  constructor(private readonly sessionsPath = SESSIONS_PATH) {
    this.load();
  }

  /** Best-effort load of persisted sessions, pruning any that already expired. */
  private load(): void {
    try {
      const raw = readFileSync(this.sessionsPath, 'utf8');
      const parsed = JSON.parse(raw) as AdminServerSession[];
      const now = Date.now();
      if (Array.isArray(parsed)) {
        for (const s of parsed) {
          if (s && !s.oidcSubject && typeof s.id === 'string' && typeof s.expiresAt === 'number' && s.expiresAt > now) {
            this.sessions.set(s.id, s);
          }
        }
      }
    } catch {
      // No file yet / unreadable / malformed → start with no sessions.
    }
  }

  /** Best-effort persist so a restart doesn't invalidate active sessions. */
  private persist(): void {
    try {
      // An OIDC session must not survive restart or a change to the provider configuration.
      writeFileSync(this.sessionsPath, JSON.stringify([...this.sessions.values()].filter((session) => !session.oidcSubject)));
    } catch {
      // Non-fatal: a login still works this run, it just won't survive a restart.
    }
  }

  /** Revoke expired sessions and persist only the surviving local sessions. */
  public cleanupExpired(now = Date.now()): void {
    let changed = false;
    for (const [id, session] of this.sessions.entries()) {
      if (session.expiresAt <= now) {
        this.sessions.delete(id);
        changed = true;
      }
    }
    if (changed) this.persist();
  }

  /**
   * Resolve a valid session without changing credential precedence.
   * Explicit bearer/query credentials authenticate legacy sessions only. Cookie-based
   * requests prefer a valid OIDC session, then a valid local session; an expired or
   * unknown OIDC cookie must never disable the documented local recovery path.
   */
  public getFromRequest(req: IncomingMessage): AdminServerSession | null {
    this.cleanupExpired();
    const explicit = extractExplicitSessionId(req);
    if (explicit) {
      const session = this.sessions.get(explicit);
      return session && !session.oidcSubject ? session : null;
    }
    const cookies = parseCookies(req);
    const oidcId = cookies[OIDC_AUTH_COOKIE_NAME];
    const oidc = oidcId ? this.sessions.get(oidcId) : undefined;
    if (oidc?.oidcSubject) return oidc;
    const localId = cookies[AUTH_COOKIE_NAME];
    const local = localId ? this.sessions.get(localId) : undefined;
    return local && !local.oidcSubject ? local : null;
  }

  /** Issue a fresh cryptographically random session with the selected lifetime and identity kind. */
  public create(username: string, options: { oidcSubject?: string; ttlMs?: number } = {}): AdminServerSession {
    this.cleanupExpired();
    const now = Date.now();
    const session: AdminServerSession = {
      id: randomBytes(32).toString('hex'),
      username,
      createdAt: now,
      expiresAt: now + (options.ttlMs ?? SESSION_TTL_MS),
      ...(options.oidcSubject ? { oidcSubject: options.oidcSubject } : {}),
    };
    this.sessions.set(session.id, session);
    if (!session.oidcSubject) this.persist();
    return session;
  }

  /** Revoke the request's bearer and browser sessions without retaining any OIDC identity on disk. */
  public clearFromRequest(req: IncomingMessage): void {
    const cookies = parseCookies(req);
    const ids = new Set([extractSessionId(req), cookies[AUTH_COOKIE_NAME], cookies[OIDC_AUTH_COOKIE_NAME]]);
    let changed = false;
    for (const id of ids) {
      if (id && this.sessions.delete(id)) changed = true;
    }
    if (changed) this.persist();
  }

  /** Serialize an isolated host-only OIDC cookie or the compatible legacy session cookie. */
  public buildCookie(req: IncomingMessage, session: AdminServerSession): string {
    if (session.oidcSubject) {
      const maxAge = Math.max(0, Math.ceil((session.expiresAt - Date.now()) / 1000));
      return [
        OIDC_AUTH_COOKIE_NAME + '=' + encodeURIComponent(session.id),
        'Path=/',
        'Secure',
        'HttpOnly',
        'SameSite=Lax',
        'Max-Age=' + maxAge,
      ].join('; ');
    }
    const parts = [`${AUTH_COOKIE_NAME}=${encodeURIComponent(session.id)}`, 'Path=/admin/api', 'HttpOnly', 'SameSite=Lax'];
    if (isOidcEnabled() || (req.socket as { encrypted?: boolean }).encrypted) {
      parts.push('Secure');
    }
    return parts.join('; ');
  }

  /** Serialize deletion of the legacy admin session cookie. */
  public buildExpiredCookie(req: IncomingMessage): string {
    const parts = [`${AUTH_COOKIE_NAME}=`, 'Path=/admin/api', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
    if (isOidcEnabled() || (req.socket as { encrypted?: boolean }).encrypted) {
      parts.push('Secure');
    }
    return parts.join('; ');
  }

  /** Serialize deletion of the isolated host-only OIDC session cookie. */
  public buildExpiredOidcCookie(): string {
    return [OIDC_AUTH_COOKIE_NAME + '=', 'Path=/', 'Secure', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'].join('; ');
  }

  /** Issue a local login cookie and clear any obsolete OIDC browser state. */
  public buildLocalLoginCookies(req: IncomingMessage, session: AdminServerSession): string | string[] {
    const cookie = this.buildCookie(req, session);
    return isOidcEnabled() || parseCookies(req)[OIDC_AUTH_COOKIE_NAME] ? [cookie, this.buildExpiredOidcCookie()] : cookie;
  }

  /** Clear both cookie kinds; a stale OIDC cookie must not shadow a later local login. */
  public buildExpiredCookies(req: IncomingMessage): string[] {
    return [this.buildExpiredCookie(req), this.buildExpiredOidcCookie()];
  }
}

/** Enumerate the narrow set of routes that must work before authentication. */
export function isPublicAdminApiRoute(pathname: string, method: string): boolean {
  if (method === 'OPTIONS') return true;
  if (pathname === '/info' && method === 'GET') return true;
  // Self-guarding: refuses once an admin exists, so it can only bootstrap the first.
  if (pathname === '/auth/setup' && method === 'POST') return true;
  if (pathname === '/auth/login' && method === 'POST') return true;
  if (pathname === '/auth/logout' && method === 'POST') return true;
  if (pathname === '/auth/me' && method === 'GET') return true;
  // Browser navigations before login; the callback validates a one-use transaction.
  if (method === 'GET' && (pathname === '/auth/oidc/login' || pathname === '/auth/oidc/callback')) return true;
  if (/^\/spotify\/auth\/callback/.test(pathname)) return true;
  // Read-only list of peer audioservers (LAN-local, low-sensitivity) — the
  // player reads this to discover/switch servers without an admin login.
  if (pathname === '/audioservers' && method === 'GET') return true;
  return false;
}
