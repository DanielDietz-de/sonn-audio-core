/**
 * @file Native OIDC admin HTTP routes.
 * Owns browser redirects, safe error responses, first-run completion and application-session rotation.
 * Protocol validation and transient transaction management are separate, independently tested modules.
 */
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { OidcSettings } from '@/config/oidc';
import type { ConfigPort } from '@/ports/ConfigPort';
import type { ComponentLogger } from '@/shared/logging/logger';
import { type AdminSessionStore, parseCookies } from '@/adapters/http/adminApi/auth/adminSessionStore';
import { DiscoveryOidcClient, type OidcClient } from '@/adapters/http/adminApi/auth/oidcClient';
import { OIDC_TRANSACTION_COOKIE, OidcTransactions, oidcTransactionCookie } from '@/adapters/http/adminApi/auth/oidcTransactions';
import type { Route } from '@/adapters/http/adminApi/routeTypes';
import { oidcClientKey } from '@/adapters/http/adminApi/auth/oidcRequestPolicy';

/** Dependencies supplied by the existing admin API; no access to provider credentials in the UI. */
type OidcHandlerDeps = {
  configPort: ConfigPort;
  sessionStore: AdminSessionStore;
  log: ComponentLogger;
  sendJson: (res: ServerResponse, status: number, payload: unknown) => void;
};

/** Prevent caching or forwarding the callback URL and its transient authorization code. */
function noCache(res: ServerResponse): void {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
}

/** Complete a browser navigation with HTTP 303 and no response body. */
function redirect(res: ServerResponse, destination: string): void {
  res.statusCode = 303;
  res.setHeader('Location', destination);
  res.end();
}

type OidcError = 'busy' | 'unavailable' | 'invalid-transaction' | 'denied' | 'failed';

/** Return only an allowlisted error code to the same-origin admin UI. */
function fail(res: ServerResponse, code: OidcError): void {
  // Fixed destinations and a small set of public error codes; no provider error details.
  redirect(res, '/admin/?oidc_error=' + code);
}

/** The registered redirect URI is authoritative; never reconstruct it from proxy headers. */
export function oidcCallbackUrl(rawUrl: string, redirectUri: string): URL {
  const queryAt = rawUrl.indexOf('?');
  const callback = new URL(redirectUri);
  if (queryAt !== -1) callback.search = rawUrl.slice(queryAt);
  return callback;
}

/**
 * Register the two pre-authentication browser routes for an enabled, validated OIDC client.
 * @param deps Existing configuration, session store, and safe application logger.
 * @param settings Validated provider configuration and authorization policy.
 * @param client Protocol adapter (injectable for tests).
 * @param transactions Bounded process-local transaction store.
 * @returns Login and callback routes; both refuse to create a session unless validation succeeds.
 */
export function buildOidcRoutes(
  deps: OidcHandlerDeps,
  settings: OidcSettings,
  client: OidcClient = new DiscoveryOidcClient(settings),
  transactions = new OidcTransactions(),
): Route[] {
  return [
    {
      method: 'GET',
      pattern: /^\/auth\/oidc\/login$/,
      /** Initiate an authorization attempt without exposing the verifier or provider credentials. */
      handler: async (req, res) => {
        noCache(res);
        const transaction = transactions.begin(Date.now(), oidcClientKey(req, settings.trustLoopbackProxy));
        if (!transaction) {
          fail(res, 'busy');
          return;
        }
        try {
          const destination = await client.authorizationUrl(transaction);
          res.setHeader('Set-Cookie', oidcTransactionCookie(transaction.browserSecret));
          redirect(res, destination.href);
        } catch {
          transactions.consume(transaction.state, transaction.browserSecret);
          deps.log.warn('OIDC authorization could not be started');
          fail(res, 'unavailable');
        }
      },
    },
    {
      method: 'GET',
      pattern: /^\/auth\/oidc\/callback$/,
      /** Validate and consume the callback before committing first-run state or a session. */
      handler: async (req: IncomingMessage, res: ServerResponse) => {
        noCache(res);
        const callback = oidcCallbackUrl(req.url ?? '', settings.redirectUri);
        const states = callback.searchParams.getAll('state');
        const browserSecret = parseCookies(req)[OIDC_TRANSACTION_COOKIE];
        const transaction = states.length === 1 && states[0] && browserSecret ? transactions.consume(states[0], browserSecret) : null;
        if (!transaction) {
          fail(res, 'invalid-transaction');
          return;
        }
        res.setHeader('Set-Cookie', oidcTransactionCookie('', true));
        if (callback.searchParams.has('error') || callback.searchParams.getAll('code').length !== 1) {
          fail(res, 'failed');
          return;
        }
        try {
          const identity = await client.authenticate(callback, transaction);
          if (!identity) {
            fail(res, 'denied');
            return;
          }
          // Persist enrollment before every successful session issuance. The repository
          // can retain an in-memory mutation after a failed storage write, so inspecting
          // the flags alone is not evidence that the durable boundary was committed.
          // Repeating the idempotent write also makes a later login recover safely.
          await deps.configPort.updateConfig((config) => {
            config.system.audioserver.setupComplete = true;
            config.system.audioserver.oidcEnrollmentComplete = true;
          });
          // Rotate the preceding session. OIDC sessions are short-lived and memory-only.
          deps.sessionStore.clearFromRequest(req);
          const session = deps.sessionStore.create(identity.username, {
            oidcSubject: identity.subject,
            ttlMs: settings.sessionSeconds * 1000,
          });
          res.setHeader('Set-Cookie', [oidcTransactionCookie('', true), deps.sessionStore.buildCookie(req, session)]);
          redirect(res, '/admin/');
        } catch {
          // OAuth errors can contain credentials, codes or raw provider responses. Do not log them.
          deps.log.warn('OIDC callback authentication failed');
          fail(res, 'failed');
        }
      },
    },
  ];
}
