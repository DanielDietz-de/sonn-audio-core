/**
 * @file Browser-bound OIDC transaction store.
 * Bounds memory usage, expires pending transactions, prevents replay and isolates browser attempts.
 * PKCE verifiers, nonce and state remain process-local and are discarded on consumption or restart.
 */
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { randomNonce, randomPKCECodeVerifier, randomState } from 'openid-client';

export const OIDC_TRANSACTION_COOKIE = '__Host-sonn_oidc_transaction';
const TRANSACTION_TTL_MS = 5 * 60 * 1000;
const MAX_TRANSACTIONS = 256;
const MAX_TRANSACTIONS_PER_CLIENT = 8;

/** Server-only transient authorization state; never log or persist these values. */
export interface OidcTransaction {
  state: string;
  nonce: string;
  verifier: string;
  browserSecret: string;
  expiresAt: number;
}

/** A bounded, short-lived, single-use transaction store bound to the initiating browser. */
export class OidcTransactions {
  private readonly pending = new Map<string, OidcTransaction & { clientKey: string }>();

  /**
   * Allocate an independent login attempt after pruning expired state.
   * @param now Current epoch milliseconds; injectable for expiry tests.
   * @param clientKey Normalized network client identity; never a browser-supplied arbitrary value.
   * @returns Fresh transaction, or null if the client or global admission limit is reached.
   */
  public begin(now = Date.now(), clientKey = 'unknown'): OidcTransaction | null {
    let clientPending = 0;
    for (const [state, transaction] of this.pending) {
      if (transaction.expiresAt <= now) this.pending.delete(state);
      else if (transaction.clientKey === clientKey) clientPending++;
    }
    if (this.pending.size >= MAX_TRANSACTIONS || clientPending >= MAX_TRANSACTIONS_PER_CLIENT) return null;
    const transaction: OidcTransaction & { clientKey: string } = {
      clientKey,
      state: randomState(),
      nonce: randomNonce(),
      verifier: randomPKCECodeVerifier(),
      browserSecret: randomBytes(32).toString('base64url'),
      expiresAt: now + TRANSACTION_TTL_MS,
    };
    this.pending.set(transaction.state, transaction);
    return transaction;
  }

  /**
   * Atomically consume an unexpired attempt bound to the initiating browser.
   * @param state Returned authorization state.
   * @param browserSecret Host-only cookie value, compared in constant time.
   * @param now Current epoch milliseconds.
   * @returns The single-use transaction or null for expiry, replay or a foreign browser.
   */
  public consume(state: string, browserSecret: string, now = Date.now()): OidcTransaction | null {
    const transaction = this.pending.get(state);
    if (!transaction) return null;
    if (transaction.expiresAt <= now) {
      this.pending.delete(state);
      return null;
    }
    const expected = Buffer.from(transaction.browserSecret);
    const received = Buffer.from(browserSecret);
    if (expected.length !== received.length || !timingSafeEqual(expected, received)) return null;
    this.pending.delete(state);
    return transaction;
  }
}

/**
 * Serialize the short-lived host-only transaction cookie or its deletion.
 * The Secure, HttpOnly, SameSite=Lax attributes permit the top-level provider callback
 * without letting a sibling domain inject a browser binding.
 */
export function oidcTransactionCookie(secret: string, clear = false): string {
  return [
    OIDC_TRANSACTION_COOKIE + '=' + encodeURIComponent(secret),
    'Path=/',
    'Secure',
    'HttpOnly',
    'SameSite=Lax',
    'Max-Age=' + (clear ? '0' : String(TRANSACTION_TTL_MS / 1000)),
  ].join('; ');
}
