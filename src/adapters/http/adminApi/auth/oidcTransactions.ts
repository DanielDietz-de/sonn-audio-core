import { randomBytes, timingSafeEqual } from 'node:crypto';
import { randomNonce, randomPKCECodeVerifier, randomState } from 'openid-client';

export const OIDC_TRANSACTION_COOKIE = '__Host-sonn_oidc_transaction';
const TRANSACTION_TTL_MS = 5 * 60 * 1000;
const MAX_TRANSACTIONS = 256;

export interface OidcTransaction {
  state: string;
  nonce: string;
  verifier: string;
  browserSecret: string;
  expiresAt: number;
}

/** A bounded, short-lived, single-use transaction store bound to the initiating browser. */
export class OidcTransactions {
  private readonly pending = new Map<string, OidcTransaction>();

  public begin(now = Date.now()): OidcTransaction | null {
    for (const [state, transaction] of this.pending) {
      if (transaction.expiresAt <= now) this.pending.delete(state);
    }
    if (this.pending.size >= MAX_TRANSACTIONS) return null;
    const transaction: OidcTransaction = {
      state: randomState(),
      nonce: randomNonce(),
      verifier: randomPKCECodeVerifier(),
      browserSecret: randomBytes(32).toString('base64url'),
      expiresAt: now + TRANSACTION_TTL_MS,
    };
    this.pending.set(transaction.state, transaction);
    return transaction;
  }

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

/** Host-only cookie prevents sibling subdomains from injecting a login binding. */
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
