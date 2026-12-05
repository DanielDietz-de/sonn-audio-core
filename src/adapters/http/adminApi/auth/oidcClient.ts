/**
 * @file OIDC relying-party protocol adapter.
 * Delegates protocol and cryptographic verification to openid-client and maps only verified claims.
 * No provider tokens are persisted, exposed to the UI or converted into local password accounts.
 */
import * as oidc from 'openid-client';
import type { OidcSettings } from '@/config/oidc';
import type { OidcTransaction } from '@/adapters/http/adminApi/auth/oidcTransactions';

/** Authorized identity from a verified ID token; not a local password account. */
export interface OidcIdentity {
  subject: string;
  username: string;
}

/**
 * Map already validated claims to an administrator identity.
 * @param claims Verified ID-token claims from the configured issuer.
 * @param settings Exact issuer and administrator group policy.
 * @returns Stable subject and display name, or null when authorization fails.
 * Never grant access based on email, partial group matches or proxy headers.
 */
export function authorizedIdentity(claims: Record<string, unknown> | undefined, settings: OidcSettings): OidcIdentity | null {
  if (!claims || claims.iss !== settings.issuer || typeof claims.sub !== 'string' || !claims.sub) {
    return null;
  }
  const groups = claims[settings.groupsClaim];
  if (!Array.isArray(groups) || !groups.some((group) => group === settings.adminGroup)) return null;
  const preferred = claims.preferred_username;
  const username =
    typeof preferred === 'string' && preferred.length <= 128 && /^[A-Za-z0-9._@-]+$/.test(preferred) ? preferred : 'OIDC administrator';
  return { subject: claims.sub, username };
}

/** Injectable boundary for the OIDC authorization-code protocol. */
export interface OidcClient {
  /** Build the authorization redirect using the server-side transaction. */
  authorizationUrl(transaction: OidcTransaction): Promise<URL>;
  /** Exchange the callback code and authorize the cryptographically verified identity. */
  authenticate(callback: URL, transaction: OidcTransaction): Promise<OidcIdentity | null>;
}

/** Delegate discovery, token exchange and cryptographic validation to openid-client. */
export class DiscoveryOidcClient implements OidcClient {
  private configuration?: Promise<oidc.Configuration>;

  /** Construct the client with validated settings and optional test-only HTTP transport. */
  constructor(
    private readonly settings: OidcSettings,
    private readonly fetch?: oidc.CustomFetch,
  ) {}

  /** Cache discovery per process; clear a failed discovery so later logins can recover. */
  private discover(): Promise<oidc.Configuration> {
    if (!this.configuration) {
      const settings = this.settings;
      this.configuration = oidc
        .discovery(new URL(settings.issuer), settings.clientId, settings.clientSecret, oidc.ClientSecretBasic(settings.clientSecret), {
          timeout: 10,
          execute: [oidc.enableNonRepudiationChecks],
          ...(this.fetch ? { [oidc.customFetch]: this.fetch } : {}),
        })
        .catch((error: unknown) => {
          // A temporary provider outage must not poison future attempts.
          this.configuration = undefined;
          throw error;
        });
    }
    return this.configuration;
  }

  /** Bind the authorization request to the callback, state, nonce and S256 PKCE challenge. */
  public async authorizationUrl(transaction: OidcTransaction): Promise<URL> {
    const configuration = await this.discover();
    return oidc.buildAuthorizationUrl(configuration, {
      redirect_uri: this.settings.redirectUri,
      response_type: 'code',
      response_mode: 'query',
      scope: this.settings.scope,
      state: transaction.state,
      nonce: transaction.nonce,
      code_challenge_method: 'S256',
      code_challenge: await oidc.calculatePKCECodeChallenge(transaction.verifier),
    });
  }

  /**
   * Exchange one authorization code and validate issuer, audience, signature, expiry, state and nonce.
   * @returns Authorized identity or null for a verified but unauthorized account.
   * @throws On protocol, validation or provider failure. Provider tokens never leave this boundary.
   */
  public async authenticate(callback: URL, transaction: OidcTransaction): Promise<OidcIdentity | null> {
    const configuration = await this.discover();
    const tokens = await oidc.authorizationCodeGrant(configuration, callback, {
      expectedState: transaction.state,
      expectedNonce: transaction.nonce,
      pkceCodeVerifier: transaction.verifier,
      idTokenExpected: true,
    });
    // Do not persist tokens or return them to the browser. The application session
    // remains distinct from the OIDC subject and from local/Subsonic user accounts.
    return authorizedIdentity(tokens.claims(), this.settings);
  }
}
