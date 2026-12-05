import * as oidc from 'openid-client';
import type { OidcSettings } from '@/config/oidc';
import type { OidcTransaction } from '@/adapters/http/adminApi/auth/oidcTransactions';

export interface OidcIdentity {
  subject: string;
  username: string;
}

/** Authorize only an exact group in a verified ID token; never trust email or proxy headers. */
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

export interface OidcClient {
  authorizationUrl(transaction: OidcTransaction): Promise<URL>;
  authenticate(callback: URL, transaction: OidcTransaction): Promise<OidcIdentity | null>;
}

/** Delegate discovery, token exchange and cryptographic validation to openid-client. */
export class DiscoveryOidcClient implements OidcClient {
  private configuration?: Promise<oidc.Configuration>;

  constructor(
    private readonly settings: OidcSettings,
    private readonly fetch?: oidc.CustomFetch,
  ) {}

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
