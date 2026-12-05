/**
 * @file Shared administration authentication types and cookie constants.
 * Separates session identity and lifetime from Miniserver protocol errors.
 */
/** Internal application session; never a provider access or refresh token. */
export type AdminServerSession = {
  id: string;
  username: string;
  createdAt: number;
  expiresAt: number;
  /** Stable provider subject for OIDC sessions, which never enter the local user store. */
  oidcSubject?: string;
};

export type HashAlgorithm = 'SHA1' | 'SHA256';

export const AUTH_COOKIE_NAME = 'lox_admin_session';
/** A separate host-only cookie prevents sibling subdomains from injecting an OIDC session. */
export const OIDC_AUTH_COOKIE_NAME = '__Host-sonn_oidc_session';
export const SESSION_TTL_MS = 1000 * 60 * 60 * 12;
export const MINISERVER_ADMIN_PERMISSION = 1;

export type MiniserverAuthErrorCode =
  | 'invalid-credentials'
  | 'insufficient-permissions'
  | 'miniserver-unreachable'
  | 'miniserver-protocol'
  | 'miniserver-not-configured';

export class MiniserverAuthError extends Error {
  constructor(
    public readonly code: MiniserverAuthErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'MiniserverAuthError';
  }
}
