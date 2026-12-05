# OpenID Connect for the admin console

OIDC is optional and disabled by default. It authenticates administrators of the
web console. Existing local and Loxone logins, music-service accounts, the player
API and Subsonic authentication retain their existing behavior.

## Provider registration

Register a confidential web application with your identity provider. Enable
Authorization Code flow, PKCE S256, signed ID tokens (for example RS256), and
client_secret_basic token authentication. Register exactly this redirect URI
(replace the example host):

    https://audio.example.org/admin/api/auth/oidc/callback

The provider must place the configured administrator group claim in the signed
ID token. A valid account without the exact configured group cannot authenticate
to the admin console. The provider's issuer must match its discovery metadata
exactly, including any trailing slash.

For Authentik, create an OAuth2/OpenID provider and application, configure the
strict redirect URI, bind the required group to the application, and use a scope
mapping that exposes the relevant groups in the ID token. The default claim is
groups. Configure MFA and other authentication policy at the identity provider.

## Server settings

Set the following environment variables on the core process:

| Variable | Required | Meaning |
| --- | --- | --- |
| SONN_OIDC_ENABLED | Yes, to enable | true; defaults to disabled |
| SONN_OIDC_ISSUER | Yes | Exact HTTPS issuer identifier |
| SONN_OIDC_CLIENT_ID | Yes | Confidential client ID |
| SONN_OIDC_CLIENT_SECRET_FILE | One secret source | Path to a protected secret file |
| SONN_OIDC_CLIENT_SECRET | Alternative | Confidential client secret |
| SONN_OIDC_REDIRECT_URI | Yes | Exact external HTTPS callback |
| SONN_OIDC_ADMIN_GROUP | Yes | Exact group allowed to administer the server |
| SONN_OIDC_GROUPS_CLAIM | No | ID-token claim; defaults to groups |
| SONN_OIDC_SCOPE | No | Defaults to openid profile; add provider-specific scopes if needed |
| SONN_OIDC_TRUST_LOOPBACK_PROXY | No | true only for a trusted loopback proxy that overwrites X-Forwarded-For with one client IP |
| SONN_OIDC_SESSION_SECONDS | No | Local session lifetime, 300-43200 seconds; default 3600 |

Example (values are placeholders, not actual credentials):

    SONN_OIDC_ENABLED=true
    SONN_OIDC_ISSUER=https://idp.example.org/application/o/sonn/
    SONN_OIDC_CLIENT_ID=sonn
    SONN_OIDC_CLIENT_SECRET_FILE=/run/secrets/sonn_oidc_client_secret
    SONN_OIDC_REDIRECT_URI=https://audio.example.org/admin/api/auth/oidc/callback
    SONN_OIDC_ADMIN_GROUP=sonn-admins

Mount the secret read-only and restrict it to the core process. Do not commit
secrets, provider configuration, or real callback credentials. If the identity
provider uses a private CA, install its CA certificate in the runtime trust
store (for Node.js, NODE_EXTRA_CA_CERTS may be used at process startup).
Do not disable TLS certificate validation.

## Behavior and security boundaries

- In OIDC mode, the admin API requires authentication from first startup.
  The anonymous local-administrator creation endpoint is disabled.
- A successful authorized OIDC login completes the initial setup; it does not
  create a local account or store the identity provider password.
- Discovery, authorization-code exchange and ID-token validation use
  openid-client. Login transactions use PKCE S256, state, nonce and a
  short-lived browser-binding cookie. At most eight transactions per client and
  256 globally may be pending. They expire in five minutes and are consumed once.
  For a loopback reverse proxy, explicitly enable SONN_OIDC_TRUST_LOOPBACK_PROXY
  only when the proxy replaces untrusted X-Forwarded-For with one client IP.
  Use network-level rate limiting for distributed denial-of-service protection.
- OIDC admin sessions use a distinct host-only, cookie-only Secure, HttpOnly,
  SameSite=Lax cookie with a lifetime matching the session. They are
  memory-resident. State-changing admin requests carrying this cookie must originate
  from the registered console origin; sibling-domain and unverified-origin requests are rejected. Provider tokens are not stored or exposed. A restart
  invalidates OIDC sessions. Group membership is checked on every new login;
  changes at the provider take effect for an existing session on expiry or
  sign-out. Local sign-out revokes the application session, not the global
  identity-provider session. There is no refresh-token or global logout flow.
- OIDC login requires the console's canonical HTTPS origin; cross-origin peer
  switching via bearer tokens is still available for existing local accounts.
- Invalid configuration fails closed. An identity-provider outage does not
  grant access. Keep a pre-existing, strong local administrator account as
  a break-glass option where operationally required.
- Successful OIDC sign-in confirms a durable enrollment write before issuing
  each application session, independently of the welcome screen. A failed write
  refuses sign-in and is retried on a later authorization attempt. Disabling OIDC after enrollment does not reopen the admin API
  or anonymous local-administrator creation. Create and verify a local admin
  account before disabling the provider; otherwise the server remains locked
  until OIDC is restored or the operator performs an authorized offline recovery.
  Do not remove the enrollment flag to recover access. A deliberate authenticated
  factory reset is a separate operation.
- This is admin authentication, not an access-control layer for the player,
  UPnP, Sonos, Loxone, Subsonic or other LAN-facing protocols. Keep the
  backend port restricted to trusted networks and terminate HTTPS at a
  reverse proxy; do not expose unrestricted playback/control APIs to the
  internet. Avoid logging authorization callback query strings.

## Validation

Test successful sign-in with an allowed group, rejection of a valid user outside
the group, invalid/expired/replayed login transactions, provider unavailability,
logout, session expiry, restart, and fallback local authentication. Verify that
the standalone player and Subsonic service accounts remain unaffected. Use a
test provider and a fresh browser profile for the end-to-end checks.

### Reproducible development checks

From a Core checkout with installed development dependencies, run:

    npm run audit:oidc-docs
    npm run lint
    npm test
    npm audit

For combined qualification, check out the matching admin UI under
`data/module_code/adminui`. Install its dependencies, run its typecheck and
strict design audit, build it, then install Chromium with
`npx playwright install chromium` and run `npm run test:oidc`. The browser
regression script uses synthetic HTTP responses and cannot exercise a real account.
From the Core checkout, `npm run audit:oidc-docs -- --with-admin-ui` also checks
the UI documentation. Use `BUILD_CHANNEL=dev ADMINUI_SOURCE=local npm run build`
for a combined development artifact.

A clean dependency audit reports known advisories, not proof that no undiscovered
security issues exist. Final deployment acceptance still requires the operator's
interactive sign-in and the authorization and logout checks against the real provider.


### Updates on externally managed installations

Until OIDC-compatible bundles are published upstream, the standard built-in update
mechanism can replace an OIDC-capable console or core with one that does not
support native sign-in. Set `SONN_MANAGED_UPDATES=true` on deployments that
install a qualified combined artifact (for example a pinned container image).
The server then rejects in-place Core, Admin UI, Player and component package
updates before any installation starts. Version discovery and release links
remain available, and the console explains that updates are managed externally.
This policy is optional and independent of OIDC; ordinary installations retain
their existing update behavior. Update the source and lockfiles, run the complete
qualification, and replace the image without resetting persistent data.
