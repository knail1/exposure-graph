# ADR 0002: OAuth and token lifecycle

- Status: accepted
- Date: 2026-12-15
- Code: `src/exposure_graph/auth/` (`oauth.py`, `google.py`, `microsoft.py`, `accounts.py`)
- Spec: [docs/specs/email-oauth-connector.md](../specs/email-oauth-connector.md)

## Context

The Gmail connector set the pattern: desktop authorization code with PKCE on a loopback redirect, identity from a validated ID token, an expected-account check, the refresh token in the Keychain, and the access token in memory. Google Drive and OneDrive need the same guarantees without a second, divergent implementation.

## Decision

- **One shared core.** `auth/oauth.py` holds everything that isn't provider-specific: error types, PKCE, JWT claim decoding, token responses, common ID-token checks (audience, expiry, nonce, subject), and the single-use loopback receiver. `google.py` re-exports these names, so its public API and tests are unchanged.
- **One grant per source.** Google access is requested as named grants: `gmail` (gmail.readonly) and `drive` (drive.metadata.readonly). The base grant stays minimal, as the connector spec requires. `accounts grant <email> drive` adds a grant later through incremental consent (`include_granted_scopes=true`). The new token must belong to the same Google account (`expected_sub`); otherwise it's revoked and refused. If the user unticks the scope on Google's consent screen, the account keeps its other access and the command says so.
- **Microsoft as a public client.** `microsoft.py` uses the same PKCE and loopback flow against the v2.0 endpoints with no client secret. It validates the per-tenant issuer against the token's `tid`, the audience, the nonce, and the expiry. The expected account is matched on `email`, else `preferred_username`. Microsoft has no `email_verified` claim, so the address is used only to check intent, never to grant anything. Refresh tokens rotate on every refresh and are replaced in the Keychain.
- **Revocation.** Removing a Google account revokes the grant at Google. Microsoft has no revocation endpoint for this flow, so removing an account deletes the local token and points the user to the account consent page.
- **Credentials.** `OAuthCredentials` caches the access token in memory and refreshes 60 s before expiry or once after a 401. It stores a rotated refresh token. An `invalid_grant` (Google) or `invalid_grant`, `interaction_required`, or `consent_required` (Microsoft) raises `ReauthRequired`. That marks the source `reauth_required` while the other accounts keep scanning. A Keychain that can't be read (locked, or access denied) raises `OAuthError`, naming only the exception type. That fails one account, not the whole source.

## Consequences

- Adding Outlook mail later means requesting `Mail.Read` on the same Microsoft flow. No new auth code is needed.
- Both Google scopes are restricted. Publishing needs Google verification, and possibly CASA, as before (todo.md §10).
- Microsoft setup needs an app registration with the `http://localhost` redirect. The steps are in docs/specs/backend.md.
