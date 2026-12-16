# Tech spec: email OAuth connector (Gmail first, multi-account)

| | |
|---|---|
| Status | Implemented (v0.1, Gmail) |
| Code | `src/exposure_graph/auth/`, `src/exposure_graph/collectors/gmail.py`, `src/exposure_graph/cli.py` |
| Tests | `tests/test_google_oauth.py`, `tests/test_accounts.py`, `tests/test_gmail.py` |
| Origin | Pattern learned from athena's email connector (Go): `internal/email/oauth.go`, `internal/email/gmail.go`, `cmd/scanner/main.go`, `docs/architecture/email-connector.md` |

This spec is written so the component can be rebuilt from scratch. It covers what the component does, the pattern it inherits from athena, what changed and why, and every decision a reimplementation has to make.

---

## 1. Goal

Let a person connect one or more email accounts through OAuth 2.0 / OpenID Connect and grant read-only access. Then collect message **metadata** from each mailbox to feed the exposure graph: which services the person has accounts with, security notices, and forwarding.

Requirements:
- **R1:** Connect a specific mailbox and refuse a token for a different one. You state the address you intend to connect, and any other account is rejected.
- **R2:** Connect and scan **multiple** mailboxes, one at a time or all together.
- **R3:** Read-only. Never send, modify, or delete mail.
- **R4:** Headers only by default. Never read or store message bodies in this component.
- **R5:** Tokens are stored only in the OS secret store, never in files, logs, or output.
- **R6:** Disconnecting an account revokes the grant at Google, not just locally.
- **R7:** Survive expired access tokens, rate limits, and transient errors without user action.

Non-goals (inherited from athena's OAuth policy, `docs/oauth/README.md` in athena):
- Never use mail access to drive sign-in flows at third-party services: no reading verification codes or "is this you" links, and no reusing Google tokens for "Sign in with Google". Doing so would break Google's Limited Use policy and turn the tool into an account-takeover tool.
- No server-side token storage. See §9.

---

## 2. What athena does (the pattern)

athena is a Go microservice system for account cleanup. Its email path:

1. **Consent URL:** `GET https://accounts.google.com/o/oauth2/v2/auth` with `response_type=code`, `access_type=offline`, `prompt=consent`, a random `state`, and scopes `gmail.readonly` (plus `userinfo.email` in the scanner).
2. **Callback:** an HTTP handler on `localhost:3000/oauth/callback` receives `code`, then `POST https://oauth2.googleapis.com/token` with `grant_type=authorization_code` and the client ID and secret.
3. **Identity:** `GET /oauth2/v2/userinfo?access_token=…` to learn the mailbox address.
4. **Persistence:** access and refresh tokens and the email go to `~/.athena/tokens.json` (mode 0600). One account only. The design doc calls for KMS envelope encryption in DynamoDB, but that wasn't built.
5. **Refresh:** on startup and on an HTTP 401 for the first page, `POST /token` with `grant_type=refresh_token`.
6. **Scan:** `GET gmail/v1/users/me/messages?q=<account-signal query>&maxResults=…` with pagination. Then for each ID, `GET …/messages/{id}?format=metadata&metadataHeaders=From&…`. It extracts From, sender domain, Subject, Date, List-Unsubscribe, and the DKIM `d=` domain.
7. **Account-signal query:** `subject:(welcome OR verify OR confirm OR subscribe OR "reset your password" OR "your account" OR "your order")`.

## 3. What changed in the port and why

| Area | athena | exposure-graph | Why |
|---|---|---|---|
| Language | Go | Python 3.11+, stdlib plus `keyring` | Matches this repo's prototype stack (todo.md §8) |
| Client type | Web app, fixed redirect `localhost:3000` | **Desktop app**, loopback `127.0.0.1:<random port>` | Local-first app; no port conflicts |
| Code exchange | Client secret only | **PKCE S256** + client secret | A desktop client secret can't be kept secret; PKCE blocks code interception |
| CSRF | `state` in the service; none in the scanner | `state` always, compared in constant time | Scanner had no CSRF protection |
| Identity | userinfo call with token **in the query string** | **OIDC ID token** (`openid email`), with iss, aud, exp, nonce, and `email_verified` validated | Tokens in URLs leak into logs; the ID token gives identity with no extra call |
| Account key | Email | Google `sub` (stable ID), with email for display | Email addresses can change |
| Target mailbox | None | `login_hint` + **expected-email check; a mismatch revokes the grant** | R1 |
| Accounts | One | Many: an index file plus one Keychain item per account | R2 |
| Token storage | Plaintext JSON file | **Keychain** refresh token; access token in memory only | R5 |
| Refresh | On 401 for the first page only | Before expiry (60 s skew) and on 401 for any request; handles rotation | athena failed mid-scan after an hour |
| `invalid_grant` | Generic failure | `ReauthRequired`, so the scan of other accounts goes on | R7 |
| Rate limits | None in the scanner | Exponential backoff on 429, 5xx, and 403 `rateLimitExceeded`/`userRateLimitExceeded` | R7 |
| Disconnect | None | Delete from Keychain + `POST /revoke` | R6 |
| Errors | Many ignored (`_ =`) | All checked; token values never appear in error text | Correctness, R5 |

---

## 4. Architecture

```mermaid
sequenceDiagram
    participant U as User
    participant CLI as exposure-graph CLI
    participant LB as Loopback server (127.0.0.1:random)
    participant B as Browser
    participant G as Google OAuth
    participant KC as macOS Keychain
    participant GM as Gmail API

    U->>CLI: accounts add --email you@example.com
    CLI->>LB: bind 127.0.0.1:0
    CLI->>CLI: state, nonce, PKCE verifier/challenge
    CLI->>B: open consent URL (login_hint, code_challenge)
    B->>G: user signs in, grants openid email gmail.readonly
    G->>B: 302 to http://127.0.0.1:port/?code&state
    B->>LB: GET /?code&state
    LB->>CLI: code, state
    CLI->>CLI: compare state
    CLI->>G: POST /token (code, code_verifier, client_id, secret)
    G-->>CLI: access_token, refresh_token, id_token
    CLI->>CLI: validate ID token; email == expected? else revoke + fail
    CLI->>KC: store refresh_token under google:<sub>
    CLI->>CLI: add {email, sub, scopes} to accounts.json

    U->>CLI: scan gmail --all
    loop each account
        CLI->>KC: read refresh_token
        CLI->>G: POST /token (refresh)
        CLI->>GM: messages.list (q, pageToken)
        CLI->>GM: messages.get format=metadata
        CLI-->>U: JSON lines of EmailMetadata
    end
```

### Modules

| Module | Responsibility |
|---|---|
| `http.py` | `Transport` protocol + `urllib_transport`. Returns non-2xx responses instead of raising, so callers branch on status. Injected everywhere to keep tests offline. |
| `auth/google.py` | PKCE, consent URL, loopback server, code exchange, ID token validation, refresh, revoke, `finish_authorization` (expected-email enforcement). |
| `auth/accounts.py` | `SecretBackend` (Keychain or memory), `AccountStore` (index + secrets), `GoogleCredentials` (per-account access token cache and refresh). |
| `collectors/gmail.py` | `GmailClient` per mailbox: list, get metadata, scan; header parsing; retry and backoff. |
| `cli.py` | `accounts add | list | remove`, `scan gmail --account X | --all`. |

---

## 5. Protocol details

### 5.1 Consent request
`GET https://accounts.google.com/o/oauth2/v2/auth` with:

| Param | Value | Notes |
|---|---|---|
| `client_id` | Desktop client ID | |
| `redirect_uri` | `http://127.0.0.1:<port>` | Desktop clients accept any loopback port without registering it |
| `response_type` | `code` | |
| `scope` | `openid email https://www.googleapis.com/auth/gmail.readonly` | |
| `access_type` | `offline` | Needed for a refresh token |
| `prompt` | `consent` | Makes Google issue a refresh token again on reconnect |
| `state` | 24 random bytes, base64url | CSRF |
| `nonce` | 24 random bytes, base64url | Binds the ID token to this request |
| `code_challenge` | base64url(SHA-256(verifier)) | Verifier is 32 random bytes, base64url (43 chars) |
| `code_challenge_method` | `S256` | |
| `login_hint` | Expected email, if given | Preselects the account; **not** enforcement |

The loopback server answers only requests carrying `code` or `error`. It doesn't log the request line, because that contains the code. It stops after one hit or after 300 s.

### 5.2 Token exchange
`POST https://oauth2.googleapis.com/token`, form-encoded: `grant_type=authorization_code`, `code`, `client_id`, `client_secret` (Google requires it even for desktop clients, although it isn't confidential), `redirect_uri` (identical to the consent request), `code_verifier`.

### 5.3 ID token validation
The ID token comes straight from the token endpoint over TLS, so per OIDC Core §3.1.3.7 we validate claims without checking the signature:
- `iss` ∈ {`accounts.google.com`, `https://accounts.google.com`}
- `aud` = our client ID (or contains it)
- `exp` > now − 60 s
- `nonce` = the request nonce
- `email` present and `email_verified` is `true`
- `sub` present

An ID token received any other way (for example from another process) **must** have its signature verified against Google's JWKS. This component never accepts one that way.

### 5.4 Expected mailbox (R1)
If `--email` is given, the lowercased ID-token email must equal it. On mismatch, revoke the just-issued token (`POST /revoke`) and fail. Nothing is stored.

### 5.5 Refresh
`POST /token` with `grant_type=refresh_token`. Access tokens last about 1 hour; refresh when less than 60 s remain or on any 401 (once per request). If the response carries a new `refresh_token`, replace the stored one. `error=invalid_grant` raises `ReauthRequired`; the CLI reports that account and continues with the others.

### 5.6 Revoke
`POST https://oauth2.googleapis.com/revoke` with `token=<refresh_token>`. This revokes the whole grant. `accounts remove` revokes first and deletes locally either way.

---

## 6. Gmail collection

- `GET /gmail/v1/users/me/messages?q=…&maxResults=500[&pageToken=…]`. The default `q` is athena's account-signal query; `--query ''` scans all mail.
- `GET /gmail/v1/users/me/messages/{id}?format=metadata&metadataHeaders=From&metadataHeaders=Subject&metadataHeaders=Date&metadataHeaders=List-Unsubscribe&metadataHeaders=DKIM-Signature`.
- Output record (`EmailMetadata`): `account, message_id, thread_id, from_address, from_domain, subject, date, internal_date_ms, list_unsubscribe, dkim_domain, label_ids, provider`.
- Domain parsing uses `email.utils.parseaddr`. For DKIM, the top-most header is taken first and its `d=` value lowercased.
- **Retries:** 429, 5xx, and 403 with reason `rateLimitExceeded` or `userRateLimitExceeded` retry with backoff of 1, 2, 4, 8, 16 s, capped at 32 s, for up to 5 retries. Any other 4xx fails at once.
- **Quota:** Gmail allows about 250 quota units per user per second, and `messages.list` and `messages.get` cost 5 units each. The sequential client stays well under that. Parallel fetching or the batch endpoint is future work (§11).

The analysis collector (`collectors/gmail_findings.py`, see [backend.md](backend.md)) also uses:
- `GET .../messages?q=…&maxResults=1`, read only for `resultSizeEstimate`, to count sensitive categories and attachments without fetching them.
- `GET .../settings/autoForwarding`, `GET .../settings/forwardingAddresses` and `GET .../settings/filters`. Google's API reference lists `gmail.readonly` among the accepted scopes for all three ([getAutoForwarding](https://developers.google.com/gmail/api/reference/rest/v1/users.settings/getAutoForwarding), forwardingAddresses.list, filters.list). A 403 still degrades to a note.

Subjects are metadata, but they can be sensitive ("Your lab results"). They stay on the device in the scan output (mode 0600) and must not be sent to analytics or remote services.

---

## 7. Multi-account model

- **Index:** `$EXPOSURE_GRAPH_HOME/accounts.json` (default `~/.exposure-graph/`), directory 0700, file 0600, written atomically (temp file + rename):
  ```json
  {"accounts": [{"provider": "google", "email": "you@example.com", "sub": "1098…", "scopes": ["openid", "email", "…gmail.readonly"], "added_at": 1765800000.0}]}
  ```
- **Secrets:** Keychain service `exposure-graph`, account `google:<sub>`, value = refresh token.
- The key is `provider + sub`. Reconnecting the same Google account replaces it; a different account is added next to it.
- `GoogleCredentials` holds one account's access token in memory. `scan gmail --all` creates one per account and runs them in turn. One account failing (`ReauthRequired`) doesn't stop the others; the exit code is 1 if any failed.

---

## 8. Setup (to run against a real mailbox)

1. In Google Cloud Console, create a project and **enable the Gmail API**.
2. On the **OAuth consent screen**, choose user type *External* and publishing status *Testing*. Add the scopes `openid`, `email`, and `gmail.readonly`. **Add every mailbox you'll connect as a test user** (up to 100).
3. Under **Credentials**, create an OAuth client ID of type **Desktop app**. Copy its client ID and secret.
4. Export them (don't commit them; `.env` is gitignored):
   ```bash
   export GOOGLE_CLIENT_ID=….apps.googleusercontent.com
   export GOOGLE_CLIENT_SECRET=…
   ```
5. Connect and scan:
   ```bash
   uv run exposure-graph accounts add --email you@example.com
   uv run exposure-graph accounts add --email other@example.com
   uv run exposure-graph accounts list
   uv run exposure-graph scan gmail --all --max 500 --out ~/.exposure-graph/mail.jsonl
   uv run exposure-graph accounts remove other@example.com
   ```

Notes:
- While unverified, Google shows a "Google hasn't verified this app" screen. Test users can continue through *Advanced*.
- **In Testing status, refresh tokens expire after 7 days.** Expect `ReauthRequired` weekly until the app is published, then reconnect with `accounts add`.
- `gmail.readonly` is a restricted scope. Publishing needs Google verification. A security assessment (CASA) is required unless the app qualifies as local-only; this must be confirmed with Google (todo.md §10).
- The athena OAuth client is a *Web* client with a fixed redirect. Create a separate Desktop client for exposure-graph rather than reusing it.

---

## 9. Security

| Threat | Control |
|---|---|
| Authorization code interception (another local app on the port) | PKCE S256; random port; single-use loopback server |
| CSRF / login injection | `state`, compared in constant time |
| Token substitution / wrong account | Nonce, `aud`, and `iss` checks; expected-email enforcement with revoke on mismatch |
| Refresh token theft from disk | Keychain only; index file has no secrets |
| Tokens in logs | Loopback server logging off; no tokens in URLs (Authorization header only); error messages carry status and error code only |
| Over-privilege | `gmail.readonly` only; metadata-format requests only |
| Orphaned grants | `accounts remove` revokes at Google |
| Scan output exposure | Written 0600; stays local |

Server-side token storage (athena's KMS-envelope design) is out of scope. Adopting it is a separate architecture decision; see todo.md §9.

---

## 10. Testing

Run with `uv run --extra dev pytest`. All tests are offline and use `tests/fixtures/fake_google.py`, which fakes the token, revoke, and Gmail endpoints with synthetic accounts (`alice@example.com`).

Covered:
- PKCE math; consent URL parameters; ID token rejection (audience, issuer, nonce, expiry, unverified email)
- Code exchange sends the verifier; a wrong-account login is rejected **and revoked**
- `invalid_grant` raises `ReauthRequired`
- **End-to-end loopback flow** with a real local HTTP server and a fake browser; forged `state` rejected
- Multiple accounts; re-adding replaces; removal returns the token for revocation; index has no secrets and the right permissions
- Access token caching, refresh inside the skew window, refresh-token rotation
- Gmail pagination, `--max`, metadata-only requests, header parsing, 401 refresh on a later request, 429 and 403 rate-limit backoff, no retry on permission errors

Manual check (real account): run §8 step 5 against a test-user mailbox. Confirm with `security find-generic-password -s exposure-graph` that the token is in the Keychain, and confirm that `accounts.json` holds no token.

---

## 11. Future work

- **Microsoft (Outlook.com / Microsoft 365):** MSAL public client with PKCE; scopes `openid email offline_access Mail.Read`; Graph `/me/messages?$select=from,subject,receivedDateTime,internetMessageHeaders`. The same `AccountStore` takes `provider="microsoft"`.
- **Incremental sync:** store `historyId` from `users.getProfile` and use `users.history.list` (athena's design).
- **Throughput:** bounded concurrency or Gmail batch requests, with a per-user quota token bucket.
- **Settings checks:** done in v0.2. Auto-forwarding, forwarding addresses and filters are read under `gmail.readonly`, so no separate consent step is needed (Google's API reference lists `gmail.readonly` for each of these methods).
- **Native app:** move the flow to Swift (ASWebAuthenticationSession + Keychain Services) per todo.md §8, keeping this protocol unchanged.
