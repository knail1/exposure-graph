# exposure-graph

**Proactive, consumer-level exposure awareness.** exposure-graph builds a full picture of how exposed a person is *before* any threat shows up at their door. It looks at their mailbox, cloud files, browser, and device, then turns the findings into an exposure profile: a graph of accounts, files, devices, and sharing relationships, each with a risk score.

The premise is simple: the attacker hasn't arrived yet. Instead of waiting for an incident, we scan the places where a consumer's risk accumulates and show them what an attacker would find.

> **Status:** early. The Gmail OAuth connector and metadata collector work (multi-account); everything else is design. This README describes the intended scope, architecture, and known constraints.

---

## What it scans

Every source is opted into separately, through an OAuth grant or a local permission prompt. See [Consent & privacy](#consent--privacy).

| Source | Access method | Runs where |
|---|---|---|
| Gmail | Google OAuth (read-only scopes) | Service or local |
| Google Drive | Google OAuth (read-only scopes) | Service or local |
| OneDrive / SharePoint | Microsoft Graph OAuth | Service or local |
| iCloud Drive | Local filesystem on the Mac (no public API) | Local only |
| Google Chrome | Local profile files | Local only |
| macOS | Local system commands | Local only |

### 1. Email (Gmail first, via OAuth)

- **Account inventory:** services the user has signed up for, found through welcome emails, receipts, and password resets. This includes forgotten and dormant accounts.
- **Breach and security notices:** "new sign-in", "password changed", and "your data was involved in a breach" messages.
- **Sensitive content indicators:** messages likely to hold credentials, financial statements, ID scans, tax documents, or medical information. Classification happens in memory. Only the label and message ID are stored, never the content.
- **Phishing and scam exposure:** the volume and patterns of suspicious inbound mail.
- **Attachment risk:** sensitive or executable attachments left in the mailbox.
- **Auto-forwarding and filters:** forwarding addresses and filters that could leak mail silently, or hide security alerts. These are read with the same `gmail.readonly` grant, so no extra consent step is needed. If Google refuses the settings reads, the scan says so and runs its other checks.

Constraints:
- `gmail.readonly` is a Google **restricted scope**. A public app that uses it needs Google's OAuth verification and an annual third-party security assessment (CASA), and it must follow the Google API Services User Data Policy, including its Limited Use rules. Until that is done, the app is limited to test users.
- `gmail.metadata` avoids message bodies but blocks search queries and body-based classification. This tradeoff is still open.
- Mail delegates can only be listed for Google Workspace accounts through domain-wide delegation, so they are out of scope for consumer Gmail.
- Outlook.com and Microsoft 365 mail via Microsoft Graph come later.

### 2. Cloud storage and files

For each file we assess:

- **File type and sensitivity:** documents likely to hold secrets or regulated data, such as tax returns, ID and passport scans, `.env` and key files, password-manager exports, spreadsheets with PII, and backups.
- **Sharing scope:** private, shared with specific people, shared with a domain, or **public / anyone with the link**.
- **Sharing staleness:** old links that were never revoked and collaborators who no longer need access.
- **Third-party app access:** apps that hold OAuth access to the account.

The riskiest combination is a sensitive file with broad sharing. Those findings rank highest.

Per-provider notes:
- **Google Drive:** the Drive API exposes file metadata and permissions (`anyone`, `domain`, `user`). Both `drive.readonly` and `drive.metadata.readonly` are restricted scopes, with the same verification requirement as Gmail.
- **OneDrive / SharePoint:** Microsoft Graph exposes drive items and their sharing permissions. Consumers mostly have **OneDrive personal**. SharePoint applies to work and school accounts and may need tenant admin consent.
- **iCloud Drive:** Apple offers no public API or OAuth for iCloud Drive. The only path is reading the synced folder on the user's Mac (`~/Library/Mobile Documents/com~apple~CloudDocs`). File types and sensitivity can be assessed there. Sharing status is not reliably exposed, so iCloud sharing findings will be limited or best-effort. Files that are offloaded and not downloaded can only be assessed by name.

### 3. Browser (Google Chrome, local)

Chrome keeps its state in per-profile files under `~/Library/Application Support/Google/Chrome/`. We read copies of those files, because Chrome locks its databases while it runs, and we scan every profile, not just `Default`.

- **Cookies:** cookie names, domains, and expiry dates are stored in plaintext, while values are encrypted. We classify tracking, session, and long-lived authentication cookies **without decrypting values**. Long-lived session cookies are an account-takeover risk.
- **Saved passwords:** Chrome stores its password-check results (leaked, phished, weak, reused) next to saved logins. We count and surface those flags without decrypting any password.
- **Safety Check equivalents:** Chrome's Safety Check is a UI feature with no stored report, so we reproduce its parts: Chrome version currency, Safe Browsing level (off, standard, or enhanced, from the profile `Preferences` file), compromised passwords, and risky extensions.
- **Extensions:** broad host permissions, extensions not from the Chrome Web Store, and extensions that have been removed from the store.
- **Site permissions:** sites granted camera, microphone, location, or notification access.

Other browsers (Safari, Edge, Firefox, Brave) are future work.

### 4. Device (macOS, local)

What the operating system reports about the device's security posture:

| Check | Source |
|---|---|
| OS and security update level | `softwareupdate --list`, `sw_vers` |
| FileVault disk encryption | `fdesetup status` |
| Gatekeeper | `spctl --status` |
| System Integrity Protection | `csrutil status` |
| Application firewall | `socketfilterfw --getglobalstate` |
| XProtect version | `system_profiler SPInstallHistoryDataType` |
| Privacy permissions (camera, mic, screen recording, Full Disk Access, Accessibility) | TCC databases (needs Full Disk Access) |
| Login items and background services | `sfltool dumpbtm` (needs admin), LaunchAgents and LaunchDaemons |
| Configuration profiles | `profiles` |
| Unsigned or unnotarized apps | `codesign`, `spctl --assess` |
| Remote Login (SSH) and Screen Sharing | `systemsetup -getremotelogin`, launchd state |
| Screen lock and guest account | system preferences |

Constraint: reading the TCC databases requires granting the collector **Full Disk Access**, and some checks need an admin password. The collector must explain each permission before asking and degrade gracefully when one is refused.

---

## How it works

```
  collectors              normalizer              exposure graph            output
┌──────────────┐      ┌─────────────────┐      ┌───────────────────┐    ┌──────────────┐
│ Gmail        │      │                 │      │ nodes: accounts,  │    │ exposure     │
│ Drive        │      │ common schema   │      │ files, devices,   │    │ profile      │
│ OneDrive     │ ───▶ │ + sensitivity   │ ───▶ │ apps, people      │──▶ │ + ranked     │
│ iCloud Drive │      │   classifiers   │      │ edges: access,    │    │ findings     │
│ Chrome       │      │                 │      │ sharing, reuse,   │    │              │
│ macOS        │      │                 │      │ recovery paths    │    │              │
└──────────────┘      └─────────────────┘      └───────────────────┘    └──────────────┘
```

1. **Collectors** gather read-only signals from each source.
2. **The normalizer** maps everything into a common schema and classifies sensitivity.
3. **The exposure graph** connects the entities. For example: *email account → password-reset path for a bank → saved Chrome password (reused) → public Drive folder holding a tax return*.
4. **Scoring** combines sensitivity, breadth of exposure, and likelihood of exploitation into per-asset and overall scores. The model is not designed yet.
5. **Output** is an exposure profile with ranked, actionable findings, such as "revoke this public link", "turn on FileVault", or "remove this extension".

The graph matters because exposure compounds. A mailbox that serves as the recovery address for many accounts, plus reused passwords, plus a public file, is far worse than any of the three alone. Email is usually the root node, because it controls password resets for everything else.

---

## Consent & privacy

This tool reads highly sensitive personal data. These principles are non-negotiable:

- **Consent first.** Nothing is scanned without an explicit grant from the person being scanned. Each source is opted into separately and can be skipped.
- **Least privilege.** Use read-only scopes and request the narrowest scope that works.
- **Metadata over content.** Content may be read in memory to classify it, but only labels, identifiers, and sharing metadata are stored. Message bodies, file contents, cookie values, and passwords are never stored or exported.
- **Local-first.** Browser, iCloud, and macOS collection runs only on the user's machine. Only derived findings leave the device, and only with consent.
- **Revocable and deletable.** Users can revoke tokens and delete their profile at any time.
- **Self-assessment or authorized use only.** Scanning another person's accounts or device without their consent is out of scope and not supported.

## Securing exposure-graph itself

A tool that holds OAuth tokens for someone's mail and files, plus a map of their weakest points, is itself a high-value target. Requirements:

- Store tokens in the macOS Keychain (or an equivalent OS secret store), never in plaintext files or logs.
- Encrypt the exposure profile at rest.
- Use short-lived access tokens, and discard refresh tokens after a one-off scan unless the user turns on continuous monitoring.
- Keep secrets, tokens, and scan output out of logs, crash reports, and analytics.
- Never commit test tokens or real scan output. Use synthetic fixtures.

---

## How we work

All documentation, design, and discussion live in this GitHub repo:

- **Docs and design** are Markdown in [`docs/`](docs/), changed through pull requests.
- **Decisions** are recorded as ADRs (architecture decision records) in [`docs/adr/`](docs/adr/).
- **Tasks, bugs, and discussions** are GitHub Issues. [todo.md](todo.md) holds the plan; individual items become issues as work starts.
- **CI and automation** run as GitHub Actions in [`.github/workflows/`](.github/workflows/).

Nothing important lives only in chat, email, or a private doc. If a decision was made somewhere else, record it here.

## Repository layout

```
docs/
  adr/              architecture decision records
  design/           product spec, UX, and design notes
  specs/            component tech specs (e.g. email-oauth-connector.md)
src/exposure_graph/
  auth/             OAuth / OIDC (Google, Microsoft) and multi-account token storage
  collectors/       one module per source (gmail, gdrive, onedrive, icloud, chrome, macos)
  classify/         sensitivity rules for file names, mail and domains (metadata only)
  graph/            graph model and builder, scoring, attack paths
  report/           exposure profile and rescan diff
  model.py          finding and collector-result schema
  scan.py           runs the collectors and builds the profile
  store.py          encrypted scan history (AES-256-GCM, key in the Keychain)
  ui/               local test UI (exposure-graph ui): a 127.0.0.1 server and a static page
  demo.py           synthetic results for the test UI's demo mode and for tests
  cli.py            command line entry point (developer interface)
tests/
  fixtures/         synthetic test data only, never real user data
.github/
  ISSUE_TEMPLATE/   issue templates
  workflows/        CI (lint, tests, secret scanning)
todo.md             plan, spec, and checklist
```

## Getting started

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

```bash
uv run --extra dev pytest            # run the tests (offline)
uv run exposure-graph --help
```

Scan this Mac and Chrome with no account connected:

```bash
uv run exposure-graph profile run --source macos --source chrome --progress
uv run exposure-graph profile show --section top_fixes
```

Connecting accounts needs your own OAuth clients: a Google "Desktop app" client (Gmail and Drive) and a Microsoft public client (OneDrive). Setup is in [docs/specs/email-oauth-connector.md](docs/specs/email-oauth-connector.md#8-setup-to-run-against-a-real-mailbox) and [docs/specs/backend.md](docs/specs/backend.md#4-setup). Then:

```bash
uv run exposure-graph accounts add --email you@example.com --grant gmail --grant drive
uv run exposure-graph accounts add --provider microsoft --email you@example.com
uv run exposure-graph profile run --progress     # every source; saved encrypted
uv run exposure-graph profile diff               # what changed since the last scan
```

The full profile, with every finding, attack path and the graph, is JSON (`profile show --section all`). [docs/specs/backend.md](docs/specs/backend.md) describes it. Raw Gmail metadata is still available with `scan gmail`.

### Test UI

A local web page for trying the backend: the score, findings, attack paths, the graph, key assets, scan history with comparisons, scans with live progress, and connected accounts. It's for testing, not the product UI (that will be a native macOS app).

```bash
uv run exposure-graph ui --demo    # synthetic data only: nothing on this Mac or in your accounts is read
uv run exposure-graph ui           # your real scans and accounts
```

- It listens on 127.0.0.1 only. `--port` picks the port and `--no-browser` only prints the link.
- The link carries a random access token, new each time the server starts.
- Scans started from the page are saved to the same encrypted store as `profile run`, unless you untick "Save the result in the encrypted store".
- The Accounts tab runs the same browser consent as `accounts add`. Export `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` (and `MICROSOFT_CLIENT_ID`) before you start it.
- Download JSON saves an unencrypted copy of a scan, which "Delete all scans" doesn't remove.
- A running scan, or a sign-in still waiting on the browser, has a Cancel button on its panel.
- Ctrl-C stops the server. A running scan is stopped first, so it removes its temporary files.

## Roadmap

The full plan, product spec, and checklist are in [todo.md](todo.md).

- [x] OAuth onboarding and secure token storage (Gmail first, multi-account)
- [x] Google Drive and OneDrive sharing collectors
- [x] iCloud Drive local file collector
- [x] Sensitivity classifiers for file types and mail categories
- [x] Chrome collector (cookies, password-check flags, extensions, Safe Browsing level)
- [x] macOS posture collector
- [x] Graph model and scoring engine, with attack paths
- [ ] Exposure profile report with remediation guidance (JSON profile, fixes, deep links and a local test UI done; app UI not started)
- [ ] Google OAuth verification and CASA assessment for restricted scopes
- [ ] Continuous monitoring (re-scan and alert on new exposure)

## License

MIT. See [LICENSE](LICENSE).
