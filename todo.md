# exposure-graph: plan and todo

This is the working plan for exposure-graph. [README.md](README.md) describes what the product scans. This file covers what we are building, for whom, how, and how we'll know it's working.

Contents:
1. [Work checklist](#1-work-checklist)
2. [Product spec](#2-product-spec)
3. [User experience](#3-user-experience)
4. [Competitive analysis](#4-competitive-analysis)
5. [Metrics and KPIs](#5-metrics-and-kpis)
6. [Architecture](#6-architecture)
7. [Design](#7-design)
8. [Tech stack](#8-tech-stack)
9. [Infrastructure and hosting](#9-infrastructure-and-hosting)
10. [Security](#10-security)
11. [Open questions](#11-open-questions)

---

## 1. Work checklist

### Phase 0: Foundations (weeks 0–2)
- [ ] Decide on the MVP tech stack (see [§8](#8-tech-stack)) and set up the repo layout
- [x] Define the common finding schema (`source`, `asset`, `exposure_type`, `sensitivity`, `breadth`, `evidence`, `remediation`)
- [x] Define the graph schema: node types and edge types ([ADR 0001](docs/adr/0001-finding-and-graph-schema.md))
- [x] Build a synthetic fixture set: a fake mailbox, a fake Drive, fake Chrome profile files, and fake macOS outputs. No real user data goes in the repo.
- [x] Set up CI: lint, tests, and secret scanning (`.github/workflows/`)
- [ ] Add issue templates (bug, feature, ADR proposal) and labels per source and phase
- [ ] Turn the checklist items below into GitHub Issues as work starts
- [ ] Move sections 2, 3, and 6–8 of this file into `docs/design/` once they stabilize
- [ ] Write a threat model for exposure-graph itself (see [§10](#10-security))

### Phase 1: Local macOS posture and Chrome (weeks 2–5). No OAuth needed.
- [x] macOS collector: FileVault, Gatekeeper, SIP, firewall, OS update level, XProtect
- [x] macOS collector: login items, LaunchAgents and LaunchDaemons, configuration profiles (login items only when run as root)
- [x] macOS collector: TCC privacy permissions, with a guided Full Disk Access grant (the CLI prints a hint; a guided grant needs the app)
- [x] Chrome collector: discover all profiles and read copies of locked files
- [x] Chrome collector: cookie classification by name, domain, and expiry, with no decryption
- [x] Chrome collector: password-check flags (leaked, weak, reused), with no decryption
- [x] Chrome collector: extensions and their permissions, Safe Browsing level, site permissions, version
- [ ] Verify on a real machine that Chrome stores password-check results next to saved logins, and confirm the `sfltool dumpbtm` behavior (`sfltool` confirmed: it needs an administrator; the Chrome formats to check are listed in `collectors/chrome.py`)
- [x] First local report: device and browser score plus ranked fixes (JSON from `profile run --source macos --source chrome`; no UI yet)

### Phase 2: Email (weeks 5–9)
- [ ] Register a Google Cloud project and OAuth consent screen (testing mode, up to 100 test users)
- [x] Desktop OAuth flow with PKCE and loopback redirect; tokens stored in the Keychain (see `docs/specs/email-oauth-connector.md`)
- [x] Multiple mailboxes: connect, list, remove (with revoke), and scan one or all
- [x] Gmail metadata collector (headers only) with athena's account-signal query, retries, and backoff
- [ ] Decide between `gmail.readonly` and `gmail.metadata` (see [§11](#11-open-questions))
- [x] Account inventory extractor: sender domains, welcome emails, receipts, password resets
- [x] Breach and security notice detector
- [x] Sensitive-message classifier (in memory, labels only)
- [x] Forwarding and filter checks (read with `gmail.readonly`, which Google's API reference accepts for all three settings reads; no extra scope)
- [x] Attachment risk scan (type and name, with optional content classification) (type and name only)

### Phase 3: Cloud files (weeks 9–13)
- [x] Google Drive collector: file metadata and permissions, with public and domain links flagged
- [x] OneDrive collector through Microsoft Graph: drive items and sharing permissions
- [x] iCloud Drive local collector: type and name sensitivity, with offloaded files handled
- [x] File sensitivity classifier: extension, name patterns, and optional content (names and types only; content classification not built)
- [x] Stale share detection by age of share and last access

### Phase 4: Graph, scoring, and report (weeks 12–16)
- [x] Build the graph from normalized findings
- [x] Scoring model v1: sensitivity × breadth × exploitability, with compounding along recovery paths ([ADR 0004](docs/adr/0004-scoring-model.md))
- [x] Attack-path finder: "email → reset → reused password → public file" chains
- [ ] Exposure profile report: score, top fixes, graph view, and per-source detail (the JSON profile has all of it; the views aren't built)
- [x] Remediation deep links (Drive sharing settings, Chrome password checkup, System Settings panes)
- [x] Rescan and diff: show what improved since the last scan (`profile diff`)

### Phase 5: Beta and launch readiness
- [ ] Closed beta with 20–50 users, all using test-user OAuth
- [ ] Google OAuth verification for restricted scopes. Confirm whether the security assessment (CASA) is required for a local-only app (see [§10](#10-security)).
- [ ] Microsoft publisher verification
- [ ] Apple Developer ID signing and notarization of the macOS app
- [ ] Privacy policy and terms; GDPR and CCPA review
- [ ] External penetration test of the app and any backend
- [ ] Pricing and packaging decision

### Later
- [ ] Continuous monitoring: scheduled rescans and alerts on new exposure
- [ ] Outlook.com and Microsoft 365 mail
- [ ] Safari, Edge, Firefox, and Brave collectors
- [ ] Windows and iOS posture
- [ ] Breach-data lookups (for example Have I Been Pwned's API) for discovered accounts
- [ ] Family plan: a person scans their own accounts and shares only the summary with a family admin

---

## 2. Product spec

### Problem
A consumer's security risk builds up quietly: hundreds of forgotten accounts, reused passwords, tax returns behind "anyone with the link", extensions with access to every site, a Mac with FileVault off. Each tool they use (Chrome, macOS, Google, Microsoft) shows a fragment of this, in a different place, and nobody connects the pieces. Breaches usually exploit the *combination*.

### Target users
- **Primary:** security-aware individuals with lots of personal digital footprint (professionals, freelancers, small-business owners) who want to know "how exposed am I?" and have no IT department.
- **Secondary:** people helping family members (a parent's or partner's accounts), always with that person's consent.
- **Later:** small businesses without a security team, and advisors such as MSPs or the security coaches who serve them.

### Jobs to be done
1. "Tell me how exposed I am, in one place, in plain language."
2. "Tell me the few things to fix first, and take me straight to where I fix them."
3. "Show me that I'm getting safer over time."
4. "Warn me when something new appears." (later)

### Core features (MVP)
| Feature | Description | Priority |
|---|---|---|
| Device posture scan | macOS security settings and permissions | P0 |
| Browser scan | Chrome cookies, password flags, extensions, Safe Browsing, permissions | P0 |
| Email scan | Account inventory, breach notices, sensitive mail, forwarding | P0 |
| Drive and OneDrive sharing scan | Sensitive files with broad sharing | P0 |
| iCloud Drive scan | Sensitive files by type and name | P1 |
| Exposure score | One overall score plus one per source | P0 |
| Ranked fixes | Top fixes with deep links | P0 |
| Attack-path view | Chains showing how exposures compound | P1 |
| Rescan and progress | Before and after comparison | P1 |
| Continuous monitoring | Scheduled scans and alerts | P2 |

### Non-goals (for now)
- Active remediation. We link to the fix; we don't change settings or revoke shares on the user's behalf. This keeps us read-only.
- Malware detection and antivirus.
- Dark-web monitoring and data-broker removal, though we may partner for these.
- Scanning anyone without their consent.
- Enterprise or managed devices.

### Success criteria for the MVP
- A user goes from install to their first exposure profile in **under 10 minutes**.
- At least **60%** of beta users act on at least one fix within 7 days.
- No raw content, tokens, or passwords ever leave the device (verified by tests and the pen test).

---

## 3. User experience

### Principles
- **Calm, not scary.** Show the facts and the fix. No fear-based upselling and no red-alert walls.
- **Explain every permission before asking for it,** including what we read, what we never read, and what stays on the device.
- **Every finding has a next step.** If we can't say how to fix it, we don't show it as a finding.
- **Progressive.** Show value from the first source connected; the rest are optional.

### Flow
1. **Install and welcome:** one screen explaining what exposure-graph does and the privacy promise.
2. **Quick local scan, with no accounts connected:** macOS and Chrome run first. This takes under a minute and gives an immediate result.
3. **Connect sources:** one card per source (Gmail, Google Drive, OneDrive, iCloud Drive). Each card says what is read, what isn't, and which scopes we ask for. Each source can be skipped.
4. **Scan progress:** per-source progress with live counts ("1,204 emails classified, 37 accounts found").
5. **Exposure profile:**
   - Overall score and a one-sentence summary ("Your biggest risk is 4 sensitive files shared publicly").
   - **Top 5 fixes**, each with its impact, effort, and a "Fix it" deep link.
   - Per-source tabs with all findings.
   - **Attack paths:** a small graph showing the riskiest chain.
6. **Fix and rescan:** after the user fixes something, rescan and show the score change.
7. **Privacy controls:** a screen listing each connected source with "disconnect and delete", plus "delete everything".

### Key screens to design
- [ ] Welcome and privacy promise
- [ ] Permission explainer (Full Disk Access, OAuth consent)
- [ ] Source connection cards
- [ ] Scan progress
- [ ] Profile overview (score and top fixes)
- [ ] Finding detail
- [ ] Attack-path graph
- [ ] Privacy and data controls

---

## 4. Competitive analysis

> Snapshot from memory, as of 2026. Verify current features, pricing, and status before using this externally; several of these products have changed or retired features recently.

| Product | What it does | Overlap | Gap exposure-graph fills |
|---|---|---|---|
| **Aura**, **Norton 360 with LifeLock**, **Malwarebytes Identity** | Identity theft protection, dark-web monitoring, credit alerts, antivirus, VPN | Breach alerts, consumer security bundle | Focus on *outside* signals (breach data, credit). They don't inspect the user's own file sharing, mailbox account footprint, or device posture as one graph. |
| **Have I Been Pwned**, **Mozilla Monitor** | Breach lookups by email; Mozilla Monitor adds data-broker removal | Breach exposure | Only tell you an email appeared in a breach. No view of files, browser, device, or account sprawl. |
| **Google Security Checkup**, **Chrome Safety Check**, **Microsoft account security** | First-party account and browser checks | Password checks, sign-in activity, connected apps | Each is limited to its own ecosystem. None looks at file sharing sensitivity or connects issues across providers. |
| **1Password Watchtower**, **Bitwarden reports** | Weak, reused, and breached passwords in the vault | Password hygiene | Only cover credentials stored in the manager. |
| **Incogni**, **DeleteMe** | Data-broker removal | Public exposure of personal data | Cover data brokers, not the user's own accounts, files, and devices. Potential partners. |
| **Objective-See tools** (KnockKnock, BlockBlock, LuLu) | Free macOS persistence and network tools | macOS login items and persistence | Built for technical users; no cross-source view or scoring. |
| **Apple Safety Check** (iOS) | Reviews who has access to your data and location | Sharing review | Aimed at personal-safety situations, iOS only; no file-sensitivity analysis. |
| **Enterprise SaaS security** (Varonis, DoControl, Nudge Security, Push Security) | Sensitive-file sharing exposure and SaaS sprawl for companies | Very close in concept: files × sharing, account discovery from email | Sold to IT and security teams, not consumers. This shows the approach works; we bring it to individuals. |

**Positioning:** "Enterprise-grade exposure management, for one person." It is proactive and read-only, it runs on your device, and it connects your accounts, files, browser, and device into a single picture with a short fix list.

**Defensibility:**
- Cross-source graph and attack paths, which no first-party tool will build across competitors' ecosystems.
- Local-first privacy model, which is hard for incumbents with cloud-centric architectures to copy.
- Remediation focus, as opposed to monitoring-only alerts.

**Risks:** Google, Apple, and Microsoft expanding their own checkups; incumbents bundling a "sharing scan" feature; restricted-scope verification cost and delay.

---

## 5. Metrics and KPIs

### Leading indicators (predict success; watch weekly)
| Metric | Definition | Beta target |
|---|---|---|
| Install-to-first-profile rate | % of installs that reach a profile | ≥ 70% |
| Time to first profile | Median minutes from install | < 10 min |
| Sources connected per user | Mean number of connected sources | ≥ 3 |
| OAuth consent completion | % of users who start a consent flow and finish it, per provider | ≥ 80% |
| Permission refusal rate | % of users who refuse Full Disk Access or an OAuth scope | Track; < 25% |
| Fix click-through | % of shown top fixes whose "Fix it" link is clicked | ≥ 40% |
| Week-1 return | % of users who rescan within 7 days | ≥ 35% |
| Finding precision | % of findings users don't mark as "not an issue" | ≥ 90% |

### Lagging indicators (show outcomes; watch monthly)
| Metric | Definition | Target |
|---|---|---|
| Exposure reduction | Median score improvement after 30 days | ≥ 25% |
| Sensitive public shares removed | Count, and % of those found, that are revoked | ≥ 50% of found |
| Critical device fixes | % of users with FileVault off who turn it on | ≥ 50% |
| 30- and 90-day retention | % of users still rescanning | 40% / 25% |
| Free-to-paid conversion | Once pricing exists | 3–5% |
| NPS | Survey of active users | ≥ 40 |
| Security incidents in exposure-graph | Any data or token leak attributable to us | **0** |

### Engineering and delivery health
- Collector coverage: % of planned checks implemented per source
- Scan crash and error rate per source (< 1%)
- Scan duration p50 and p95 per source
- Classifier precision and recall on the labeled synthetic fixture set
- Roadmap milestones hit on time

### Instrumentation rules
- Analytics carry only event names and counts. No findings content, file names, email addresses, or domains.
- Analytics are opt-in, and the product works fully with them turned off.

---

## 6. Architecture

### Guiding decision: local-first
All collection, classification, graph building, and scoring run **on the user's Mac**. There is no server holding OAuth tokens or user content.

Why:
- Privacy is the product promise, and this makes it structural rather than a policy.
- It removes the largest breach risk: a central store of everyone's tokens.
- For Google restricted scopes, apps that keep data only on the user's device may avoid the CASA security assessment. Verify this against Google's current policy before relying on it.
- macOS, Chrome, and iCloud collection must be local anyway.

### Components
```
┌───────────────────────────── User's Mac ─────────────────────────────┐
│                                                                       │
│  UI (native app)                                                      │
│     │                                                                 │
│  Scan orchestrator ── permission manager (FDA, OAuth, Keychain)       │
│     │                                                                 │
│  Collectors:  macOS │ Chrome │ iCloud │ Gmail │ Drive │ OneDrive      │
│     │                                   (HTTPS to provider APIs only)  │
│  Normalizer + classifiers (rules first, optional on-device model)     │
│     │                                                                 │
│  Graph builder ── scoring engine ── attack-path finder                │
│     │                                                                 │
│  Encrypted local store (SQLite + encryption key in Keychain)          │
│     │                                                                 │
│  Report renderer                                                      │
└───────────────────────────────────────────────────────────────────────┘
          │ (optional, opt-in, later)
          ▼
   Thin backend: licensing, update feed, anonymous aggregate analytics.
   Never receives tokens, content, or findings.
```

### Data model (draft)
- **Nodes:** `Person`, `EmailAccount`, `ServiceAccount` (discovered from mail), `File`, `Folder`, `Share` (a link or a grantee), `Device`, `Browser`, `BrowserProfile`, `Extension`, `Credential` (flags only), `App`, `Setting`.
- **Edges:** `RECOVERS` (email → service account), `SHARED_WITH`, `PUBLIC_VIA`, `STORES` (browser → credential), `REUSED_ACROSS`, `HAS_ACCESS_TO` (app or extension → data), `RUNS_ON`, `GRANTED` (TCC permission).
- **Finding:** attached to a node or a path, with `severity`, `evidence`, `remediation`, and `first_seen` / `last_seen`.

### Scoring (v1 draft)
- Asset risk = sensitivity (0–1) × breadth (private → people → domain → public) × exploitability (for example, a reused or leaked credential raises it).
- Path risk compounds along edges. An email account's risk includes the risk of everything it can reset.
- The overall score is a 0–100 scale for readability, but the top-fix list matters more than the number.

---

## 7. Design

### Visual and interaction design
- [ ] Design system: neutral palette, one accent color, and severity colors that also pass color-blind checks
- [ ] Score display: a number plus a plain-language sentence, never a number alone
- [ ] Finding cards: title, why it matters (one line), fix button, and "not an issue" button
- [ ] Attack-path graph: at most 5–7 nodes per path, left to right, with no hairball views
- [ ] Empty and partial states: sources not connected and permissions refused
- [ ] Copy guide: plain language, no jargon in headlines; terms like "SIP" and "TCC" only in details
- [ ] Accessibility: VoiceOver labels, keyboard navigation, Dynamic Type

### Technical design docs to write
- [x] Finding schema and graph schema ([ADR 0001](docs/adr/0001-finding-and-graph-schema.md))
- [x] OAuth and token lifecycle ([ADR 0002](docs/adr/0002-oauth-and-token-lifecycle.md))
- [x] Classifier approach: rules versus on-device model ([ADR 0003](docs/adr/0003-classifier-approach.md))
- [x] Scoring model ([ADR 0004](docs/adr/0004-scoring-model.md))
- [x] Local storage encryption ([ADR 0005](docs/adr/0005-local-storage-encryption.md))

---

## 8. Tech stack

Recommendation: a native macOS app for the shipped product and a Python prototype for fast iteration on collectors and scoring.

| Layer | MVP prototype | Shipped product | Notes |
|---|---|---|---|
| Language | Python 3.12+ | Swift (app, collectors), with an optional Python core | Swift is the smoothest path for Full Disk Access, Keychain, signing, and notarization |
| UI | CLI + HTML report | SwiftUI menu-bar and window app | |
| Local store | SQLite | SQLite via GRDB, or SQLCipher for encryption | Key in the Keychain |
| Graph | `networkx` in memory, persisted to SQLite tables | Adjacency tables in SQLite plus in-memory traversal | The graph is small per user, so no graph database is needed |
| Google APIs | `google-auth-oauthlib`, `google-api-python-client` | Google Sign-In / AppAuth for iOS and macOS | Desktop flow with PKCE and loopback redirect |
| Microsoft APIs | `msal` | MSAL for Apple platforms | Public client, no secret |
| Secrets | `keyring` (Keychain backend) | Keychain Services | Never plaintext |
| Classification | Regex and rules, file extensions, MIME types | Rules plus an optional on-device model (Core ML) | No content goes to cloud LLMs by default |
| Testing | `pytest` with synthetic fixtures | XCTest plus the same fixtures | |
| CI | GitHub Actions: lint, tests, `gitleaks` | Plus signing and notarization pipeline | |

Optional AI assist: plain-language explanations and remediation text could be generated by an LLM such as Claude, using **only derived metadata** (finding type and severity, never content or identifiers). This must be opt-in and isn't needed for the MVP.

---

## 9. Infrastructure and hosting

### MVP: no backend
- Distribution through GitHub Releases or a direct download (signed and notarized DMG).
- No servers; OAuth runs directly between the app and Google or Microsoft.

### Later: thin backend (only if needed)
Purpose: license checks, update feed, opt-in aggregate analytics, and possibly monitoring schedules. It must **never** see tokens, content, or findings.

| Need | Option |
|---|---|
| Hosting | One cloud provider (AWS, GCP, or Cloudflare Workers for something very thin) |
| Database | Managed Postgres: accounts and licenses only |
| Secrets | Cloud KMS or Secrets Manager |
| Updates | Sparkle appcast on a CDN |
| Payments | Stripe, or App Store if distributed there |
| Analytics | Privacy-first and self-hostable (for example PostHog self-hosted or Plausible), counts only |
| Observability | Error tracking with PII scrubbing turned on |

If continuous monitoring ever requires server-side token storage, that is a major architecture and compliance change. It would trigger CASA, a SOC 2 path, and a new threat model, and needs its own decision.

---

## 10. Security

### Threat model (to expand)
| Threat | Mitigation |
|---|---|
| Stolen OAuth refresh tokens | Keychain storage, minimal scopes, short-lived access tokens, refresh token deleted after one-off scans, revocation on disconnect |
| Local store read by malware or another user | SQLCipher encryption with the key in the Keychain; file permissions `0600` |
| Exposure profile leaked (a map of the user's weak points) | Never uploaded; export requires explicit action; exports are encrypted or redacted |
| Supply-chain compromise of the app | Signed and notarized builds, pinned dependencies, dependency scanning, reproducible builds where possible |
| Malicious update | Signed updates (Sparkle EdDSA), HTTPS only |
| Overreaching permissions | Read-only scopes; no write access to mail, files, or settings |
| Logs leaking data | Structured logging with an allowlist of fields; no tokens, content, file names, or emails |
| Misuse to scan someone else | Consent screens; OAuth requires the account owner's sign-in; device scan runs only for the logged-in user |
| Insider or backend breach | No user content or tokens on the backend at all |

### Compliance and platform requirements
- [ ] **Google OAuth verification** for restricted scopes (`gmail.readonly`, `drive.readonly` or `drive.metadata.readonly`). Confirm whether a local-only app is exempt from the CASA assessment.
- [ ] **Google API Services User Data Policy**, including the Limited Use requirements: no ads, no selling data, no human reading of data without consent
- [ ] **Microsoft** publisher verification for Graph permissions
- [ ] **Apple** Developer ID, hardened runtime, notarization; a clear Full Disk Access explanation
- [ ] **Privacy law:** GDPR and CCPA/CPRA notice, data subject requests (mostly trivial with local-first), and a privacy policy that matches the actual behavior
- [ ] **Pen test** before public launch, plus a security.txt and vulnerability disclosure policy

### Secure development
- [ ] Secret scanning in CI (`gitleaks`) and in pre-commit
- [ ] Dependency scanning (Dependabot or `pip-audit`)
- [ ] Static analysis (Semgrep or CodeQL)
- [ ] No real user data in tests, fixtures, issues, or logs
- [ ] Security review for every collector before it ships

---

## 11. Open questions

- **`gmail.readonly` vs. `gmail.metadata`:** body access gives better classification but higher scrutiny and user hesitation. Could we start with metadata and make body scanning opt-in?
- **Swift vs. Python** for the shipped collectors: one codebase or two?
- **Pricing model:** a free local scan with paid monitoring? A one-time fee? Subscription?
- **iCloud sharing visibility:** is there any reliable local signal for whether an iCloud Drive file is shared?
- **Continuous monitoring without server-held tokens:** can it run as a scheduled local agent on the Mac?
- **Brand and naming:** keep "exposure-graph" or choose a consumer-friendly name?
