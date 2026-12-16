# Tech spec: scanning backend (collectors, graph, scoring, profile)

| | |
|---|---|
| Status | Implemented (v0.2, backend only; no app UI) |
| Code | `src/exposure_graph/` (`model.py`, `collectors/`, `classify/`, `graph/`, `report/`, `scan.py`, `store.py`, `cli.py`) |
| Tests | `tests/` (offline: synthetic fixtures, fake HTTP and fake command runners) |
| Decisions | [ADR 0001](../adr/0001-finding-and-graph-schema.md) to [ADR 0005](../adr/0005-local-storage-encryption.md) |

This spec covers everything below the user experience: reading each source, turning what's found into findings and a graph, scoring, attack paths, the exposure profile, encrypted history, and a command line for developers. Onboarding, progress screens, the report UI, and the native app are not built yet (README "Roadmap"; todo.md §3).

---

## 1. Pipeline

```
accounts (OAuth, Keychain)        this Mac
        │                             │
        ▼                             ▼
 gmail · gdrive · onedrive     macos · chrome · icloud        collectors/
        └──────────────┬──────────────┘
                       ▼
        CollectorResult × 6  (findings, nodes, edges, stats, notes)
                       ▼
        build_graph → node_values → find_attack_paths            graph/
                       ▼
        build_profile: score, top fixes, findings, paths          report/
                       ▼
        ProfileStore (AES-256-GCM, key in Keychain) → diff       store.py
```

`scan.scan()` runs the collectors in order. Each one is isolated: an exception becomes an `error` result that names only the exception type, and the other sources still run. Progress events (`source`, `stage`, counts) go to a callback for a future progress screen. The CLI prints them as JSON lines with `--progress`.

## 2. Collector contract

A collector has a `name` and `collect(ctx: ScanContext) -> CollectorResult`. Everything it touches comes through `ScanContext` (home directory, device node id, command runner, HTTP transport, clock, progress, options), so every collector runs offline in tests.

Rules every collector follows:

- **Metadata only.** No message bodies, file contents, cookie values, password values, or saved usernames are read, stored, or returned. When a SQLite database is needed (Chrome), it's copied into a private temp directory and opened read-only, and only non-secret columns are selected.
- **Degrade, don't fail.** A missing app is `skipped`. A refused permission is `permission_denied` with a note saying how to grant it. A check that couldn't run makes the result `partial` with a note. An expired grant is `reauth_required`.
- **Remediation is mandatory.** Each finding names one action, a deep link where one exists, and an effort level (ADR 0001).
- **Stable node ids**, so sources link up in the graph:

| Node | Id |
|---|---|
| This Mac | `device:<first 16 hex of SHA-256 of the hardware UUID>` (`collectors.macos.local_device_id`) |
| Google or Microsoft account | `email:google:<sub>`, `email:microsoft:<sub>` (the ID token's subject) |
| Third-party account | `service:<registrable domain>`, for example `service:spotify.com` |
| Chrome | `browser:chrome`, `browser_profile:chrome:<profile folder>`, `extension:chrome:<extension id>` |
| Saved password | `credential:chrome:<profile folder>:<domain>` |
| Mac app | `app:<bundle id>`, or `app:` + a hash of its path with the user name removed |
| Cloud file or folder | `file:gdrive:<file id>`, `file:onedrive:<item id>`, `file:icloud:<path hash>` |
| Sharing grant | `share:gdrive:<holder id>:<permission id>`, `share:onedrive:<holder id>:<permission id>` |
| External mailbox | `mailbox:<first 16 hex of SHA-256 of the lowercased address>` |

- **Entry points.** A finding that isn't a way in for an outsider sets `entry_points=()`. Examples are a missing defense (Gatekeeper off, Safe Browsing off), a grant to specific apps or sites, and a roll-up summary. A finding whose way in is somewhere other than its asset names those nodes instead: a per-profile reuse finding names the reused credentials, forwarding names the outside mailbox, and dormant accounts name the forgotten services (ADR 0004).

## 3. Sources

| Source | Reads (metadata only) | Needs | Exposure types |
|---|---|---|---|
| `macos` | `sw_vers`, `softwareupdate`, `fdesetup`, `spctl`, `csrutil`, the application firewall, XProtect install history, screen-lock and sharing settings, launch agent and daemon property lists, `profiles`, app signatures (time-bounded), the TCC databases | nothing. Full Disk Access adds app-permission checks; root adds login items (`sfltool dumpbtm` prompts for an administrator otherwise, so it's skipped) | `os_updates_pending`, `auto_security_updates_off`, `filevault_off`, `gatekeeper_off`, `sip_off`, `firewall_off`, `xprotect_stale`, `apps_with_full_disk_access`, `apps_can_record_screen`, `apps_with_accessibility`, `apps_with_input_monitoring`, `apps_with_camera_or_mic`, `suspicious_launch_item`, `configuration_profiles_installed`, `unsigned_apps`, `remote_login_on`, `screen_sharing_on`, `screen_lock_off`, `screen_lock_delay_long`, `guest_account_on`, `auto_login_on` |
| `chrome` | every profile's `Preferences` and `Secure Preferences`, `Login Data` site addresses and password-check rows, `Cookies` names, hosts and expiry, extension manifests, `Last Version`. Secret columns read as NULL through an SQLite authorizer. | nothing. One anonymous GET to Google's public Chrome version API (`--offline` skips it) | `leaked_password`, `phished_password`, `reused_passwords`, `weak_passwords`, `long_lived_sessions`, `safe_browsing_off`, `safe_browsing_standard`, `malicious_extension`, `risky_extension`, `sites_with_camera_access`, `sites_with_microphone_access`, `sites_with_location_access`, `sites_with_notifications`, `chrome_outdated` |
| `icloud` | names and `stat` results under `~/Library/Mobile Documents/com~apple~CloudDocs`, offloaded files included; files are never opened | possibly Full Disk Access | `secrets_in_icloud`, `sensitive_documents_in_icloud` |
| `gmail` | headers (From, Subject, Date, List-Unsubscribe, DKIM-Signature) from the account-signal, security, breach, password and receipt searches, within a message budget; search counts for sensitive categories and attachments; auto-forwarding, forwarding addresses and filters. Subjects are classified in memory and never stored in a finding. | `gmail.readonly` | `dormant_accounts`, `breach_notice`, `recent_security_alerts`, `sensitive_mail`, `phishing_exposure`, `executable_attachments`, `secret_attachments`, `sensitive_document_attachments`, `auto_forwarding_on`, `filter_forwards_mail`, `filter_hides_security_mail` |
| `gdrive` | `files.list` with a metadata field mask, and permissions | `drive.metadata.readonly` | `sensitive_file_public`, `sensitive_file_shared`, `more_sensitive_files_shared`, `public_files`, `stale_shares` |
| `onedrive` | Microsoft Graph `/me/drive/root/delta` with `$select`, then item permissions (at most 500 checks) | `Files.Read` | same as `gdrive` |

Each collector's module docstring lists its checks, what it never reads, and how it degrades.

## 4. Setup

### Google (Gmail and Drive)

Follow [the connector spec](email-oauth-connector.md#8-setup-to-run-against-a-real-mailbox) §8 to create a "Desktop app" OAuth client, then:

1. In the same Google Cloud project, enable the **Google Drive API**.
2. On the OAuth consent screen's data access page, add `.../auth/drive.metadata.readonly` next to `gmail.readonly`.
3. Export `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`.

While the consent screen is in **Testing** status, Google expires refresh tokens after 7 days. Expect `reauth_required` after a week and reconnect with `accounts add`. Publishing removes the limit, but needs verification (todo.md §10).

### Microsoft (OneDrive)

1. Microsoft Entra admin center → App registrations → **New registration**.
   - Supported account types: "Accounts in any organizational directory and personal Microsoft accounts" (matches the default tenant `common`).
   - Redirect URI: platform **Public client/native (mobile & desktop)**, value `http://localhost`. Microsoft ignores the port for loopback redirects, so the random port the CLI picks matches.
2. API permissions → Microsoft Graph → Delegated: `Files.Read`, `offline_access`, `openid`, `email`, `profile`. No client secret is created; the app is a public client using PKCE.
3. Export `MICROSOFT_CLIENT_ID`. Optionally set `MICROSOFT_TENANT` (`consumers` for personal accounts only, `organizations`, or a tenant id) and `MICROSOFT_REDIRECT_HOST` (`127.0.0.1` if you registered that instead).

## 5. Command line

```sh
exposure-graph accounts add --email you@example.com                  # Gmail
exposure-graph accounts grant you@example.com drive                   # add Drive later
exposure-graph accounts add --email you@example.com --grant gmail --grant drive
exposure-graph accounts add --provider microsoft --email you@example.com
exposure-graph accounts list --json

exposure-graph profile run --progress                                  # every source
exposure-graph profile run --source macos --source chrome --no-save    # local only
exposure-graph profile show --section top_fixes                        # latest scan
exposure-graph profile show --section all --out profile.json           # mode 0600
exposure-graph profile list
exposure-graph profile diff                                            # latest two scans
exposure-graph profile delete --all                                    # scans and key
```

`profile run` exits 0 when every source ran (some may be `skipped`, `partial`, or `reauth_required`), 1 when a collector errored, and 2 on OAuth or store errors.

## 6. Exposure profile (`exposure-graph.profile.v1`)

| Key | Contents |
|---|---|
| `scan_id`, `created_at` | ids for history and diff |
| `score` | `overall` 0–100 (higher = more exposed), `by_source`, `scale` |
| `summary` | one plain sentence: the biggest risk |
| `counts` | findings per severity |
| `top_fixes` | up to 5: action, deep link, effort, `share` (percent of total exposure removed; ranks the list), `impact` (score points), severity, why, finding ids |
| `sources` | per source: status, score, finding count, stats, notes |
| `findings` | every finding, riskiest first, with `first_seen` and `last_seen` across scans, and `entry_points` |
| `attack_paths` | entry finding, steps (node, type, label, and `via`: the edge that leads to the step), risk, severity, one-sentence summary |
| `key_assets` | accounts, devices and files whose compromise would hurt most, with what they reach |
| `warnings` | data the graph builder dropped or patched |
| `graph` | all nodes and edges |

The diff (`report/diff.py`) reports new findings, resolved findings, severity changes, and the score change between two profiles.

## 7. Privacy and security properties

- Tokens: refresh tokens only in the Keychain; access tokens only in memory (ADR 0002).
- Scan history: encrypted at rest, the key in the Keychain, and deleting the key makes leftover copies unreadable (ADR 0005).
- Output: profiles hold file names and addresses, so the CLI writes them to stdout only when asked, and to files with mode 0600.
- Errors: collector failures record only the exception type. Notes and findings never contain tokens, cookie values, or passwords.
- Network: only the provider APIs the user connected, plus Chrome's public version endpoint, which `--offline` skips.
- For any UI built on the profile:
  - Escape every string. Titles, labels and evidence carry names from local files and cloud drives (extension names, file names), which anyone can set.
  - Remediation links use three schemes: `https:`, `chrome://` and `x-apple.systempreferences:`. A page can't open `chrome://` links, so show them to paste into Chrome; System Settings links open through `open(1)` or NSWorkspace.

## 8. Known gaps

- Real-system checks: collectors are tested against synthetic fixtures. Running them on several real Macs and accounts is the next verification step (todo.md §1). Formats and API behavior still to confirm:
  - Chrome: where password-check results are stored on desktop, and the extension blocklist prefs (`collectors/chrome.py`).
  - macOS: `sfltool dumpbtm` and `profiles` output as root, and some rarely seen messages (`collectors/macos.py`).
  - Drive: permission ids inherited from folders.
  - OneDrive: whether work and school accounts need `Prefer: hierarchicalsharing` to report sharing in delta.
  - Gmail: search operators (`filename:`, negated groups, `category:` with tabs off). The settings reads need no extra scope: Google's API reference lists `gmail.readonly` for all three.
- Safari, Firefox, Outlook mail, Dropbox, and password-manager breach data are not collected yet (README "Out of scope").
- Scoring weights are provisional (ADR 0004).
