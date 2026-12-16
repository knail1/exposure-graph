# ADR 0001: Finding schema and graph schema

- Status: accepted
- Date: 2026-12-15
- Code: `src/exposure_graph/model.py`, `src/exposure_graph/graph/model.py`

## Context

Six collectors (macOS, Chrome, iCloud Drive, Gmail, Google Drive, OneDrive) report very different things. Scoring, attack paths, the report, and a future UI need one shape for all of them. todo.md §6 sketched node and edge types; this ADR fixes them.

## Decision

**Finding.** Every collector reports `Finding`s with `source`, `exposure_type`, `title`, `why`, `asset` (a graph node id), `sensitivity`, `breadth`, `exploitability`, `evidence`, `remediation`, and an optional `key`.

- `risk = sensitivity × breadth weight × exploitability`, each 0..1. Breadth is `local` (0.6), `private` (0.3), `people` (0.5), `domain` (0.7), or `public` (1.0).
- Severity follows from risk: critical ≥ 0.7, high ≥ 0.4, medium ≥ 0.2, low ≥ 0.05, else info.
- A finding without a remediation is rejected when it's constructed. This enforces the UX rule "every finding has a next step" (todo.md §3).
- `entry_points` (optional) says where an outsider starts an attack path because of the finding. By default it's the asset. An empty list means the finding is not a way in, such as a setting stored on a browser profile. Otherwise it names other nodes, such as the reused credentials behind one per-profile reuse finding (ADR 0004).
- The id is a hash of `source | exposure_type | asset | key`. It doesn't depend on wording or scores, so a rescan can tell new findings from resolved ones.
- Evidence holds metadata only: counts, flags, and ids. No message bodies, file contents, cookie values, passwords, or saved usernames.
- Homogeneous low-level items are aggregated into one finding ("14 sites can use your camera"). Individually actionable risky items stay separate, such as one finding per publicly shared sensitive file, capped per account.

**Collector result.** `CollectorResult` holds a status, the findings, the nodes and edges observed, stats, and notes. The status is `ok`, `partial`, `skipped`, `permission_denied`, `reauth_required`, or `error`. A refused permission or a missing app degrades the result; it never aborts the scan.

**Graph.** Nodes are typed: person, email_account, service_account, external_mailbox, file, folder, share, device, browser, browser_profile, extension, credential, app, and setting. Ids are deterministic, so collectors that never talk to each other meet on the same node. For example, `service:spotify.com` comes from a Gmail welcome email and from a saved Chrome password.

Edges point the way an attacker moves: if the source is compromised, the attacker gains the target. Each edge type has a weight, which is how much of the target the attacker gets.

| Edge | From → to | Weight |
|---|---|---|
| RECOVERS | mailbox → service account it can reset | 0.8 |
| CONTROLS | owner → what it fully controls (account → its files, device → browser profiles, identity provider → mailbox) | 0.9 |
| AUTHENTICATES | saved credential → the account it signs in to | 0.9 |
| REUSED_ACROSS | credential → credential with the same password | 0.6 |
| STORES | browser profile → saved credential | 0.8 |
| HAS_SESSION | browser profile → account with a long-lived session cookie | 0.6 |
| HAS_ACCESS_TO | extension or app → data it can read | 0.7 |
| PUBLIC_VIA | public link → the file it opens | 1.0 |
| SHARED_WITH | grant to people or a domain → the file | 0.4 |
| RECEIVES_MAIL_OF | external mailbox → the account whose mail it receives | 0.9 |
| GRANTED | app → device capability (TCC) | 0.6 |
| RUNS_ON | browser → device (informational, not an attack step) | 0 |

Compared with the todo.md draft, this adds CONTROLS, AUTHENTICATES, HAS_SESSION, and RECEIVES_MAIL_OF, and pins every edge to the attacker's direction. PUBLIC_VIA and SHARED_WITH run from the share to the file.

## Consequences

- A collector only has to follow the node-id conventions to link with the others. The builder adds the one link no collector can see: a google.com (or Microsoft) credential or session is a key to the connected account. We don't read saved usernames, so with several Google accounts each one gets that edge. This overstates reach slightly and never understates it.
- The graph is in-memory (`graph/model.py`), not networkx. One user's graph is small, and serialization stays a plain dict.
- Labels can hold personal data (file names, addresses), so the graph lives only in the encrypted store and in exports the user asks for.
