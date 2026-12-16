# ADR 0004: Scoring model v1

- Status: accepted (weights provisional)
- Date: 2026-12-15
- Code: `src/exposure_graph/graph/scoring.py`, `src/exposure_graph/graph/paths.py`, `src/exposure_graph/report/profile.py`

## Context

todo.md §6 drafted "sensitivity × breadth × exploitability, with compounding along recovery paths" and asked for a 0–100 score where the top-fix list matters more than the number. The README's key claim is that exposure compounds: a mailbox that can reset many accounts is worth far more than any one of them.

## Decision

1. **Finding risk** = sensitivity × breadth weight × exploitability (ADR 0001).
2. **Asset value** compounds along attack edges:
   `V(n) = 1 − (1 − own(n)) × Π over edges n→m of (1 − weight × V(m))`.
   The own value is 0.6 for a mailbox, 0.3 for a third-party account, 0.5 for a device, 0.3 for a browser profile, 0.2 for a credential, and the classifier score for a file. A mailbox that recovers 30 accounts ends up near 1.0. Cycles, such as reused passwords or an identity provider that is also the mailbox, are cut where they close.
   - Forwarded mail passes on the mail, not the account. Through a forwarding edge, the account counts only its own value and the resets it carries (its `recovers` edges), not the files it controls or the account itself.
3. **Attack paths** start at footholds: findings an outsider can use. A finding counts as a foothold if its breadth is `people`, `domain`, or `public`, or if it's `local` with exploitability ≥ 0.6, such as an unencrypted disk. Private findings, like sensitive mail in your own mailbox, are impact, not footholds.
   - A path starts where the outsider stands: at the public link, not the file; at the mailbox mail is forwarded to; or, for a site that was breached, at your saved password for it, which the breach may leak. An entry with no such link into it is its own start.
   - A finding can name its entry points (`Finding.entry_points`). A per-profile password-reuse finding starts at the reused credentials. A setting stored on a node names none: "14 sites can use your camera" is stored on the Chrome profile, but those sites don't control the profile's saved passwords.
   - A path goes beyond what its finding says. Paths made only of defining steps are dropped, because they restate the finding and would count the same risk twice. The defining steps are a password signing in to its own site, a link opening its own file, and forwarding reaching its own mailbox. One step that joins two exposures still counts: an unencrypted Mac holding a passport scan.
   - It ends only at real targets (a mailbox, a third-party account, a file, a device), never at a stepping stone such as a saved password.
   - Forwarded mail gives its reader the mail and the password resets that arrive in it. After a "receives the mail of" step the only way on is "can reset the password of", never what the account controls, such as its Drive files. The search state records whether a node is held fully or only through its mail, so a node reached cheaply through its mail can still be reached in full by a costlier route that goes on to everything it controls.
   - The search is best-first over the product of edge weights, with at most 7 nodes per path, two paths per foothold, and one per target.
   - Path risk = foothold likelihood × Π edge weights × V(target). A path that ends by reading a mailbox's forwarded mail values that mailbox as its mail and the resets it carries (2, above).
4. **Exposure score** (0 means nothing found, 100 means severe; higher is worse):
   `100 × (1 − Π_findings (1 − 0.35·risk) × Π_paths (1 − 0.25·path risk))`.
   Per-source scores use the same formula over that source's findings.
5. **Top fixes** group findings by remediation (action and link). Each fix reports two numbers:
   - `share`: the percent of total exposure it removes, as its part of −ln(1 − score/100), including the paths its findings open. Shares across all fixes add up to 100.
   - `impact`: the points the score drops.
   Fixes are ranked by share divided by effort cost (low 1, medium 1.5, high 2.5). Share is used rather than impact because the score saturates: at 98, the most critical fix moves the score by only a point or two, while its share still says it removes a fifth of the exposure.

## Consequences

- One leaked password that reaches the mailbox outranks the same leak on a dead end. That's the behaviour the README asks for.
- The score saturates as findings accumulate, which is acceptable: 50 public sensitive files is severe. The fix list stays useful because it's ranked by marginal impact.
- The weights (α = 0.35, β = 0.25, edge weights, own values) are first guesses. They should be calibrated against labeled synthetic profiles before the beta and revisited with beta data (todo.md §5: finding precision, exposure reduction). Changing them changes scores but not finding ids, so the history stays comparable.
- A UI that prefers a "safety score" can show 100 − exposure.
