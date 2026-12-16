# ADR 0003: Classifier approach (rules first)

- Status: accepted
- Date: 2026-12-15
- Code: `src/exposure_graph/classify/` (`files.py`, `domains.py`, `mail.py`)

## Context

Findings depend on knowing what's sensitive: a tax return, a private key, a bank statement email. Options are rules over metadata, an on-device model, or a cloud model. The README's privacy rules apply: metadata over content, and no content leaves the device.

## Decision

- **Rules over metadata for v1.** Files are scored from the name, extension, and MIME type only. File contents are never opened. Mail is classified from the subject and sender headers, and from server-side Gmail search counts. Bodies are never read.
- **Shared classifiers.** `classify_file` is used by Google Drive, OneDrive, iCloud Drive, and the Gmail attachment checks, so a tax return scores the same wherever it sits. The sensitivity scale is: 1.0 for secrets that unlock other things (keys, password exports), 0.9 for identity documents, 0.8 for tax, financial, and medical records, 0.6–0.7 for backups, databases, and PII lists, 0.5 for legal and scanned documents, and 0.1 for anything else. Files at 0.5 or above are worth a finding when shared.
- **Precision first.** Patterns match whole words and avoid ambiguous ones ("will", "statement", "login" on their own). Apostrophes, straight or curly, separate words, so "Driver’s license.jpg" matches. A `.key` file counts as a private key only when its MIME type or name says so ("server.key", "example.com.key"). On a Mac it's usually a Keynote deck. A missed file costs a missed finding. A false positive costs the user's trust in every finding (todo.md §5 target: ≥ 90% precision).
- **Domain normalization.** `registrable_domain` approximates eTLD+1 with a short list of multi-part suffixes instead of the full Public Suffix List. A rare suffix gives a slightly wrong key, which means a missed link, not a wrong finding.
- **Later.** An optional on-device model (Core ML in the native app) may refine scores behind the same `FileSensitivity` interface. Content would never be sent to a cloud model by default (todo.md §8).

## Consequences

- Classification is fast and deterministic, and it's tested offline against synthetic names.
- Files with uninformative names ("scan0001.pdf" gets a moderate score; "IMG_2231.jpg" gets none) are under-detected until content classification exists. This is a known gap and should be listed in the beta's precision and recall tracking.
