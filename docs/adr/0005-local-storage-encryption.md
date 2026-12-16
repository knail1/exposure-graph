# ADR 0005: Local storage encryption

- Status: accepted
- Date: 2026-12-15
- Code: `src/exposure_graph/store.py`

## Context

The exposure profile is a map of the user's weakest points. The README requires it to be encrypted at rest and never uploaded. todo.md §8 suggested SQLCipher with the key in the Keychain.

## Decision

- **Application-level AES-256-GCM over SQLite** instead of SQLCipher for the Python prototype. Each scan is one row; its whole payload is zlib-compressed JSON encrypted with AES-256-GCM from `cryptography`. Only the scan id and timestamp are in clear, so scans can be listed. SQLCipher needs a native build that varies by platform; AES-GCM from `cryptography` ships as wheels and is easy to audit. The native app can use SQLCipher or Keychain-protected files without changing the profile format.
- **Key in the Keychain.** A random 256-bit key is created on first save and stored with `keyring` (service `exposure-graph`, name `store-key`), next to the OAuth refresh tokens.
- **Integrity.** Associated data binds each blob to its scan id, so moved or edited ciphertext fails authentication instead of decrypting into the wrong scan. A missing key with existing data is an error, never a silent new key.
- **File hygiene.** The directory is 0700 and the database is created 0600. Exports are written 0600 and only on request.
- **Deletion is crypto-shredding.** `profile delete --all` removes the database and the key. Any copy of the file left in a Time Machine backup can't be decrypted without the key.

## Consequences

- Adds one dependency: `cryptography`.
- Whole-scan blobs mean no SQL queries over findings. That's fine at one user's scale; the profile is loaded whole anyway.
- If the Keychain item is lost, saved scans are unreadable by design. The fix is to delete and rescan.
