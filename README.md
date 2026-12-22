# nas-cipher

The encryption engine of the NAS. It turns files into OpenPGP messages that GnuPG and Kleopatra
also open, and opens them again with one of three things.

| Opens a file      | How it works                                                                                  |
| ----------------- | --------------------------------------------------------------------------------------------- |
| A password        | The file carries its own password. Nothing about it is stored on the NAS.                     |
| A key of the NAS  | The public part encrypts without asking anything. The private part is locked by a password.   |
| The recovery key  | Derived from 24 words kept away from the NAS. Only its public part stays on the NAS.          |

Every file written by the engine is also encrypted for the recovery key, so a forgotten password
never means a lost file while the words exist.

## What the engine guarantees

- Memory stays constant whatever the size of the file. Data flows through in 64 KiB blocks.
- A result appears only once it has been checked. Encryption reads the result back and compares
  it with the original, decryption waits for the integrity check at the end of the file. Until
  then the data sits in a hidden temporary file, removed on any failure.
- An existing file is never replaced, and an interrupted operation leaves the original intact.
- A key the file is not meant for and a damaged file are told apart. For a file opened by its
  password, a damaged file is reported as a wrong password, since the two look the same.
- A file is recognized as encrypted from its first bytes, never from its extension.

## Compatibility

Files use the traditional OpenPGP format (SEIPD version 1, AES-256, keys on Curve25519), the one
GnuPG 2.2 and later read. A file encrypted for a key opens in GnuPG once the key file is imported
with its password. A file with its own password opens with `gpg -d` and the password alone.

## The service

`nas-cipher serve --listen <socket> --keys <folder> --root <folder>` keeps the keys of the NAS in
`--keys` and works only on files under `--root`. It answers HTTP on a Unix socket and admits only
root, the owner of the socket folder (the launcher) and itself. Applications reach it through the
launcher. `nas-cipher --version` prints the version.

| Request                         | What it does                                                                |
| ------------------------------- | --------------------------------------------------------------------------- |
| `GET /health`                   | Version and state of the service                                            |
| `GET /status`                   | Whether the engine is active, the recovery fingerprint, the keys of rules   |
| `POST /activate`                | Creates the default key and the recovery key, returns the 24 words once     |
| `POST /recovery/check`          | Tells whether the words belong to the recovery key of the NAS               |
| `POST /recovery/key-file`       | The recovery key for GnuPG, derived again from the words                    |
| `GET /keys/{name}/key-file`     | A key of the NAS for GnuPG, still locked by its password                    |
| `POST /keys/{name}/password`    | Changes the password of a key after checking the current one                |
| `PUT /rules/{id}`               | Creates the key of a rule with its password                                 |
| `DELETE /rules/{id}`            | Removes the key of a rule once its password is confirmed                    |
| `POST /inspect`                 | For up to 1000 paths, whether each is encrypted and who can open it         |
| `POST /jobs`                    | Starts sealing or opening files and folders in place, or sealing copies     |
| `GET /jobs`, `GET /jobs/{id}`   | Progress, files written, files left as they were and failures               |
| `DELETE /jobs/{id}`             | Cancels an operation, the file being worked on stays intact                 |
| `POST /preview`                 | The content of an encrypted file up to 100 MB, decrypted in memory only     |
| `DELETE /remembered`            | Forgets the remembered passwords and unlocked keys                          |

An operation is `{"action": "seal", "paths", "lock"}` or `{"action": "open", "paths", "password",
"remember"}`, both in place, or `{"action": "copy", "copies": [{"from", "to"}], "lock"}`. A copy reads
each original and writes its encrypted copy at `to`, a name ending in `.gpg` in a folder that exists,
and leaves the original as it is. Its report counts as a seal. A lock is `{"kind": "default"}`,
`{"kind": "rule", "id"}` or `{"kind": "password", "password"}`.

Errors come as a status and a body `{"error": "<code>"}` with a stable code. A password, the words
and the unlocked keys stay in the memory of the service only. They are remembered for 5 minutes
when the request asks for it. Each wrong password doubles the wait before the next request that
carries one, up to 30 seconds. New keys and files with their own password need at least 14
characters.

See [DEVELOPMENT.md](DEVELOPMENT.md) for the structure, the rules and the checks.
