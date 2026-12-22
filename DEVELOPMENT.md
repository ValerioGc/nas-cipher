# Developing nas-cipher

## Structure

```text
src/
  lib.rs       # Public items
  error.rs     # Typed errors, with a stable code for the API
  phrase.rs    # The 24 words of the recovery key, BIP39 English list and checksum
  keys.rs      # Key pairs, recovery key derived from the words, password change, key file
  store.rs     # Folder of the keys, private parts readable by the service only
  seal.rs      # Encryption, then reading back and comparing before the result appears
  open.rs      # Decryption into a file or into memory, after the integrity check
  inspect.rs   # Recognition of an encrypted file and of who can open it
  stream.rs    # Progress, cancellation and temporary files
  main.rs      # Command line of the service
  service/
    mod.rs     # State, socket and graceful stop
    routes.rs  # HTTP API
    opening.rs # Work on each file of a job, sealing in place or into a copy, opening in place
    jobs.rs    # Operations running in the background, with progress and cancellation
    secrets.rs # Passwords of requests, remembered secrets, wait after wrong passwords
    paths.rs   # Paths kept under the storage root, folders walked without following links
    error.rs   # Status and code of each refusal
assets/
  bip39-english.txt  # The 2048 words of BIP39, SHA-256 2f5eed53...b24dbda
system/packages/cipher_installation/  # Installer, unit, check and removal, see its README
scripts/release/  # Release package, preparation and merge of a release
tests/         # Unit tests, included by each module with #[path]; support/ holds the helpers
  scripts/     # Tests of the installation and release scripts, run by Node
```

## How the pieces fit

**Keys.** A key pair has an Ed25519 primary key and a Curve25519 encryption subkey. Its private
part is locked with the iterated and salted S2K at its highest count, the strongest protection
GnuPG reads. `UnlockedKey` removes the password in memory once, so a folder of files does not pay
the cost of the password for every file.

**Recovery key.** `keys::recovery` feeds rPGP a byte stream derived from the 32 bytes of the words
instead of randomness, with a fixed creation time, so the same words always give the same key. The
test `keeps_the_fingerprint_of_the_recovery_key_stable` pins the result. If an update of rPGP
changes it, the update must not ship, because the words already written down would stop opening
the files. `UnlockedKey::recovery` also compares the derived key with the public part kept on the
NAS, so a mistyped but valid phrase is reported as such.

**Encryption.** `seal` writes into a temporary file beside the target, keeps the session key in
memory and decrypts the result with it, comparing every byte with the original. The target
appears only after that, through a hard link that cannot replace an existing file, or a rename
where the file system has no hard links. The progress counts both passes.

**Decryption.** rPGP checks a SEIPDv1 file before releasing any byte unless told otherwise, and so
keeps the whole file in memory. `open` uses the streaming mode instead and writes into a
temporary file, which disappears if the check at the end fails. `open_to_memory` keeps the default
mode, with a limit, for showing a file without writing it in clear.

**Wrong password or damaged file.** rPGP leaves out the quick check of the session key, as RFC 9580
advises against it, so nothing tells a wrong password from a damaged file before the content is
read. With a key the difference is exact, since the session key comes out of the key. With a
password, content that cannot be read is reported as a wrong password, because a mistyped password
must never look like a lost file. A damaged file opened by its password is then reported as a wrong
password too.

## Rules

- Keep `cargo fmt` and `cargo clippy --all-targets -- -D warnings` clean.
- Tests live in `tests/` and are included by their module with `#[cfg(test)] #[path = "..."]`,
  never inside a source file. The package has `autotests = false`.
- The compatibility tests run GnuPG, so `gpg` must be installed where the tests run.
- The unit ships disabled. Only `install.sh --enable`, run by the launcher at activation, turns it
  on, and `systemctl disable --now nas-cipher` turns it off.
- No dependency beyond `pgp`, `rand`, `zeroize`, and for the service `axum`, `tokio`, `serde`,
  `serde_json` and `nas-app-core`, unless it is asked for. Ask before adding one.
- Dependencies build with optimizations in the dev profile too, otherwise the key derivation of
  the passwords makes the tests many times slower.
- Comments in English, short, and only for what the code does not say. Never the em dash (U+2014).

## Checks

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
npm run test:scripts
```

`npm run release:test` runs them all, builds the release binary and writes the package
`release-assets/nas-cipher-<version>-linux-x64.tar.gz` with its checksum. `npm run release:merge`
bumps the version in `package.json`, `Cargo.toml` and `sonar-project.properties`, merges and tags,
and the tag starts the build pipeline that publishes the release.

## Quality checks

`npm run test:sonar` runs the script tests, generates coverage with `cargo llvm-cov` and a clippy
report, then runs the scanner through Podman. Start SonarQube with `npm run podman:sonar:up`. It
shares the instance used by the other nas-os projects, with its own project key (`nas-cipher`).

```bash
cargo install cargo-llvm-cov --locked
rustup component add llvm-tools-preview
```
