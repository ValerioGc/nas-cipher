# Engine installation

Scripts for installing the encryption engine on a real Debian 13 machine where the launcher is
already installed. On the NAS, the launcher runs them when the engine is activated from the
security center. They are not needed for development.

| File                         | Purpose                                                                       |
| ---------------------------- | ----------------------------------------------------------------------------- |
| `install.sh`                 | Install or update the binary, the unit and the group; `--enable` turns it on  |
| `scripts/check.sh`           | Check that the engine is installed and answers, without changing anything     |
| `scripts/uninstall.sh`       | Remove the engine, keeping the keys unless `--purge` is specified             |
| `files/nas-cipher.service`   | Service unit with a dynamic user, no network and the data disks only          |
| `bin/nas-cipher`             | Binary added during packaging                                                 |

## Usage

Without `--enable` the unit is installed but stays off, and an engine that was already running
starts again on the new binary. The launcher passes `--enable` at activation.

```bash
sha256sum -c nas-cipher-<version>-linux-x64.tar.gz.sha256
mkdir nas-cipher && tar -xzf nas-cipher-<version>-linux-x64.tar.gz -C nas-cipher
cd nas-cipher/packages/cipher_installation
./install.sh --dry-run
sudo ./install.sh --enable
sudo /usr/local/lib/nas-cipher/check.sh
```

The engine listens on `/run/nas-cipher/cipher.sock`. Its folder belongs to the user `nas-os` of the
launcher and to the group `nas-cipher`, of which the engine is the only member, so no application
reaches the socket or puts another one in its place. The unit makes the folder at every start. The
engine works on `/srv/storage` with the group `nas-storage`, like the applications granted the
data disks, and has no network.

The keys stay in `/var/lib/private/nas-cipher/keys`, the state directory of the dynamic user,
readable by root only. Installing and updating never touch them.

## Turning it off

```bash
sudo systemctl disable --now nas-cipher
```

Files already encrypted stay as they are, and open again once the engine is turned back on.

## Installed files

The installer keeps `/usr/local/bin/nas-cipher`, `/etc/systemd/system/nas-cipher.service`, and
the `check.sh` and `uninstall.sh` tools in `/usr/local/lib/nas-cipher/` on the machine, because
the release package is not retained.

## Removal

```bash
sudo /usr/local/lib/nas-cipher/uninstall.sh                # Remove the engine; keep the keys
sudo /usr/local/lib/nas-cipher/uninstall.sh --purge        # Also remove the keys, with confirmation
```

Without the keys, the files encrypted on the NAS open only with the 24 words of the recovery key
or, for a file with its own password, with that password.
