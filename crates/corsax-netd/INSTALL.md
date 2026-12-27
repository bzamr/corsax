# Install corsax-netd as a system service

The supplied unit runs the daemon as root and authorizes the literal group
`corsax`. The daemon resolves that name through the system group database and
publishes `/run/corsax-netd/netd.sock` as `root:corsax` with mode `0660`.

These are administrator instructions, not commands run by the repository's
tests. Adjust `/usr/bin/corsax-netd` in the unit if you install elsewhere.

## One-click setup inside Corsax

1. Select **TUN** in the Corsax window.
2. If `/run/corsax-netd/netd.sock` is unavailable, the window shows
   **Install / Update Helper** next to **Use Proxy**.
3. Click **Install / Update Helper** and authenticate in the native OS dialog.
4. Corsax runs its bundled setup script
   (`crates/corsax-netd/install-helper.sh`) as root via `pkexec`. The script:
   - creates the system group `corsax` if it is missing,
   - adds the desktop user as a supplementary member of `corsax` without
     changing the primary group,
   - installs `/usr/bin/corsax-netd` (mode `0755`) and
     `/etc/systemd/system/corsax-netd.service` (mode `0644`),
   - runs `systemctl daemon-reload`, enables `corsax-netd.service`, and
     restarts it so the service starts or picks up the updated daemon.
5. If prompted or suggested, log out and back in once so the desktop session
   receives the new supplementary `corsax` group membership.

Corsax never asks for or stores your password; authentication is handled only
by the native `pkexec`/polkit dialog.

## Manual setup (fallback)

```bash
cargo build --release -p corsax-netd
sudo groupadd --system corsax
# Add the desktop user as a supplementary group member, then log out/in.
sudo usermod --append --groups corsax "$USER"
sudo install -m 0755 target/release/corsax-netd /usr/bin/corsax-netd
sudo install -m 0644 crates/corsax-netd/systemd/corsax-netd.service \
  /etc/systemd/system/corsax-netd.service
sudo systemctl daemon-reload
sudo systemctl enable --now corsax-netd.service
```

The daemon checks the peer's effective uid/gid first, then its account's
supplementary group memberships. A failed group lookup denies the peer; it does
not bypass authorization. No primary-group change is needed. Log out and back
in so the desktop session receives the new supplementary membership. This setup
does not configure DNS, D-Bus, or polkit.

## Verify and use

```bash
systemctl status corsax-netd.service --no-pager
stat -c '%U:%G %a' /run/corsax-netd/netd.sock
# Expected: root:corsax 660
```

Then launch `corsax --mode tun`, or select **TUN** in the window. If netd is
unavailable, the window shows `corsax-netd is not running` and offers
**Install / Update Helper** and **Use Proxy** unless an explicit `--mode` CLI
lock prevents changing modes. Proxy mode never contacts netd.
