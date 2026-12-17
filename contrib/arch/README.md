# Arch / CachyOS package

`PKGBUILD` builds the three Corsax binaries from this repository with
`cargo build --release --locked` and installs them with the systemd unit:

| Path | What |
| --- | --- |
| `/usr/bin/corsax` | desktop app (GPUI), also a menu entry |
| `/usr/bin/corsax-cli` | `cxp` signing/verification, `up`, `diag` |
| `/usr/bin/corsax-netd` | privileged TUN + DNS helper |
| `/usr/lib/systemd/system/corsax-netd.service` | helper unit, not enabled |
| `/etc/corsax/dns.json` | live DNS config, tracked in `backup=()` |
| `/etc/corsax/dns.example.json` | reference copy of the same file |
| `/usr/share/applications/corsax.desktop` | menu entry (`Icon=corsax`) |
| `/usr/share/icons/hicolor/scalable/apps/corsax.svg` | app icon (`assets/corsax.svg`) |

## Build and install

```sh
cd contrib/arch
makepkg -si
```

The PKGBUILD builds the workspace at the repository root (`../..`), so no
source tarball or network clone is involved; only crates.io dependencies
are fetched (or taken from the local cargo cache). To build another
checkout, point `CORSAX_SRC_DIR` at it:

```sh
CORSAX_SRC_DIR=/path/to/corsax makepkg -si
```

`pkgver` mirrors the workspace version in `Cargo.toml`; `scripts/sync-version.sh`
bumps it with the rest of the release (`cog bump` runs it).

## After installing

The package never enables or starts `corsax-netd`: it is a root daemon that
authorizes exactly one desktop uid over `/run/corsax/netd.sock`
(`SO_PEERCRED`, see ADR-002), and the unit's `--allowed-uid 1000` only fits
the first regular user. If your uid differs, override `ExecStart` with a
drop-in at `/etc/systemd/system/corsax-netd.service.d/uid.conf`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/corsax-netd --socket /run/corsax/netd.sock \
    --allowed-uid 1001 --dns-listen 127.0.0.1:53 --dns-listen [::1]:53 \
    --dns-config /etc/corsax/dns.json
```

Then start it and enable it at boot — either with the app's
**Settings → DNS → System DNS (Always-On)** toggle (it authenticates
via `pkexec`, hence the `polkit` runtime dependency) or directly:

```sh
systemctl enable --now corsax-netd.service
```

The unit declares `Conflicts=blocky.service` (with `After=blocky.service`), so
starting `corsax-netd` stops `blocky` if both would bind local DNS.
`corsax.install` prints the same steps on first install, and on upgrade it
restarts the helper only when it is already running.

Point the system resolver at the always-on listener — enabling
the helper only swaps which daemon owns :53. With NetworkManager, for
example (use your connection name):

```sh
nmcli connection modify "Wired connection 1" ipv4.dns 127.0.0.1 \
    ipv4.ignore-auto-dns yes ipv6.dns ::1 ipv6.ignore-auto-dns yes
```

(The systemd-resolved stub at 127.0.0.53 does not forward to
127.0.0.1 by itself.) While the VPN tunnel is down the listener
resolves Direct over the upstreams in `/etc/corsax/dns.json`; when
the app connects in TUN mode it hot-swaps the listener to the
tunnel, and disconnecting reverts it to Direct — no service
restart either way. If the toggle turns itself back off, the
helper failed to stay up: `journalctl -u corsax-netd.service -n 20`.

If your host has no IPv6 loopback (`ipv6.disable=1`), remove the
`[::1]:53` flag from the unit or your drop-in: the listeners bind
all-or-nothing, so a missing ::1 would otherwise stop the daemon
— and IPv4 DNS with it.

### DNS config

`/etc/corsax/dns.json` is the config `--dns-config` passes to the daemon; the
shipped default is a plain resolver list (`1.1.1.1`, `8.8.8.8`). Edit it for
your network (plain/DoH/DoT/DoQ; `mode: "system"` is rejected by the DNS
server, which needs explicit upstreams). Because the file is in `backup=()`,
pacman keeps your edits across upgrades and writes `dns.json.pacnew` when the
packaged default changes; merge it by hand if one appears.

## Build dependencies

`rust` (ships `cargo`), `clang`, and `pkgconf` for the C/`-sys` crates;
`fontconfig` (probed by `yeslogic-fontconfig-sys`) and `freetype2` (used
instead of `freetype-sys`'s bundled build). The runtime libraries the
desktop binary links or dlopens are listed in `depends`; GPUI renders
through Vulkan, so a Vulkan driver (see `optdepends`) is needed at runtime.
`options=(!lto)` keeps makepkg's `-flto=auto` CFLAGS out of gcc-compiled
C dependencies, whose GCC LTO objects rustc's clang/mold link cannot use.
