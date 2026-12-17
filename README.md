# anyconnect

One-command Cisco Secure Client (AnyConnect) VPN connector for macOS.

The official client ships a CLI at `/opt/cisco/secureclient/bin/vpn`, but every
connect makes you type the server, username, password and one-time passcode by
hand. `anyconnect` reads those from a profile and **auto-answers the prompts**,
so connecting becomes:

```
anyconnect bdf
```

Written in Go — the installed binary is **self-contained with zero runtime
dependencies** (no Python or anything else required).

## Install

No administrator rights needed (works on MDM-managed Macs) — installs into
`~/.local/bin` from the latest GitHub release:

```bash
curl -fsSL https://raw.githubusercontent.com/hujianxiong/anyconnect/main/install.sh | sh
```

It picks the arm64 or x86_64 build, verifies its SHA-256 against the release's
`checksums.txt`, and creates `~/.anyconnectconfig.ini` (chmod 600) if missing.
Options: `ANYCONNECT_VERSION=v1.2.0` pins a release, `ANYCONNECT_BIN_DIR=...`
changes the install directory. If `~/.local/bin` is not on your `PATH` the
script prints the line to add to your shell profile. Uninstall with
`rm ~/.local/bin/anyconnect`.

Then:

```bash
# edit ~/.anyconnectconfig.ini with your real passwords/secrets
anyconnect list
anyconnect <profile>
```

Alternatives: build from source with `go build -o anyconnect .`, or, with admin
rights, the `.pkg` from `./build-pkg.sh` (installs to `/usr/local/bin`; sign +
notarize via the env vars at the top of that script to distribute it).

### Publishing a release

Push a version tag; `.github/workflows/release.yml` runs the tests, builds
`anyconnect_darwin_{arm64,amd64}.tar.gz` plus `checksums.txt`, and attaches
them to a GitHub Release, which `install.sh` downloads from:

```bash
git tag v1.2.0 && git push origin v1.2.0
```

## Usage

```bash
anyconnect <profile>        # connect (shorthand for `connect <profile>`)
anyconnect connect <p> -v   # connect, echoing the password-masked dialogue
anyconnect connect <p> -y   # connect, closing a running GUI client without asking
anyconnect disconnect       # drop the active VPN
anyconnect status           # show VPN state
anyconnect list             # list profiles (and which require an OTP)
anyconnect otp <profile>    # print the current 6-digit code (debugging)
anyconnect init             # create the config from the template
anyconnect --version        # print the build version (also -V)
```

## Profile fields (`~/.anyconnectconfig.ini`)

| Field            | Meaning |
|------------------|---------|
| `url`            | `host` or `host:port` |
| `username`       | login user |
| `password`       | login password |
| `secret`         | TOTP base32 seed → 6-digit dynamic code; empty = no OTP |
| `tls`            | **required.** `false` = self-signed/untrusted cert → auto-accept the warning; `true` = cert is valid (no warning expected) |
| `group`          | tunnel group (only if the server asks) |
| `secondpassword` | `true` = OTP typed at a separate second prompt; default = OTP appended to the password in one field |
| `timeout`        | seconds to wait for the connection (optional, default 90) |

See `config.example.ini`. Section names must be unique.

## Switching profiles, and the GUI client

`anyconnect <profile>` checks what the client is already doing before it tries
to connect:

- **Already connected to that profile's server** — reports it and exits 0
  without touching the tunnel, so the command is safe to repeat in a script.
- **Connected to a different server** — disconnects, waits for the tunnel to
  drop, then connects to the requested one. No manual `disconnect` needed.
- **The Cisco GUI client is running** — it holds an exclusive slot on the
  client API, so the CLI cannot connect. `anyconnect` offers to close it and
  continue; `-y` skips the question. Closing the GUI does not drop an
  established tunnel, which belongs to the `vpnagentd` daemon. `vpnagentd` and
  the socket-filter system extension are never touched.

Success is decided by comparing the server actually connected to against the
one the profile names — not by matching the client's output, whose wording
differs between AnyConnect 4.x and Secure Client 5.x. If the installed client
does not report the server name, the connection is reported as successful with
a warning that it could not be confirmed.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | connected (including "already connected") |
| `1` | config or usage error |
| `2` | authentication failed, or the connection could not be verified |
| `3` | timed out |
| `4` | the GUI client is holding the client API |

Codes `2`, `3` and `4` are specific to `connect`. The other subcommands return
only `0` or `1`: `disconnect` and `status` forward the Cisco client's output for
diagnosis but map any non-zero client exit to `1`, so a client that exits `2`
never reads as "authentication failed".

## Build & test

```bash
go test ./...                 # offline: TOTP, decide(), client/process parsers,
                              # preflight branches, and connect() end-to-end
                              # against testdata/fakevpn.sh
go build -o anyconnect .      # local binary
./build-pkg.sh 1.0.0          # universal binary + .pkg installer (needs admin to install)
```

## How it works

`anyconnect connect` runs `vpn connect <url>` on a pseudo-terminal (the Cisco
client reads credentials from the tty, so a plain pipe won't do — the pty is
implemented in pure stdlib in `pty_darwin.go`). A prompt-matching state machine
(`decide()` in `main.go`) watches the output and replies to the group /
username / password / passcode / certificate prompts as they appear — robust to
servers that ask for different combinations, including numbered group menus and
separate second-password/OTP prompts. The TOTP code is computed in-process
(RFC 6238, stdlib `crypto/hmac` + `encoding/base32`).

## Security

The config holds plaintext credentials; keep it `chmod 600`. `anyconnect` warns
if the file is group/world-accessible and masks secrets in `-v` output.
