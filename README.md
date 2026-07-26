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

Double-click **`anyconnect-<version>.pkg`** (built by `./build-pkg.sh`). It
installs:

- `/usr/local/bin/anyconnect` — the universal (arm64 + x86_64) binary
- `/usr/local/share/anyconnect/config.example.ini` — the config template

Then:

```bash
anyconnect init        # creates ~/.anyconnectconfig.ini (chmod 600) from the template
# edit ~/.anyconnectconfig.ini with your real passwords/secrets
anyconnect list
anyconnect <profile>
```

> The package is unsigned by default — fine for your own machines. To distribute
> to other Macs, sign + notarize (Gatekeeper blocks unsigned native binaries):
> see the env vars at the top of `build-pkg.sh`.

## Usage

```bash
anyconnect <profile>        # connect (shorthand for `connect <profile>`)
anyconnect connect <p> -v   # connect, echoing the password-masked dialogue
anyconnect disconnect       # drop the active VPN
anyconnect status           # show VPN state
anyconnect list             # list profiles (and which require an OTP)
anyconnect otp <profile>    # print the current 6-digit code (debugging)
anyconnect init             # create the config from the template
```

## Profile fields (`~/.anyconnectconfig.ini`)

| Field            | Meaning |
|------------------|---------|
| `url`            | `host` or `host:port` |
| `username`       | login user |
| `password`       | login password |
| `secret`         | TOTP base32 seed → 6-digit dynamic code; empty = no OTP |
| `tls`            | `false` = self-signed/untrusted cert → auto-accept the warning; `true` = cert is valid (no warning expected) |
| `group`          | tunnel group (only if the server asks) |
| `secondpassword` | `true` = OTP typed at a separate second prompt; default = OTP appended to the password in one field |

See `config.example.ini`. Section names must be unique.

## Build & test

```bash
go test ./...                 # offline tests: TOTP vector + prompt state machine
go build -o anyconnect .      # local binary
./build-pkg.sh 1.0.0          # universal binary + .pkg installer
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
