# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A macOS CLI (Go) that wraps Cisco Secure Client's `vpn` binary so connecting to
a VPN is a single command (`anyconnect <profile>`). It auto-answers the client's
interactive prompts from a profile in `~/.anyconnectconfig.ini`. The compiled
binary is **self-contained — zero runtime dependencies** (no Python, no external
Go modules: `go.mod` has no `require`s, and the pty is hand-rolled in stdlib).

## Commands

```bash
go test ./...                 # offline tests (no VPN needed): TOTP vector + decide() scenarios
go vet ./...
go build -o anyconnect .      # local binary
./build-pkg.sh 1.0.0          # universal arm64+x86_64 binary -> anyconnect-1.0.0.pkg

# Run against a throwaway config without touching ~/.anyconnectconfig.ini:
ANYCONNECT_CONFIG=/path/to/config.ini ./anyconnect list
```

Anything that calls `connect`/`disconnect`/`status` needs the real Cisco client
at `/opt/cisco/secureclient/bin/vpn` and cannot be exercised in CI/sandbox —
only `list`/`otp`/`init` and `go test` run without it.

## Architecture

Three Go files in `package main`:

- **`main.go`** — config discovery/seeding, INI parsing, TOTP, the `decide()`
  state machine, the connection driver, and subcommand dispatch.
- **`pty_darwin.go`** — a minimal pseudo-terminal (`/dev/ptmx` + the darwin
  `TIOCPTYGNAME/GRANT/UNLK` ioctls) using only `syscall`/`unsafe`. This exists
  because the Cisco client reads credentials straight from the controlling tty;
  a plain stdin pipe does not work. It's what `creack/pty` does internally,
  vendored so there are no module dependencies. Build-tagged `//go:build darwin`.
- **`decide_test.go`** — table-driven tests for the state machine.

The non-obvious core is the **prompt-matching driver**, not the CLI plumbing:

- `connect()` (`main.go`) uses `startPTY()` to run `vpn connect <url>`, reads the
  master end in a goroutine, and **when the stream goes idle** (~400ms with no
  new bytes) treats the buffer as a stable prompt and calls `decide()`.
- `decide(buf, profile, st)` regex-matches the **last line** and returns the next
  line to send. Order is deliberate — certificate / group / OTP are matched
  *before* the generic username/password so a specific prompt wins. It is driven
  by *what the server prompts*, not a fixed sequence, because servers differ
  (some have a group, some a second password, some an untrusted cert). `pstate`
  carries one-shot guards (`pwCount`, `userSent`, `groupSent`) and `fatal`.
- Two cases the prompt-matching specifically handles (regressions to watch):
  numbered group menus (`groupAnswer` maps the configured group name → menu
  index), and `[default]`-suffixed prompts like `Username: [alice]` (matching is
  on the last line, tolerant of a trailing `[...]`, not anchored to `:` at EOL).
- OTP placement depends on `secondpassword`: when false (default), the server
  validates **password+OTP in one field** so `decide()` sends `password+totp()`
  at the first password prompt (real ocserv "wrong otp pin" servers like
  connect.matrx.team); when true, password goes to the first prompt and the OTP
  to a later/worded one. `st.otpSent` guards against ever sending the OTP twice —
  a re-prompt after the OTP is treated as rejection (`fatal`), not a resend.
- Terminal state: `successRE` / `failureRE` matches, the `connectTimeout`, or a
  follow-up `vpn state` check via `isConnected()` if the child exits unmarked.

Profile semantics (`getProfile`): `secret` is a TOTP base32 seed → `totp()`
(RFC 6238); it's validated at load time so `decide()` can assume it decodes.
`tls=false` means a self-signed/untrusted cert is **expected and auto-accepted**
(decide returns `y`); `tls=true` means the cert should be valid, so an untrusted
prompt is anomalous and is **declined** (`n` + `fatal`).

## Conventions / gotchas

- INI parsing is hand-rolled (`parseINI`): values are kept verbatim after `=`
  (passwords contain `%`, `|`, `}`), and duplicate section names are a hard
  error — the source data had two `[matrx-bj]` blocks, split into
  `matrx-bj` / `matrx-bj2` in `config.example.ini`.
- Config lives at `~/.anyconnectconfig.ini`. Discovery order:
  `$ANYCONNECT_CONFIG` → that path → `./config.ini`. If none exists, first run
  seeds it from the bundled `config.example.ini` (chmod 600) and exits telling
  the user to edit it.
- Bare `anyconnect <profile>` is rewritten to `connect <profile>` in `main()`.
- Diagnostics go to stderr (`info`/`die`); only payload (state output, OTP codes,
  the `-v` dialogue) goes to stdout. `-v` output is scrubbed via `scrub()`.
- `nowFunc` is the injection point for deterministic TOTP in tests.
- Native binaries must be codesigned + notarized for distribution to other Macs
  (`build-pkg.sh` env vars `SIGN_APP` / `SIGN_INSTALLER` / `NOTARY_PROFILE`);
  unsigned is fine locally.

## When changing prompt handling

The regexes in `decide()`, `successRE`, `failureRE` are best-effort matches
against Cisco's wording, which varies by client version and server. If a profile
mis-connects, reproduce with `anyconnect connect <profile> -v` to see the exact
prompts, add a case to `decide_test.go`, then adjust the patterns — do not assume
a fixed prompt order.

## Generated artifacts (git-ignored)

`build/` and `anyconnect-*.pkg` are produced by `build-pkg.sh`; `build/` is wiped
and recreated on each run. `~/.anyconnectconfig.ini` is the user's seeded config.
None are tracked (see `.gitignore`).
