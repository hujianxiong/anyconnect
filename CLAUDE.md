# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A macOS + Windows CLI (Go) that wraps Cisco Secure Client's CLI (`vpn` /
`vpncli.exe`) so connecting to
a VPN is a single command (`anyconnect <profile>`). It auto-answers the client's
interactive prompts from a profile in `~/.anyconnectconfig.ini`. The compiled
binary is **self-contained — zero runtime dependencies** (no Python, no external
Go modules: `go.mod` has no `require`s, and the pty / ConPTY are hand-rolled in
stdlib).

## Commands

```bash
go test ./...                 # offline: TOTP, decide(), client/process parsers,
                              # preflight branches, and connect() end-to-end
                              # against the Go fake client in testdata/fakevpn
                              # (built by fake_test.go); runs on macOS and Windows
GOOS=windows go vet ./...     # vet must stay clean for darwin, windows and linux
go build -o anyconnect .      # local binary
./build-pkg.sh 1.0.0          # universal arm64+x86_64 binary -> anyconnect-1.0.0.pkg
git tag v1.2.0 && git push origin v1.2.0
                              # .github/workflows/release.yml builds per-arch
                              # tarballs + checksums.txt into a GitHub Release;
                              # install.sh (curl | sh) installs from it into
                              # ~/.local/bin — no admin rights, for MDM Macs

# Run against a throwaway config without touching ~/.anyconnectconfig.ini:
ANYCONNECT_CONFIG=/path/to/config.ini ./anyconnect list
```

`disconnect`/`status` and a real connection need the Cisco client at
`/opt/cisco/secureclient/bin/vpn` (4.x installs to `/opt/cisco/anyconnect/bin/vpn`),
or on Windows `vpncli.exe` under `Program Files (x86)\Cisco\<product>\`
(`vpnCandidates` in `proc_windows.go`).
Everything else — `list`, `otp`, `init`, and the whole test suite including
`connect()` — runs without it.

## Architecture

Files in `package main`:

- **`main.go`** — config discovery/seeding, INI parsing, profile validation,
  TOTP, the `decide()` state machine, the connection driver, and subcommand
  dispatch.
- **`client.go`** — reading what the client reports about the current tunnel:
  `parseClientState` (pure, version-tolerant), `queryState`, `compareHost`,
  `waitDisconnected`. `compareHost` returns a three-way `hostVerdict`
  (`hostMatch` / `hostMismatch` / `hostUnknown`) — never a bool. A hostname is
  never compared against a bare address (that would need DNS), so
  "client reported only `Server Address:` while the profile names a hostname" is
  `hostUnknown`, not a mismatch: `connect` accepts it with an
  "could not be confirmed" warning and `preflight` disconnects conservatively
  without claiming it is on a different server.
- **`process.go`** — finding and ending the GUI front end: `parseGUIProcs`
  (pure), `guiProcesses`, `killProc`.
- **`preflight.go`** — the `env` injection struct and `preflight()`, which
  brings the client into a state where connecting can succeed.
- **`confirm.go`** — yes/no prompt read from `/dev/tty`.
- **`pty.go`** — the `child` interface (`Wait`/`Kill`) that `startPTY` returns
  on every platform, and `cmdChild` adapting `*exec.Cmd`.
- **`pty_windows.go`** — ConPTY (`CreatePseudoConsole` + `CreateProcessW` with
  `STARTUPINFOEX`) via `syscall`/`unsafe`. Gotchas: the output pipe never hits
  EOF on child exit, so a watcher closes the pseudo console after the process
  ends; `STARTF_USESTDHANDLES` (null handles) stops the child inheriting our
  redirected stdio; replies end in `\r` (`enterKey`), not `\n`.
- **`ansi.go`** — `termStripper`: streaming removal of VT sequences from
  ConPTY output (CUP to column 1 → newline, cursor-forward → spaces, rest
  dropped; a split trailing sequence is held back). A no-op on macOS.
- **`proc_unix.go` / `proc_windows.go`** — per-OS touch points:
  `vpnCandidates`, `enterKey`, `checkConfigPerms`, `isExecutable`,
  `guiProcesses`, `killProc`, `openConsole` (for `confirm`).
- **`pty_darwin.go`** — a minimal pseudo-terminal (`/dev/ptmx` + the darwin
  `TIOCPTYGNAME/GRANT/UNLK` ioctls) using only `syscall`/`unsafe`. This exists
  because the Cisco client reads credentials straight from the controlling tty;
  a plain stdin pipe does not work. It's what `creack/pty` does internally,
  vendored so there are no module dependencies. Build-tagged `//go:build darwin`.
- **`pty_other.go`** — `//go:build !darwin && !windows` stub, so `go vet ./...` and
  `go build ./...` work on any platform.
- Tests: `decide_test.go`, `client_test.go`, `process_test.go`,
  `preflight_test.go`, `profile_test.go`, `connect_test.go`, plus
  `scrub_test.go`, `ansi_test.go`, `fake_test.go` (builds `testdata/fakevpn`,
  a Go fake of the Cisco CLI, once per run).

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
- Terminal state: a `guiConflictRE` / `successRE` / `failureRE` match, the
  `defaultConnectTimeout` (or the profile's `timeout`), or the read loop ending
  with no marker (child exited unmarked) all fall through to the post-connect
  verification below — none of them return early as "success" on their own.

Before the pty is spawned, `preflight()` (`preflight.go`) reconciles the
client's current state with the request: already on the target → report and
skip; on another server, or on a server the client will not name → disconnect
and wait; GUI front end running → offer to close it (`-y` to skip the ask).
All of its side effects go through the `env` struct so every branch is tested
offline in `preflight_test.go`.

**A `successRE` match is not success.** The `vpn` CLI prints its *existing*
state in its startup banner, so matching `state: Connected` used to report
success for a run that never authenticated. `connect()` now treats a marker as
a claim and decides the outcome by comparing `queryState()`'s host against the
profile url. All loop exits go through `waitOrKill`, so a child still sitting
at a prompt can no longer make `cmd.Wait()` block forever.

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
  `$ANYCONNECT_CONFIG` → that path → `./config.ini` (`~` is `%USERPROFILE%` on Windows). If none exists, first run
  seeds it from the bundled `config.example.ini` (chmod 600) and exits 1 telling
  the user to edit it.
- Bare `anyconnect <profile>` is rewritten to `connect <profile>` in `main()`.
- Diagnostics go to stderr (`info`/`die`); only payload (state output, OTP codes,
  the `-v` dialogue) goes to stdout. `-v` output goes through `streamScrubber`,
  which holds back any tail that could still grow into a secret — scrubbing
  chunk by chunk leaked a secret the pty delivered split across two reads.
- `nowFunc` is the injection point for deterministic TOTP in tests.
- The `.pkg` must be codesigned + notarized for distribution to other Macs
  (`build-pkg.sh` env vars `SIGN_APP` / `SIGN_INSTALLER` / `NOTARY_PROFILE`).
  The curl install path does not need that: curl sets no quarantine flag, so
  Gatekeeper does not assess the binary, and the Go linker's ad-hoc signature
  satisfies Apple silicon. An MDM allow-list policy (e.g. Santa) can still
  block it — that needs a Developer ID signature, not an installer change.
- `tls` is **required** in every profile: `parseBool` rejects unrecognised
  values and `newProfile` rejects a missing `tls`, because the old silent
  default meant "accept any certificate".
- Exit codes are contractual: `0` ok, `1` config/usage, `2` auth or
  verification, `3` timeout, `4` GUI conflict. `2`/`3`/`4` belong to `connect`
  only: `cmdSimple` (`disconnect`, `status`) deliberately does **not** forward
  the Cisco client's own exit code — it prints the client's output and maps any
  non-zero to `1`, so a client exiting `2` cannot read as "authentication
  failed".
- The version is injected with `-ldflags "-X main.version=..."`; an
  uninjected build reports `dev`.
- Never terminate `vpnagentd` or the `acsockext` system extension.
  `isGUIProcess` matches two things: anything under `/Applications/Cisco/` that
  is not in `guiExclude`, and the basename `vpnui` **when it is under
  `/opt/cisco/` or `/Applications/Cisco/`** (the real path is
  `/opt/cisco/secureclient/bin/vpnui`; the directory constraint is what stops a
  user's own `~/bin/vpnui` from being signalled). `acsockext`
  (`/Library/SystemExtensions/…`) is outside both prefixes; `vpnagentd` is under
  `/opt/cisco/` but its basename is not `vpnui`, so it can never be selected.
  Keep both guards — the daemon exclusion is structural, not a name list.
  On Windows, `isWinGUIProcess` requires the basename `csc_ui.exe`/`vpnui.exe`
  **and** a `<drive>:\Program Files…\…\Cisco\` path; the agent service
  (`vpnagent.exe`/`csc_vpnagent.exe`) has neither name. `guiProcesses` gets
  paths from PowerShell by absolute path (tasklist has no paths). `killProc`
  terminates directly — closing the GUI window only hides it in the tray.
- `guiProcesses` runs `/bin/ps` by absolute path: resolving it via `PATH` would
  let a missing or shadowed `ps` silently degrade the check to "no GUI found".
- `killGUI` returns true only when **every** GUI process was ended. A partial
  success is a failure — one survivor still holds the client API.
- All tests run offline: `go test ./...` needs no VPN and no Cisco client.
  `connect()` is exercised end-to-end against the `testdata/fakevpn` Go fake, which
  `startPTY` runs in place of the real binary.

## When changing prompt handling

The regexes in `decide()`, `successRE`, `failureRE` are best-effort matches
against Cisco's wording, which varies by client version and server. If a profile
mis-connects, reproduce with `anyconnect connect <profile> -v` to see the exact
prompts, add a case to `decide_test.go`, then adjust the patterns — do not assume
a fixed prompt order.

## Generated artifacts (git-ignored)

`build/` and `anyconnect-*.pkg` are produced by `build-pkg.sh` (`dist/` by the
release workflow); `build/` is wiped
and recreated on each run. `~/.anyconnectconfig.ini` is the user's seeded config.
None are tracked (see `.gitignore`).
