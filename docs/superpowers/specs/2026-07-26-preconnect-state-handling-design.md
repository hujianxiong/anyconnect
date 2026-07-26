# Pre-connect state handling, plus outstanding code-review fixes

Date: 2026-07-26
Status: approved

## Problem

Two user-reported defects in the `anyconnect` CLI, plus five findings from a
prior code review that are being fixed in the same pass.

### Defect 1 — the GUI client blocks the CLI

When Cisco's GUI client is running it holds an exclusive slot on the client API,
and `vpn connect` fails. The exact wording in AnyConnect 4.10 (extracted from
`libvpnapi.dylib`) is:

```
Connect not available. Another AnyConnect application is running
or this functionality was not requested by this application.
```

`anyconnect` currently has no idea this happened: it neither detects the running
GUI up front nor recognises the error, so the connect attempt runs to the 90s
timeout with no useful diagnosis.

Killing the GUI is safe: the tunnel is owned by `vpnagentd` (root), and the GUI
is only a front end. Ending the GUI does not drop an established tunnel.

### Defect 2 — switching profiles silently reports a false success

Connected to profile `a`, running `anyconnect b` immediately prints "connected"
while the machine is still on `a`. The user's workaround is `anyconnect
disconnect` followed by `anyconnect b`.

Root cause: the `vpn` CLI prints its **current state** in its startup banner:

```
  >> state: Connected
  >> registered with local VPN subsystem.
```

`successRE` (`main.go:249`) matches `state:\s*connected` against the accumulated
buffer, so it matches the pre-existing state banner and breaks out of the driver
loop declaring success — before any authentication has taken place. This is not
a race; it is a missing pre-connect state check combined with a success signal
that is not attributable to our own connect attempt.

### Outstanding review findings folded into this work

1. **Timeout path can hang forever.** On timeout `connect()` breaks the loop and
   calls `cmd.Wait()` (`main.go:469`) without killing the child. The `vpn`
   process is still sitting at a prompt, so `Wait()` blocks indefinitely and
   `die(3, "timed out…")` is never reached — the user sees a hung command. The
   deferred `master.Close()`, which would hang up the child's controlling tty and
   let it die, runs only *after* `Wait()` returns.
2. **Legacy Python implementation conflicts with the Go one.** `anyconnect.py`
   and `test_decide.py` are still present, and `install.sh` still symlinks the
   *Python* version to `/usr/local/bin/anyconnect` — the same path the `.pkg`
   installs the Go binary to. Worse, it seeds the config template to
   `~/.config/anyconnect/config.ini`, which the Go binary never reads (its
   discovery order is `$ANYCONNECT_CONFIG` → `~/.anyconnectconfig.ini` →
   `./config.ini`).
3. **`tls` fails open.** `asBool` returns `false` for any unrecognised value, and
   `tls=false` means "auto-accept an untrusted certificate". A typo such as
   `tls = ture`, or a missing `tls` key, silently degrades to "press y on any
   certificate warning".
4. **`-v` does not mask the live one-time passcode.** `scrub` is seeded with the
   password and the base32 seed. The seed is never echoed; the generated 6-digit
   code is, and it is not in the mask list.
5. Minor: no `--version` (the version passed to `build-pkg.sh` never reaches the
   binary); `go build`/`go vet` fail on non-darwin because only `pty_darwin.go`
   defines `startPTY`; no tests for `parseINI`/`groupAnswer`/`promptReady`/`scrub`;
   `.DS_Store` untracked-but-not-ignored and the tree was not a git repository;
   `connectTimeout` hardcoded at 90s.

## Version compatibility constraint

The design must not depend on the client version installed on the author's
machine. Known differences:

| | AnyConnect 4.x | Secure Client 5.x |
|---|---|---|
| binary | `/opt/cisco/anyconnect/bin/vpn` | `/opt/cisco/secureclient/bin/vpn` |
| GUI process | `Cisco AnyConnect Secure Mobility Client` | `Cisco Secure Client` |
| conflict wording | `Another AnyConnect application is running` | unknown; assume it differs |
| current-host line | `>> notice: Connected to <host>.` | unknown; assume it may differ |

Therefore: **structural signals and path patterns are the primary evidence;
message wording is only ever a fallback.** Where a signal cannot be read, the
code must represent that as an explicit "unknown" state and take the
conservative branch — never collapse "unknown" into either "match" or
"no match".

## Chosen approach

Pre-connect state check **plus** post-connect verification against the target
host (approach B of three considered).

The alternatives were: (A) only add the pre-connect check — smallest diff, but
leaves `successRE` matching the startup banner, so a wording change in 5.x
resurrects the false success; and (C) drop output-stream matching entirely and
determine the outcome purely by polling `vpn stats` — most version-tolerant, but
slower and it discards `failureRE`'s diagnostic value (credential rejection
becomes indistinguishable from a timeout).

B decouples *determination* from *wording*: one host-parsing helper serves both
the pre-connect check and the post-connect verification, and the final arbiter of
success is "the host we are actually connected to equals the host we asked for",
not any particular string the client printed. The cost is one extra subprocess
call per connect.

## Components

New capability is split into new files, with the boundary drawn between **pure
parsing functions** and **thin shells that touch the system** — the pure
functions are where all the version-compatibility risk lives, and only pure
functions can be tested offline.

### `client.go` (new) — client state query

```go
type clientState struct{ connected bool; host, serverAddr string }

func parseClientState(out string) clientState              // pure
func queryState(vpn string) clientState                    // shell: runs `vpn stats`
func sameHost(profileURL string, st clientState) bool       // pure
func waitDisconnected(vpn string, timeout time.Duration) bool
```

`parseClientState` reads three mutually redundant signals; any one may be
absent:

- `connected` ← `(?i)(connection )?state:\s*connected`, or `已连接`
- `host` ← `(?i)notice:\s*connected to\s+(\S+?)\.?$` (multiline)
- `serverAddr` ← `(?i)^\s*Server Address:\s*(\S+)`

`sameHost` normalises both sides before comparing: strip a `https://` scheme,
strip `:port`, strip a trailing `.`, lowercase. When the profile URL is an IP
address it falls back to comparing against `serverAddr`.

`connected == true` with both `host` and `serverAddr` empty is the **"connected
to an unknown server"** state and must be handled explicitly.

`waitDisconnected` polls `vpn state` (cheaper than `stats`) every 250ms.

### `process.go` (new) — GUI detection and termination

```go
type proc struct{ pid int; path string }

func parseGUIProcs(out string) []proc      // pure
func guiProcesses() ([]proc, error)        // shell: runs `ps -Ao pid,comm`
func killProc(pid int) error               // SIGTERM, poll up to 3s, then SIGKILL
```

Matching is **path-prefix inclusion plus an explicit exclusion list**, never the
GUI's name: a process matches when its path is under `/Applications/Cisco/` and
its basename is not in `{Socket Filter, Uninstall, Notification, Web Browser,
vpndownloader, acwebsecagent}`. A bare `vpnui` is matched separately.

This covers 4.x's `Cisco AnyConnect Secure Mobility Client` and 5.x's `Cisco
Secure Client`, and keeps covering them if the GUI is renamed again.

Critically, `vpnagentd` (`/opt/cisco/...`) and the `acsockext` system extension
(`/Library/SystemExtensions/...`) are **structurally outside the matched path**,
so they cannot be selected. The "never kill the daemon" guarantee comes from the
path rule, not from the exclusion list being exhaustive.

`killProc` uses `syscall.Kill` rather than `pkill`: no pattern matching means no
mis-targeting, and no new external command dependency. The GUI runs as the
logged-in user, so no privilege escalation is needed.

`ps -Ao pid,comm` on macOS reports full executable paths without truncation
(verified). Neither `client.go` nor `process.go` needs a build tag — `exec` and
`syscall.Kill` compile everywhere; only the pure parsers are exercised by tests
on non-darwin.

### `confirm.go` (new, small)

```go
func confirm(question string) bool
```

Reads from `/dev/tty`, not `os.Stdin` — stdin may be redirected, and a pty is
about to be handed to the child process. Defaults to no on empty input. When
there is no controlling terminal it returns false and prints a hint to use `-y`.

### `pty_other.go` (new)

`//go:build !darwin` stub whose `startPTY` returns "only supported on macOS", so
`go vet ./...` and `go build` succeed on any platform and CI can run the pure
tests on a Linux runner.

### `main.go` changes

Two structural changes only: a new `preflight` orchestration function, and
`connect()` no longer treats a `successRE` match as success.

## Data flow

### Pre-connect

Order is deliberate: **the state check runs before the GUI check**, so a machine
already connected to the target exits without ever touching the user's GUI.
`vpn state` and `vpn stats` are read-only queries and are not subject to the
exclusive slot — the client's error is specific to *Connect* — so querying state
first is safe even with the GUI running.

`preflight` itself never calls `die`; it returns `(skip, err)` and the caller
decides. `-y` / `--force` suppresses **every** confirmation prompt in this flow.

```
queryState(vpn)
├─ connected && sameHost(target)  → info "already connected to <host>"; skip=true → caller exits 0 (no pty spawned)
├─ connected && host != target    → info "connected to X, disconnecting to switch to Y"
├─ connected && host unknown      → info "connected to an unknown server, disconnecting"
└─ not connected                  → continue
       ↓ (middle two branches)
   vpn disconnect → waitDisconnected(10s)
   ├─ ok   → continue
   └─ fail → if a GUI process exists: prompt/kill it, retry disconnect once;
             still connected → return an error (the caller dies with exit 2)
       ↓
guiProcesses()
├─ none            → continue
├─ found && -y     → killProc each, one info line per kill
└─ found && no -y  → confirm "GUI client (<name>, pid N) is running and will
                     block the CLI. Kill it and continue? [y/N]"
                     ├─ yes → kill
                     └─ no  → info "continuing anyway", attempt the connect regardless
       ↓
spawn pty, run the existing prompt-matching state machine
```

Two deliberate choices:

- **Declining to kill the GUI still attempts the connect.** Whether 5.x really
  enforces mutual exclusion is unverified; if it allows coexistence we must not
  block. A genuine conflict is then caught by the fallback regex below with a
  clear message instead of a timeout.
- **Disconnect failure has a recovery path.** Whether `vpn disconnect` is also
  blocked while the GUI holds control is unverified on 5.x, so the design prompts
  to end the GUI and retries once rather than assuming disconnect always works.

### During connect

A deliberately loose fallback regex, not tied to any specific wording:

```go
guiConflictRE = `(?i)(connect not available|another .*application is running)`
```

This matches 4.10's actual string and any plausible 5.x `Another Secure Client
application…` variant.

Loop outcomes go from five to six, each with an unambiguous disposition:

| outcome | trigger | disposition |
|---|---|---|
| `conflict` | `guiConflictRE` matched | `die(4)` naming the GUI and suggesting `-y` |
| `failed` | `failureRE` matched | `die(2)` |
| `fatal` | `st.fatal` set by `decide` | `die(2)` with `st.fatal` |
| `timeout` | `connectTimeout` elapsed | `die(3)` |
| `claimed` | `successRE` matched | post-connect verification gate below |
| `unmarked` | child closed the pty with no marker | post-connect verification gate below |

**All six paths reap the child before `cmd.Wait()`** via
`waitOrKill(cmd, 3*time.Second)` — waits in a goroutine, kills on expiry. This
is the fix for finding 1; the timeout path can no longer hang. Killing the `vpn`
CLI process does not drop an established tunnel (the tunnel belongs to
`vpnagentd`), which is why a 3-second grace period followed by a kill is safe
even on the success path.

### Post-connect verification

A `successRE` match yields only `claimed`. Both `claimed` and `unmarked` pass
through the same gate:

| `queryState` result | outcome |
|---|---|
| connected && host == target | success, exit 0 |
| connected && host unknown | success, plus a warning that the host could not be confirmed |
| connected && host != target | `die(2)`: "connected to X, not the requested Y" |
| not connected | `die(2)`: "session ended but not connected" |

Accepting "host unknown" does not reintroduce the defect: pre-connect guaranteed
a Disconnected starting point, so a post-connect Connected state is necessarily
the result of this attempt.

### Exit codes

Existing meanings are preserved; one is added so scripts can distinguish the
conflict case.

- `0` — success, including the idempotent already-connected case
- `1` — config or usage error
- `2` — authentication or verification failure
- `3` — timeout
- `4` — GUI conflict (new)

### Masking the live passcode (finding 4)

`decide`'s return becomes a small struct so "is this reply sensitive" is
explicit information rather than a guess based on the label string:

```go
type reply struct{ line, label string; sensitive bool }
func decide(buf string, p *profile, st *pstate) (reply, bool)
```

`connect` appends `r.line` to the scrub list when `r.sensitive` is set — true for
the password, password+OTP, and OTP replies; false for username and group. The
`-v` transcript then masks the code generated for this session.

## Remaining fixes and where they land

| Finding | Fix | Location |
|---|---|---|
| 1 timeout hang | `waitOrKill(cmd, 3s)` on all paths | `connect` |
| 2 legacy Python | delete `anyconnect.py`, `test_decide.py`; rewrite `install.sh` to `go build` + install to `/usr/local/bin` + seed the **correct** `~/.anyconnectconfig.ini` | phase 4 |
| 3 `tls` fails open | `parseBool(s) (bool, error)` replaces `asBool`; missing or unparseable `tls` → die | `getProfile` |
| 4 `-v` passcode | `reply.sensitive` | `decide`/`connect` |
| 5a `--version` | `var version = "dev"` + `-ldflags -X main.version=$VERSION`; accepted as `--version` and `-V` (no `version` subcommand) | `main.go`, `build-pkg.sh` |
| 5b non-darwin build | `pty_other.go` stub | new file |
| 5c test gaps | see below | new test files |
| 5d repo hygiene | `git init` + initial commit; `.DS_Store` in `.gitignore` | phase 0 |
| 5e hardcoded timeout | optional profile field `timeout` (seconds, default 90; non-positive or unparseable → die) | `getProfile` |
| 5f `parseINI` TrimSpace | behaviour unchanged (CLAUDE.md documents it) but locked with a test; additionally warn on a non-empty, non-comment line with no `=`, to catch config typos | `parseINI` |

`parseBool` treats a *missing* key as an error for `tls` only. `secondpassword`
still defaults to false when absent — it selects a flow, not a security posture.
An *unparseable* value is an error for both, so `secondpassword = ture` is caught
too.

This is a breaking change for any profile that omits `tls`; the error message
names the key and the two accepted values so the fix is a one-line edit. It
affects `connect` and `otp` (both call `getProfile`); `list` is unaffected.

## Testing

### Making the orchestration testable

`preflight`'s branches are the most error-prone logic in this change and the part
most in need of regression cover, yet they are pure side effects. Following the
existing `nowFunc` injection convention, the side effects are collected into a
struct:

```go
type env struct {
    state      func() clientState
    disconnect func() error   // runs `vpn disconnect` then waitDisconnected
    guis       func() []proc
    kill       func(int) error
    confirm    func(string) bool
}

// skip == true means already connected to the target; the caller exits 0.
func preflight(p *profile, e env, force bool) (skip bool, err error)
```

Production passes real implementations, tests pass fakes, and every branch is
covered offline without a VPN.

### Test files

**`client_test.go`**
- `parseClientState`: the real 4.10 output captured from the author's machine; a
  synthetic 5.x-style output; a Disconnected output; connected-with-no-hostname;
  a Chinese-localised output.
- `sameHost`: `host` vs `host:443`; case differences; trailing `.`; `https://`
  prefix; profile-is-an-IP falling back to `serverAddr`; a definite mismatch.

**`process_test.go`**
- `parseGUIProcs` — **the safety-critical test**: assert that `vpnagentd`, the
  `/Library/SystemExtensions/…acsockext` extension, `Socket Filter`, `Uninstall`,
  `vpndownloader` and `Notification` are **all unmatched**; assert that 4.x's
  `Cisco AnyConnect Secure Mobility Client`, 5.x's `Cisco Secure Client` and a
  bare `vpnui` are matched. This test is the executable form of the "never kill
  the daemon" guarantee.
- `killProc` against a real spawned `sleep 60`, asserting the process is gone.
  Runs offline.

**`config_test.go`**
- `parseINI`: duplicate section is an error; values containing `%`, `|`, `}`
  survive verbatim; a line with no `=` warns; TrimSpace behaviour is locked.
- `getProfile`: missing `tls`, `tls = ture`, `timeout = abc`, `timeout = 0` each
  produce an error.

**`decide_test.go`** (modified)
- All existing cases migrated to the `reply` signature with unchanged semantics.
- New `sensitive` assertions: true for password / password+OTP / OTP replies,
  false for username / group.
- `guiConflictRE` matches the real 4.10 string and a synthetic 5.x variant.

**`preflight_test.go`** (new)
- The six branches above, driven by a fake `env`.

### Explicitly not covered offline

- `connect()` end to end against a real pty and a real server.
- Whether `vpn disconnect` is blocked while a 5.x GUI holds the API slot.

Both require the real client and a real server. They must be validated manually
with `anyconnect connect <profile> -v`. The design's recovery paths are written
so that either answer to the second question yields correct behaviour.

## Implementation phases

0. `git init` + initial commit + `.gitignore` update.
1. Pure functions and test scaffolding: `client.go`, `process.go`,
   `pty_other.go`, `config_test.go` — **no change to existing behaviour**.
2. Wire in `preflight`, post-connect verification, `waitOrKill`, and the `reply`
   struct — all behaviour changes land here.
3. Small fixes: `tls` required, `--version`, `timeout` field.
4. Cleanup and docs: delete the Python files, rewrite `install.sh`, update
   `README.md` / `CLAUDE.md` / `config.example.ini`, inject the version in
   `build-pkg.sh`.

At the end of phase 1 the tree must still build and all tests must pass, so that
a problem in phase 2 can be reverted cleanly.

## Documentation to update (phase 4)

- **`README.md`**: `-y` and `--version` in usage; profile-field table gains
  `timeout` and marks `tls` required; new sections describing the
  profile-switching and GUI-conflict behaviour; the exit-code table.
- **`CLAUDE.md`**: the file count goes from three to seven; the architecture
  section gains `preflight` and post-connect verification; conventions gain the
  mandatory `tls`, the exit codes, and version injection via `-ldflags`.
- **`config.example.ini`**: document the optional `timeout` field.
