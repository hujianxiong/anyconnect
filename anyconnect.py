#!/usr/bin/env python3
"""anyconnect — drive the Cisco Secure Client `vpn` CLI non-interactively.

Reads a profile from an INI config and auto-answers the interactive prompts
(group / username / password / one-time passcode / certificate trust) so a VPN
connection becomes a single command, e.g.:

    anyconnect bdf

Zero third-party dependencies: only the Python 3 standard library.
"""

import argparse
import base64
import configparser
import hashlib
import hmac
import os
import pty
import re
import select
import shutil
import struct
import sys
import time

# --- Cisco Secure Client / AnyConnect binary discovery -----------------------
VPN_CANDIDATES = (
    "/opt/cisco/secureclient/bin/vpn",
    "/opt/cisco/anyconnect/bin/vpn",
)

# The user's config lives in their home directory.
DEFAULT_CONFIG = os.path.expanduser("~/.anyconnectconfig.ini")
CONFIG_CANDIDATES = (
    os.environ.get("ANYCONNECT_CONFIG"),
    DEFAULT_CONFIG,
    os.path.join(os.getcwd(), "config.ini"),
)

# Template shipped by the installer (pkg) or sitting next to the script (repo).
EXAMPLE_CANDIDATES = (
    "/usr/local/share/anyconnect/config.example.ini",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),
                 "config.example.ini"),
)

CONNECT_TIMEOUT = 90  # seconds to reach a connected/failed terminal state


# --- helpers -----------------------------------------------------------------
def find_vpn():
    for path in VPN_CANDIDATES:
        if os.path.exists(path) and os.access(path, os.X_OK):
            return path
    die("Cisco Secure Client `vpn` not found. Looked in:\n  "
        + "\n  ".join(VPN_CANDIDATES))


def seed_config(dest=DEFAULT_CONFIG):
    """Create `dest` from the bundled example template. Returns path or None."""
    for example in EXAMPLE_CANDIDATES:
        if example and os.path.exists(example):
            shutil.copyfile(example, dest)
            os.chmod(dest, 0o600)
            return dest
    return None


def find_config(create=True):
    for path in CONFIG_CANDIDATES:
        if path and os.path.exists(path):
            return path
    if create and seed_config():
        info("created a starter config at %s" % DEFAULT_CONFIG)
        info("edit it with your real passwords/secrets, then re-run.")
        sys.exit(0)
    die("no config found. Create %s (see config.example.ini)." % DEFAULT_CONFIG)


def die(msg, code=1):
    sys.stderr.write("[anyconnect] error: " + msg + "\n")
    sys.exit(code)


def info(msg):
    sys.stderr.write("[anyconnect] " + msg + "\n")
    sys.stderr.flush()


def totp(secret, period=30, digits=6, algo=hashlib.sha1):
    """RFC 6238 TOTP from a base32 secret. Tolerates spaces/lowercase/no pad."""
    secret = re.sub(r"\s+", "", secret).upper()
    secret += "=" * (-len(secret) % 8)
    key = base64.b32decode(secret)
    counter = int(time.time() // period)
    digest = hmac.new(key, struct.pack(">Q", counter), algo).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def as_bool(value, default=False):
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


# --- config ------------------------------------------------------------------
def load_config(path):
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    try:
        with open(path, "r") as fh:
            parser.read_file(fh)
    except configparser.DuplicateSectionError as exc:
        die("duplicate profile [%s] in %s — rename one (e.g. add a suffix); "
            "INI section names must be unique." % (exc.section, path))
    except configparser.Error as exc:
        die("could not parse %s: %s" % (path, exc))
    return parser


def get_profile(parser, name):
    if name not in parser:
        die("no profile [%s]. Available: %s"
            % (name, ", ".join(parser.sections()) or "(none)"))
    sec = parser[name]
    profile = {
        "name": name,
        "url": (sec.get("url") or "").strip(),
        "group": (sec.get("group") or "").strip(),
        "username": (sec.get("username") or "").strip(),
        "password": sec.get("password") or "",
        "secret": (sec.get("secret") or "").strip(),
        "tls_trusted": as_bool(sec.get("tls"), default=False),
        "secondpassword": as_bool(sec.get("secondpassword")),
    }
    if not profile["url"]:
        die("profile [%s] has no url" % name)
    if not profile["username"]:
        die("profile [%s] has no username" % name)
    return profile


def warn_if_world_readable(path):
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        return
    if mode & 0o077:
        info("warning: %s is %o (contains plaintext passwords). "
             "Run: chmod 600 %s" % (path, mode, path))


# --- prompt-matching connection driver ---------------------------------------
def scrub(text, secrets):
    for s in secrets:
        if s:
            text = text.replace(s, "********")
    return text


CERT_RE = re.compile(
    r"(untrusted|certificate (is )?(from an )?untrusted|connect anyway|"
    r"trust this (vpn )?server|security (warning|risk)|self[- ]signed)", re.I)
OTP_RE = re.compile(
    r"(second(ary)? password|\banswer\b|challenge|passcode|one[- ]?time|"
    r"\botp\b|token|verification code|security code)", re.I)


def _last_line(buf):
    """The pending prompt has no trailing newline, so it's the final segment."""
    return buf.rsplit("\n", 1)[-1]


def _prompt_ready(line):
    """True if `line` looks like the client is waiting for input on it."""
    s = line.rstrip()
    if not s:
        return False
    low = s.lower()
    return (s.endswith(":") or s.endswith("?") or s.endswith(">")
            or "[y/n]" in low                       # Connect Anyway? [y/n]
            or bool(re.search(r"\[[^\]]*\]\s*$", s)))  # Username: [default]


def _group_answer(buf, profile):
    """Pick the right reply to a Group: prompt.

    Cisco servers either accept the group *name* or present a numbered menu
    that expects the *index*. If the configured group appears in such a menu we
    send its index; otherwise the name; otherwise '' to accept the default.
    """
    g = profile["group"]
    if not g:
        return ""
    menu = re.search(r"(\d+)\s*[).]\s*" + re.escape(g) + r"\b", buf)
    return menu.group(1) if menu else g


def decide(buf, profile, state):
    """Return (line, label) to send in reply to the trailing prompt, or None.

    Driven by *what the server asks*, not a fixed order: certificate / group /
    OTP are matched before the generic username/password so the specific prompt
    wins. Matches only on the last line, and tolerates `[default]` suffixes so
    `Username: [user]` / `Group: [grp]` still match. May set state['fatal'].
    """
    line = _last_line(buf)
    if not _prompt_ready(line):
        return None
    low = line.lower()

    # 1. Untrusted server certificate.
    if CERT_RE.search(buf):
        if profile["tls_trusted"]:
            return ("y", "accept certificate (tls=true)")
        state["fatal"] = ("server certificate is untrusted and tls=false; "
                          "declined. Set tls=true to trust it.")
        return ("n", "decline untrusted certificate")

    # 2. Tunnel group (numbered menu -> index, else name, else default).
    if re.search(r"\bgroup\b", low) and not state.get("group_sent"):
        state["group_sent"] = True
        ans = _group_answer(buf, profile)
        return (ans, "group=%s" % (ans or "default"))

    # 3. One-time passcode / second password / challenge.
    if OTP_RE.search(low):
        if profile["secret"]:
            return (totp(profile["secret"]), "one-time passcode")
        return ("", "otp (none configured)")

    # 4. Username.
    if re.search(r"\buser(name)?\b", low) and not state.get("user_sent"):
        state["user_sent"] = True
        return (profile["username"], "username")

    # 5. Password (1st = login password; a later one = OTP fallback).
    if "password" in low:
        state["pw_count"] = state.get("pw_count", 0) + 1
        if state["pw_count"] == 1:
            return (profile["password"], "password")
        if profile["secret"]:
            return (totp(profile["secret"]),
                    "one-time passcode (2nd password prompt)")
        state["fatal"] = ("a second password was requested but no secret is "
                          "configured (login likely failed)")
        return ("", "no second password available")

    # 6. Generic yes/no continue.
    if "[y/n]" in low or low.rstrip().endswith("?"):
        return ("y", "accept prompt")

    return None


SUCCESS_RE = re.compile(r"(state:\s*connected|>>\s*notice:\s*connected|"
                        r"connected to |vpn connection established|"
                        r"已连接|connection established)", re.I)
FAILURE_RE = re.compile(r"(login (failed|denied)|authentication failed|"
                        r"connection attempt has failed|access denied|"
                        r"the vpn connection failed|invalid|incorrect)", re.I)


def connect(vpn, profile, verbose):
    secrets = [profile["password"], profile["secret"]]
    info("connecting profile [%s] -> %s" % (profile["name"], profile["url"]))

    pid, fd = pty.fork()
    if pid == 0:  # child: become the vpn client
        try:
            os.execv(vpn, [vpn, "connect", profile["url"]])
        except Exception as exc:  # noqa: BLE001
            sys.stderr.write("exec failed: %s\n" % exc)
            os._exit(127)

    state = {}
    buf = ""
    deadline = time.time() + CONNECT_TIMEOUT
    result = None
    try:
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.4)
            if ready:
                try:
                    data = os.read(fd, 4096)
                except OSError:
                    break  # child exited / EOF
                if not data:
                    break
                text = data.decode("utf-8", "replace")
                if verbose:
                    sys.stdout.write(scrub(text, secrets))
                    sys.stdout.flush()
                buf += text
                if SUCCESS_RE.search(buf):
                    result = "connected"
                    break
                if FAILURE_RE.search(buf):
                    result = "failed"
                    break
                continue

            # Idle: the client is probably waiting at a stable prompt.
            decided = decide(buf, profile, state)
            if decided is not None:
                line, label = decided
                info("-> %s" % label)
                os.write(fd, (line + "\n").encode())
                buf = ""
                if state.get("fatal"):
                    result = "fatal"
                    break
        else:
            result = "timeout"
    finally:
        _reap(pid, fd)

    if result == "connected":
        info("connected.")
        return 0
    if result == "fatal":
        die(state["fatal"], 2)
    if result == "failed":
        die("connection failed (check credentials / OTP / server).", 2)
    if result == "timeout":
        die("timed out after %ds. Re-run with -v to see the prompts."
            % CONNECT_TIMEOUT, 3)
    # Child exited without an explicit marker — confirm via `vpn state`.
    info("session ended; verifying state…")
    return 0 if _is_connected(vpn) else _state_failed(vpn)


def _reap(pid, fd):
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass


def _run(vpn, *args):
    """Run a non-interactive vpn subcommand, return (rc, combined_output)."""
    import subprocess
    proc = subprocess.run([vpn, *args], capture_output=True, text=True)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _is_connected(vpn):
    _, out = _run(vpn, "state")
    return bool(re.search(r"state:\s*connected", out, re.I))


def _state_failed(vpn):
    die("not connected after session ended (run `anyconnect status`).", 2)


# --- subcommands -------------------------------------------------------------
def cmd_connect(args):
    vpn = find_vpn()
    cfg_path = find_config()
    warn_if_world_readable(cfg_path)
    profile = get_profile(load_config(cfg_path), args.profile)
    return connect(vpn, profile, args.verbose)


def cmd_disconnect(args):
    vpn = find_vpn()
    rc, out = _run(vpn, "disconnect")
    sys.stdout.write(out)
    return rc


def cmd_status(args):
    vpn = find_vpn()
    rc, out = _run(vpn, "state")
    sys.stdout.write(out)
    return rc


def cmd_list(args):
    parser = load_config(find_config())
    for name in parser.sections():
        url = (parser[name].get("url") or "").strip()
        otp = "otp" if (parser[name].get("secret") or "").strip() else "   "
        sys.stdout.write("%-14s %s  %s\n" % (name, otp, url))
    return 0


def cmd_otp(args):
    profile = get_profile(load_config(find_config()), args.profile)
    if not profile["secret"]:
        die("profile [%s] has no secret" % args.profile)
    sys.stdout.write(totp(profile["secret"]) + "\n")
    return 0


def cmd_init(args):
    if os.path.exists(DEFAULT_CONFIG):
        info("config already exists at %s (not overwriting)." % DEFAULT_CONFIG)
        return 0
    if seed_config():
        info("created %s — edit it with your real passwords/secrets."
             % DEFAULT_CONFIG)
        return 0
    die("no example template found to create the config from.")


def build_parser():
    p = argparse.ArgumentParser(
        prog="anyconnect",
        description="Auto-connect Cisco Secure Client VPN from a profile.")
    sub = p.add_subparsers(dest="cmd")

    c = sub.add_parser("connect", help="connect a profile")
    c.add_argument("profile")
    c.add_argument("-v", "--verbose", action="store_true",
                   help="echo the (password-masked) vpn dialogue")
    c.set_defaults(func=cmd_connect)

    for name in ("disconnect", "down"):
        d = sub.add_parser(name, help="disconnect the active VPN")
        d.set_defaults(func=cmd_disconnect)

    for name in ("status", "state"):
        s = sub.add_parser(name, help="show VPN state")
        s.set_defaults(func=cmd_status)

    l = sub.add_parser("list", help="list profiles")
    l.set_defaults(func=cmd_list)

    o = sub.add_parser("otp", help="print the current one-time passcode")
    o.add_argument("profile")
    o.set_defaults(func=cmd_otp)

    i = sub.add_parser("init", help="create the config file from the template")
    i.set_defaults(func=cmd_init)
    return p


def main(argv):
    parser = build_parser()
    # Bare `anyconnect <profile>` is shorthand for `anyconnect connect <profile>`.
    known = {"connect", "disconnect", "down", "status", "state", "list",
             "otp", "init", "-h", "--help"}
    if argv and argv[0] not in known:
        argv = ["connect"] + argv
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
