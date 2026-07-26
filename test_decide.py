#!/usr/bin/env python3
"""Offline tests for the prompt-matching state machine (no VPN needed).

Each scenario is a list of (server_prompt, expected_reply) steps. We feed each
prompt to decide() exactly as the connect loop would (one stable prompt at a
time, resetting the buffer after we answer), and assert the reply.
"""
import sys
import anyconnect

OTP = "654321"
anyconnect.totp = lambda secret, **kw: OTP  # deterministic OTP for testing


def prof(**over):
    base = dict(name="x", url="h", group="", username="alice",
                password="pw", secret="", tls_trusted=False,
                secondpassword=False)
    base.update(over)
    return base


def run(name, profile, steps):
    state = {}
    for prompt, expected in steps:
        out = anyconnect.decide(prompt, profile, state)
        got = None if out is None else out[0]
        if got != expected:
            print("FAIL [%s]\n  prompt=%r\n  expected=%r got=%r"
                  % (name, prompt, expected, got))
            return False
    print("ok   [%s]" % name)
    return True


SCENARIOS = [
    # 1. Plain username + password, no group, no OTP.
    ("basic", prof(), [
        ("Username: ", "alice"),
        ("Password: ", "pw"),
    ]),
    # 2. Bracketed defaults must still match.
    ("bracketed-defaults", prof(), [
        ("Username: [alice]", "alice"),
        ("Password: ", "pw"),
    ]),
    # 3. Group given as a NAME the server accepts directly.
    ("group-name", prof(group="push"), [
        ("Group: ", "push"),
        ("Username: ", "alice"),
        ("Password: ", "pw"),
    ]),
    # 4. Group as a NUMBERED MENU -> must answer with the index, not the name.
    ("group-numbered-menu", prof(group="push"), [
        ("0) eng\n1) push\n2) ops\nGroup: ", "1"),
        ("Username: [alice]", "alice"),
        ("Password: ", "pw"),
    ]),
    # 5. Group prompt but no group configured -> accept default (empty line).
    ("group-default", prof(), [
        ("Group: [eng]", ""),
        ("Username: ", "alice"),
        ("Password: ", "pw"),
    ]),
    # 6. Password and OTP entered SEPARATELY via a "Second Password" prompt.
    ("second-password-otp", prof(secret="SEED", secondpassword=True), [
        ("Username: ", "alice"),
        ("Password: ", "pw"),
        ("Second Password: ", OTP),
    ]),
    # 7. OTP via a differently-worded challenge prompt.
    ("challenge-otp", prof(secret="SEED"), [
        ("Username: ", "alice"),
        ("Password: ", "pw"),
        ("Answer: ", OTP),
    ]),
    # 8. Full combo: numbered group + creds + separate OTP.
    ("group+creds+otp", prof(group="push", secret="SEED"), [
        ("0) push\n1) eng\nGroup: ", "0"),
        ("Username: [alice]", "alice"),
        ("Password: ", "pw"),
        ("Second Password: ", OTP),
    ]),
    # 9. Untrusted cert with tls=true -> auto-accept.
    ("cert-trusted", prof(tls_trusted=True), [
        ("WARNING: Untrusted VPN Server Certificate!\nConnect Anyway? [y/n]: ",
         "y"),
        ("Username: ", "alice"),
    ]),
    # 10. A 2nd "Password:" prompt with no secret -> nothing to send (fatal).
    ("second-password-no-secret", prof(), [
        ("Username: ", "alice"),
        ("Password: ", "pw"),
        ("Password: ", ""),  # decide also sets state['fatal']
    ]),
]


def cert_untrusted_is_fatal():
    state = {}
    out = anyconnect.decide("Untrusted server!\nConnect Anyway? [y/n]: ",
                            prof(tls_trusted=False), state)
    ok = out == ("n", "decline untrusted certificate") and "fatal" in state
    print(("ok  " if ok else "FAIL") + " [cert-untrusted-fatal]")
    return ok


def main():
    passed = all(run(n, p, s) for n, p, s in SCENARIOS)
    passed &= cert_untrusted_is_fatal()
    print("\n%s" % ("ALL PASSED" if passed else "FAILURES ABOVE"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
