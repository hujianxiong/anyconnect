// Command anyconnect drives the Cisco Secure Client `vpn` CLI non-interactively:
// it reads a profile from an INI config and auto-answers the interactive prompts
// (group / username / password / one-time passcode / certificate trust) so that
// connecting to a VPN becomes a single command, e.g. `anyconnect bdf`.
//
// Pure Go standard library — the produced binary has zero runtime dependencies.
package main

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha1"
	_ "embed"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// exampleConfig is the template baked into the binary, so the config can always
// be generated regardless of where the binary runs from (no external file).
//
//go:embed config.example.ini
var exampleConfig string

// version is overwritten at build time via -ldflags "-X main.version=...".
var version = "dev"

var vpnCandidates = []string{
	"/opt/cisco/secureclient/bin/vpn",
	"/opt/cisco/anyconnect/bin/vpn",
}

// defaultConnectTimeout is used when a profile does not set `timeout`.
const defaultConnectTimeout = 90 * time.Second

// --- small output helpers ----------------------------------------------------

func info(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "[anyconnect] "+format+"\n", a...)
}

func die(code int, format string, a ...any) {
	fmt.Fprintf(os.Stderr, "[anyconnect] error: "+format+"\n", a...)
	os.Exit(code)
}

// exitErr carries an exit code out of the connect path so the code can be
// tested. Exit codes: 1 config/usage, 2 authentication or verification,
// 3 timeout, 4 GUI conflict.
type exitErr struct {
	code int
	msg  string
}

func (e *exitErr) Error() string { return e.msg }

func failf(code int, format string, a ...any) error {
	return &exitErr{code: code, msg: fmt.Sprintf(format, a...)}
}

// --- paths -------------------------------------------------------------------

func defaultConfig() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".anyconnectconfig.ini")
}

func configCandidates() []string {
	var c []string
	if env := os.Getenv("ANYCONNECT_CONFIG"); env != "" {
		c = append(c, env)
	}
	c = append(c, defaultConfig())
	if wd, err := os.Getwd(); err == nil {
		c = append(c, filepath.Join(wd, "config.ini"))
	}
	return c
}

func findVPN() string {
	for _, p := range vpnCandidates {
		if fi, err := os.Stat(p); err == nil && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	die(1, "Cisco Secure Client `vpn` not found in:\n  %s",
		strings.Join(vpnCandidates, "\n  "))
	return ""
}

// seedConfig writes the embedded template to ~/.anyconnectconfig.ini (0600).
func seedConfig() string {
	dest := defaultConfig()
	if err := os.WriteFile(dest, []byte(exampleConfig), 0o600); err != nil {
		die(1, "could not write %s: %v", dest, err)
	}
	return dest
}

func findConfig(create bool) string {
	for _, p := range configCandidates() {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if create {
		// Exit 1, not 0: nothing the user asked for has happened yet, and for
		// `connect` a 0 would tell a calling script the VPN is up.
		dest := seedConfig()
		info("created a starter config at %s", dest)
		info("edit it with your real passwords/secrets, then re-run.")
		os.Exit(1)
	}
	die(1, "no config found. Create %s (see config.example.ini).", defaultConfig())
	return ""
}

func warnIfWorldReadable(path string) {
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		info("warning: %s is %o (contains plaintext passwords). Run: chmod 600 %s",
			path, fi.Mode().Perm(), path)
	}
}

// --- INI config (hand-rolled; no third-party parser) -------------------------

type config struct {
	order    []string
	sections map[string]map[string]string
	warnings []string
}

func parseINI(r io.Reader) (*config, error) {
	cfg := &config{sections: map[string]map[string]string{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	cur := ""
	for line := 1; sc.Scan(); line++ {
		s := strings.TrimSpace(sc.Text())
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			continue
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			name := strings.TrimSpace(s[1 : len(s)-1])
			if _, dup := cfg.sections[name]; dup {
				return nil, fmt.Errorf(
					"duplicate profile [%s] (line %d) — section names must be unique",
					name, line)
			}
			cfg.sections[name] = map[string]string{}
			cfg.order = append(cfg.order, name)
			cur = name
			continue
		}
		eq := strings.IndexByte(s, '=')
		if eq < 0 {
			// Silently skipping these hides config typos.
			cfg.warnings = append(cfg.warnings, fmt.Sprintf(
				"line %d has no '=' and was ignored: %q", line, s))
			continue
		}
		if cur == "" {
			cfg.warnings = append(cfg.warnings, fmt.Sprintf(
				"line %d is outside any [profile] section and was ignored: %q", line, s))
			continue
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		cfg.sections[cur][key] = strings.TrimSpace(s[eq+1:])
	}
	return cfg, sc.Err()
}

func loadConfig(path string) *config {
	f, err := os.Open(path)
	if err != nil {
		die(1, "could not open %s: %v", path, err)
	}
	defer f.Close()
	cfg, err := parseINI(f)
	if err != nil {
		die(1, "in %s: %v", path, err)
	}
	for _, w := range cfg.warnings {
		info("warning: in %s: %s", path, w)
	}
	return cfg
}

// --- profile -----------------------------------------------------------------

type profile struct {
	name, url, group, username, password, secret string
	tlsTrusted, secondPassword                   bool
	timeout                                      time.Duration
}

// parseBool is strict: an unrecognised value is an error rather than a silent
// false. `tls` selects whether an untrusted certificate is accepted, so a typo
// there must not quietly turn certificate checking off.
func parseBool(key, s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	}
	return false, fmt.Errorf("%s = %q is not a boolean (use true or false)", key, s)
}

// newProfile validates one INI section. It returns errors rather than exiting
// so the rules can be tested.
func newProfile(name string, sec map[string]string) (*profile, error) {
	p := &profile{
		name:     name,
		url:      sec["url"],
		group:    sec["group"],
		username: sec["username"],
		password: sec["password"],
		secret:   sec["secret"],
		timeout:  defaultConnectTimeout,
	}
	if p.url == "" {
		return nil, fmt.Errorf("profile [%s] has no url", name)
	}
	if p.username == "" {
		return nil, fmt.Errorf("profile [%s] has no username", name)
	}

	raw, ok := sec["tls"]
	if !ok {
		return nil, fmt.Errorf("profile [%s] has no tls setting — add `tls = true` "+
			"if the server certificate is valid, or `tls = false` to auto-accept "+
			"an untrusted certificate", name)
	}
	v, err := parseBool("tls", raw)
	if err != nil {
		return nil, fmt.Errorf("profile [%s]: %v", name, err)
	}
	p.tlsTrusted = v

	// secondpassword selects a prompt flow rather than a security posture, so
	// its absence is a plain default. An unparseable value is still an error.
	if raw, ok := sec["secondpassword"]; ok {
		v, err := parseBool("secondpassword", raw)
		if err != nil {
			return nil, fmt.Errorf("profile [%s]: %v", name, err)
		}
		p.secondPassword = v
	}

	if raw, ok := sec["timeout"]; ok {
		n, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("profile [%s]: timeout = %q must be a positive "+
				"number of seconds", name, raw)
		}
		p.timeout = time.Duration(n) * time.Second
	}

	if p.secret != "" {
		if _, err := decodeBase32(p.secret); err != nil {
			return nil, fmt.Errorf("profile [%s] has an invalid base32 secret: %v",
				name, err)
		}
	}
	return p, nil
}

func getProfile(cfg *config, name string) *profile {
	sec, ok := cfg.sections[name]
	if !ok {
		die(1, "no profile [%s]. Available: %s", name, strings.Join(cfg.order, ", "))
	}
	p, err := newProfile(name, sec)
	if err != nil {
		die(1, "%v", err)
	}
	return p
}

// --- TOTP (RFC 6238) ---------------------------------------------------------

var nowFunc = time.Now // overridable in tests

func decodeBase32(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	if m := len(s) % 8; m != 0 {
		s += strings.Repeat("=", 8-m)
	}
	return base32.StdEncoding.DecodeString(s)
}

func totp(secret string) string {
	key, err := decodeBase32(secret)
	if err != nil {
		return ""
	}
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(nowFunc().Unix())/30)
	mac := hmac.New(sha1.New, key)
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1_000_000
	return fmt.Sprintf("%06d", code)
}

// --- prompt-matching state machine -------------------------------------------

var (
	certRE = regexp.MustCompile(`(?i)(untrusted|certificate (is )?(from an )?untrusted|` +
		`connect anyway|trust this (vpn )?server|security (warning|risk)|self[- ]signed)`)
	otpRE = regexp.MustCompile(`(?i)(second(ary)? password|\banswer\b|challenge|passcode|` +
		`one[- ]?time|\botp\b|token|verification code|security code)`)
	groupRE          = regexp.MustCompile(`(?i)\bgroup\b`)
	userRE           = regexp.MustCompile(`(?i)\buser(name)?\b`)
	bracketDefaultRE = regexp.MustCompile(`\[[^\]]*\]\s*$`)
	successRE        = regexp.MustCompile(`(?i)(state:\s*connected|>>\s*notice:\s*connected|` +
		`connected to |vpn connection established|connection established|已连接)`)
	failureRE = regexp.MustCompile(`(?i)(login (failed|denied)|authentication failed|` +
		`connection attempt has failed|access denied|the vpn connection failed)`)
	// The GUI front end holds an exclusive slot on the client API. The wording
	// names the product ("AnyConnect" in 4.x, "Secure Client" in 5.x), so match
	// only the parts that do not.
	guiConflictRE = regexp.MustCompile(`(?i)connect not available|another .*application is running`)
)

type pstate struct {
	groupSent, userSent, otpSent bool
	pwCount                      int
	fatal                        string
}

func lastLine(buf string) string {
	if i := strings.LastIndexByte(buf, '\n'); i >= 0 {
		return buf[i+1:]
	}
	return buf
}

func promptReady(line string) bool {
	s := strings.TrimRight(line, " \t\r")
	if s == "" {
		return false
	}
	if strings.HasSuffix(s, ":") || strings.HasSuffix(s, "?") || strings.HasSuffix(s, ">") {
		return true
	}
	if strings.Contains(strings.ToLower(s), "[y/n]") {
		return true
	}
	return bracketDefaultRE.MatchString(s) // "Username: [default]"
}

// groupAnswer picks the reply to a Group: prompt — the menu index when the
// configured group appears in a numbered list, else the group name, else "".
func groupAnswer(buf string, p *profile) string {
	if p.group == "" {
		return ""
	}
	re := regexp.MustCompile(`(?i)(\d+)\s*[).]\s*` + regexp.QuoteMeta(p.group) + `\b`)
	if m := re.FindStringSubmatch(buf); m != nil {
		return m[1]
	}
	return p.group
}

// reply is what to send in answer to a prompt. sensitive marks replies that
// must never appear in the -v transcript, which includes the passcode
// generated for this session.
type reply struct {
	line      string
	label     string
	sensitive bool
}

// decide returns the reply to the trailing prompt and whether it recognised
// one. Driven by what the server asks (not a fixed order); cert/group/OTP are
// matched before the generic username/password so a specific prompt wins. It
// may set st.fatal. Matches only the last line and tolerates `[default]`.
func decide(buf string, p *profile, st *pstate) (reply, bool) {
	line := lastLine(buf)
	if !promptReady(line) {
		return reply{}, false
	}
	low := strings.ToLower(line)

	// 1. Untrusted server certificate. tls=false means we expect a self-signed
	//    cert and accept the warning; tls=true means the cert should be valid,
	//    so an untrusted prompt is anomalous and we decline.
	//    The warning wording may sit on lines above the question, so the whole
	//    buffer is searched — but only when the last line is a yes/no question.
	//    Otherwise a login banner that merely mentions e.g. "security warning"
	//    would turn the following Username: prompt into a certificate answer.
	if isYesNo(low) && certRE.MatchString(buf) {
		if !p.tlsTrusted {
			return reply{line: "y", label: "accept untrusted certificate (tls=false)"}, true
		}
		st.fatal = "got an untrusted-certificate prompt but tls=true (cert " +
			"should be valid); declined. Set tls=false if you trust this server."
		return reply{line: "n", label: "decline unexpected untrusted certificate"}, true
	}

	// 2. Tunnel group (numbered menu -> index, else name, else default).
	if groupRE.MatchString(low) && !st.groupSent {
		st.groupSent = true
		ans := groupAnswer(buf, p)
		label := "group=default"
		if ans != "" {
			label = "group=" + ans
		}
		return reply{line: ans, label: label}, true
	}

	// 3. Explicit one-time passcode / second password / challenge prompt.
	if otpRE.MatchString(low) {
		if p.secret == "" {
			return reply{label: "otp (none configured)"}, true
		}
		if st.otpSent {
			st.fatal = "OTP was rejected (the server asked for it again)"
			return reply{label: "otp rejected"}, true
		}
		st.otpSent = true
		return reply{line: totp(p.secret), label: "one-time passcode", sensitive: true}, true
	}

	// 4. Username. Asked again after we answered means the login was rejected
	//    and the client restarted it; resending would loop until the timeout.
	if userRE.MatchString(low) {
		if st.userSent {
			st.fatal = "server re-prompted for the username — credentials rejected"
			return reply{label: "credentials rejected"}, true
		}
		st.userSent = true
		return reply{line: p.username, label: "username"}, true
	}

	// 5. Password prompt.
	if strings.Contains(low, "password") {
		st.pwCount++
		if st.pwCount == 1 {
			// First password prompt. When the profile has a secret but is NOT
			// marked secondpassword, the server validates password+OTP in this
			// single field (e.g. ocserv "wrong otp pin" setups), so append the
			// code. Otherwise send just the login password.
			if p.secret != "" && !p.secondPassword {
				st.otpSent = true
				return reply{line: p.password + totp(p.secret),
					label: "password + one-time passcode", sensitive: true}, true
			}
			return reply{line: p.password, label: "password", sensitive: true}, true
		}
		// A later password prompt: only the secondpassword flow expects the OTP
		// at a separate prompt; otherwise the server rejected what we sent.
		if p.secret != "" && p.secondPassword && !st.otpSent {
			st.otpSent = true
			return reply{line: totp(p.secret),
				label: "one-time passcode (2nd password prompt)", sensitive: true}, true
		}
		st.fatal = "server re-prompted for a password — credentials or OTP rejected"
		return reply{label: "credentials rejected"}, true
	}

	// 6. Generic yes/no continue.
	if isYesNo(low) {
		return reply{line: "y", label: "accept prompt"}, true
	}
	return reply{}, false
}

// isYesNo reports whether a (lowercased) prompt line is a yes/no question.
func isYesNo(low string) bool {
	return strings.Contains(low, "[y/n]") ||
		strings.HasSuffix(strings.TrimRight(low, " \t\r"), "?")
}

// scrub masks every secret in text. Replacement is longest-first, which is not
// cosmetic: the default flow sends password+OTP as one reply, so the password is
// a *prefix* of a longer secret. Replacing in slice order let the short secret
// consume its own prefix and leave the live passcode visible in the -v
// transcript ("Password: ********358462"). The caller's slice is not mutated.
func scrub(text string, secrets []string) string {
	ordered := make([]string, len(secrets))
	copy(ordered, secrets)
	sort.Slice(ordered, func(i, j int) bool {
		return len(ordered[i]) > len(ordered[j])
	})
	for _, s := range ordered {
		if s != "" {
			text = strings.ReplaceAll(text, s, "********")
		}
	}
	return text
}

// streamScrubber masks secrets in output that arrives in arbitrary chunks.
// Scrubbing each chunk on its own leaks a secret the pty happens to deliver
// split across two reads: neither half matches. So the tail of the stream that
// could still grow into a secret is held back until the next chunk decides it.
type streamScrubber struct{ pending string }

// push appends chunk and returns the part that is safe to print, masked.
func (s *streamScrubber) push(chunk string, secrets []string) string {
	s.pending += chunk
	cut := holdFrom(s.pending, secrets)
	out := scrub(s.pending[:cut], secrets)
	s.pending = s.pending[cut:]
	return out
}

// flush returns whatever is still held back, masked.
func (s *streamScrubber) flush(secrets []string) string {
	out := scrub(s.pending, secrets)
	s.pending = ""
	return out
}

// holdFrom returns the index from which raw must be held back: the start of the
// longest suffix that is a proper prefix of some secret, moved earlier past any
// complete secret occurrence that would otherwise be cut in two.
func holdFrom(raw string, secrets []string) int {
	cut := len(raw)
	for _, sec := range secrets {
		for k := min(len(sec)-1, len(raw)); k > 0; k-- {
			if strings.HasSuffix(raw, sec[:k]) {
				cut = min(cut, len(raw)-k)
				break
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, sec := range secrets {
			if sec == "" {
				continue
			}
			for i := 0; ; {
				j := strings.Index(raw[i:], sec)
				if j < 0 {
					break
				}
				start := i + j
				if start >= cut {
					break
				}
				if start+len(sec) > cut {
					cut, changed = start, true
					break
				}
				i = start + 1
			}
		}
	}
	return cut
}

// --- connection driver -------------------------------------------------------

// waitOrKill reaps the child, killing it if it does not exit within grace.
// Without this, a child still sitting at a prompt (the timeout path) makes
// cmd.Wait() block forever and the timeout is never reported. Killing the
// `vpn` CLI does not drop an established tunnel — the tunnel belongs to the
// root vpnagentd daemon — so this is safe on the success path too.
func waitOrKill(cmd *exec.Cmd, grace time.Duration) {
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(grace):
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-done
	}
}

func connect(vpn string, p *profile, verbose bool) error {
	secrets := []string{p.password, p.secret}
	info("connecting profile [%s] -> %s", p.name, p.url)

	master, cmd, err := startPTY(vpn, "connect", p.url)
	if err != nil {
		return failf(1, "could not start vpn: %v", err)
	}
	defer master.Close()

	type chunk struct {
		data []byte
		err  error
	}
	reads := make(chan chunk, 16)
	// done releases the reader if it is blocked sending after the loop below
	// has stopped receiving; the deferred master.Close unblocks its Read.
	done := make(chan struct{})
	defer close(done)
	go func() {
		b := make([]byte, 4096)
		send := func(c chunk) bool {
			select {
			case reads <- c:
				return true
			case <-done:
				return false
			}
		}
		for {
			n, err := master.Read(b)
			if n > 0 {
				d := make([]byte, n)
				copy(d, b[:n])
				if !send(chunk{data: d}) {
					return
				}
			}
			if err != nil {
				send(chunk{err: err})
				return
			}
		}
	}()

	var transcript streamScrubber

	var buf strings.Builder
	st := &pstate{}
	result := ""
	overall := time.NewTimer(p.timeout)
	defer overall.Stop()

loop:
	for {
		idle := time.NewTimer(400 * time.Millisecond)
		select {
		case c := <-reads:
			idle.Stop()
			if c.err != nil {
				break loop // child closed the pty (likely exited)
			}
			text := string(c.data)
			if verbose {
				fmt.Print(transcript.push(text, secrets))
			}
			buf.WriteString(text)
			if guiConflictRE.MatchString(buf.String()) {
				result = "conflict"
				break loop
			}
			if successRE.MatchString(buf.String()) {
				result = "claimed"
				break loop
			}
			if failureRE.MatchString(buf.String()) {
				result = "failed"
				break loop
			}
		case <-idle.C:
			// No output for a moment: the client is likely waiting at a prompt.
			r, ok := decide(buf.String(), p, st)
			if ok {
				info("-> %s", r.label)
				if r.sensitive && r.line != "" {
					// The pty echoes what we type, so the code we just
					// generated would otherwise land in the -v transcript.
					secrets = append(secrets, r.line)
				}
				master.WriteString(r.line + "\n")
				buf.Reset()
				if st.fatal != "" {
					result = "fatal"
					break loop
				}
			}
		case <-overall.C:
			idle.Stop()
			result = "timeout"
			break loop
		}
	}

	if verbose {
		fmt.Print(transcript.flush(secrets))
	}
	waitOrKill(cmd, 3*time.Second)

	switch result {
	case "conflict":
		return failf(4, "the Cisco GUI client is holding the client API, so the "+
			"CLI cannot connect. Close it, or re-run with -y to let anyconnect "+
			"close it automatically.")
	case "failed":
		return failf(2, "connection failed (check credentials / OTP / server).")
	case "fatal":
		return failf(2, "%s", st.fatal)
	case "timeout":
		return failf(3, "timed out after %s. Re-run with -v to see the prompts.",
			p.timeout)
	}

	// "claimed" (a success marker in the output) and "" (the child exited with
	// no marker) are both unverified. The client prints its *existing* state in
	// its startup banner, so a success marker is not by itself evidence that
	// this attempt did anything. Confirm against the server we are actually on.
	cur := queryState(vpn)
	if !cur.connected {
		return failf(2, "session ended but not connected (run `anyconnect status`).")
	}
	switch compareHost(p.url, cur) {
	case hostMatch:
		info("connected to %s.", cur.describe())
		return nil
	case hostMismatch:
		return failf(2, "connected to %s, not the requested %s",
			cur.describe(), p.url)
	default:
		// Nothing comparable was reported. preflight guaranteed a disconnected
		// starting point, so a connected state here is necessarily the result of
		// this attempt; accept it but say the host was not confirmed.
		info("connected to %s, but this client version did not report a name "+
			"that can be compared with %s, so it could not be confirmed.",
			cur.describe(), p.url)
		return nil
	}
}

func run(vpn string, args ...string) (int, string) {
	cmd := exec.Command(vpn, args...)
	out, _ := cmd.CombinedOutput()
	code := 0
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	return code, string(out)
}

// --- subcommands -------------------------------------------------------------

func cmdConnect(profileName string, verbose, force bool) int {
	vpn := findVPN()
	path := findConfig(true)
	warnIfWorldReadable(path)
	p := getProfile(loadConfig(path), profileName)

	skip, err := preflight(p, realEnv(vpn), force)
	if err == nil && !skip {
		err = connect(vpn, p, verbose)
	}
	if err == nil {
		return 0
	}
	var ee *exitErr
	if errors.As(err, &ee) {
		fmt.Fprintf(os.Stderr, "[anyconnect] error: %s\n", ee.msg)
		return ee.code
	}
	fmt.Fprintf(os.Stderr, "[anyconnect] error: %v\n", err)
	return 1
}

// cmdSimple forwards a read-only/teardown subcommand to the client. It does not
// propagate the client's own exit code: those codes collide with anyconnect's
// contract (the client exiting 2 would read as "authentication failed"). The
// client's output is printed for diagnosis, so nothing the user needs is lost.
func cmdSimple(args ...string) int {
	return cmdSimpleWith(findVPN(), args...)
}

// cmdSimpleWith is cmdSimple with the client path injected, so the exit-code
// mapping can be tested against the fake client.
func cmdSimpleWith(vpn string, args ...string) int {
	code, out := run(vpn, args...)
	fmt.Print(out)
	if code != 0 {
		return 1
	}
	return 0
}

func cmdList() int {
	cfg := loadConfig(findConfig(true))
	for _, name := range cfg.order {
		otp := "   "
		if cfg.sections[name]["secret"] != "" {
			otp = "otp"
		}
		fmt.Printf("%-14s %s  %s\n", name, otp, cfg.sections[name]["url"])
	}
	return 0
}

func cmdOTP(profileName string) int {
	p := getProfile(loadConfig(findConfig(true)), profileName)
	if p.secret == "" {
		die(1, "profile [%s] has no secret", profileName)
	}
	fmt.Println(totp(p.secret))
	return 0
}

func cmdInit() int {
	dest := defaultConfig()
	if _, err := os.Stat(dest); err == nil {
		info("config already exists at %s (not overwriting).", dest)
		return 0
	}
	seedConfig()
	info("created %s — edit it with your real passwords/secrets.", dest)
	return 0
}

const usage = `anyconnect — auto-connect Cisco Secure Client VPN from a profile

usage:
  anyconnect <profile>        connect (shorthand for: connect <profile>)
  anyconnect connect <profile> [-v] [-y]
      -v  echo the password-masked dialogue
      -y  do not ask before closing a running GUI client
  anyconnect disconnect       drop the active VPN
  anyconnect status           show VPN state
  anyconnect list             list profiles
  anyconnect otp <profile>    print the current one-time passcode
  anyconnect init             create the config from the template
  anyconnect --version | -V   print the build version

exit codes: 0 ok  1 config/usage  2 auth or verification  3 timeout
            4 the GUI client is holding the client API
            2, 3 and 4 are specific to connect
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Print(usage)
		return
	}

	cmd := args[0]
	rest := args[1:]
	known := map[string]bool{
		"connect": true, "disconnect": true, "down": true, "status": true,
		"state": true, "list": true, "otp": true, "init": true,
		"-h": true, "--help": true, "--version": true, "-V": true,
	}
	if !known[cmd] { // bare `anyconnect <profile>`
		cmd, rest = "connect", args
	}

	switch cmd {
	case "-h", "--help":
		fmt.Print(usage)
	case "--version", "-V":
		fmt.Println(version)
	case "connect":
		verbose, force := false, false
		var name string
		for _, a := range rest {
			switch a {
			case "-v", "--verbose":
				verbose = true
			case "-y", "--yes", "--force":
				force = true
			default:
				if strings.HasPrefix(a, "-") {
					die(1, "unknown option %s (see anyconnect --help)", a)
				}
				if name != "" {
					die(1, "connect takes one profile name, got %s and %s", name, a)
				}
				name = a
			}
		}
		if name == "" {
			die(1, "connect needs a profile name")
		}
		os.Exit(cmdConnect(name, verbose, force))
	case "disconnect", "down":
		os.Exit(cmdSimple("disconnect"))
	case "status", "state":
		os.Exit(cmdSimple("state"))
	case "list":
		os.Exit(cmdList())
	case "otp":
		if len(rest) == 0 {
			die(1, "otp needs a profile name")
		}
		os.Exit(cmdOTP(rest[0]))
	case "init":
		os.Exit(cmdInit())
	}
}
