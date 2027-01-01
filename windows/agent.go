package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	version   = "0.1.0"
	scanEvery = 6 * time.Hour
	maxAge    = time.Hour
)

var categories = []string{"persistence", "keylogger", "vuln", "file", "network", "auth"}

// State is everything the agent keeps. It holds the token and signing key: only SYSTEM and administrators can read it.
type State struct {
	Console     string            `json:"console_url"`
	Fingerprint string            `json:"fingerprint"`
	Host        string            `json:"host"`
	AgentID     string            `json:"agent_id"`
	Token       string            `json:"token"`
	SignKey     string            `json:"sign_key"`
	Baseline    map[string]string `json:"baseline"`
	Done        []string          `json:"done,omitempty"`
	Paused      bool              `json:"paused,omitempty"`
	Removed     bool              `json:"removed,omitempty"`
	Unsent      bool              `json:"unsent,omitempty"`
	Report      json.RawMessage   `json:"report,omitempty"`
	Scanned     int64             `json:"scanned,omitempty"`
	Contact     int64             `json:"contact,omitempty"`
	Error       string            `json:"error,omitempty"`
}

// Status is what the window shows. Anyone who uses the computer can read it; it has no secrets.
type Status struct {
	Version, Host, Console, Error     string
	Paused, Removed, Unsent, Scanning bool
	Scanned, Contact                  int64
	Report                            json.RawMessage
}

// Agent: enroll, scan, report, obey signed commands. The console can ask for exactly two things, "scan" and
// "rebaseline"; anything else is refused, whoever signs it. There is no code here that changes the computer.
type Agent struct {
	Path, StatusPath string
	S                State
	Read             func() *Snapshot
	Now              func() time.Time
	pausing          atomic.Bool // Pause was pressed: send nothing more, even from a scan that is already running
	scanning         bool
}

func loadAgent(path, statusPath string) (*Agent, error) {
	a := &Agent{Path: path, StatusPath: statusPath, Now: time.Now}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &a.S); err != nil {
		return nil, fmt.Errorf("the settings file is damaged: %w", err)
	}
	a.pausing.Store(a.S.Paused)
	return a, nil
}

func writeAtomic(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (a *Agent) save() error {
	a.writeStatus()
	return writeAtomic(a.Path, a.S, 0o600)
}

func (a *Agent) writeStatus() {
	if a.StatusPath == "" {
		return
	}
	s := a.S
	if err := writeAtomic(a.StatusPath, Status{version, s.Host, s.Console, s.Error, s.Paused || a.pausing.Load(), s.Removed, s.Unsent,
		a.scanning, s.Scanned, s.Contact, s.Report}, 0o644); err != nil {
		logf("status file: %v", err)
	}
}

func (a *Agent) enrolled() bool { return a.S.Token != "" && !a.S.Removed }

func (a *Agent) enroll(l SetupLink, name string) error {
	if a.enrolled() {
		return errors.New("This computer is already connected. Uninstall Aegida first to connect it somewhere else.")
	}
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name))
	if name == "" || len(name) > 100 {
		return errors.New("Give this computer a name of 1 to 100 characters.")
	}
	var r struct {
		AgentID string `json:"agent_id"`
		Token   string `json:"token"`
		SignKey string `json:"sign_key"`
	}
	err := callConsole(l.Console, l.Fingerprint, "", "POST", "/api/agent/enroll",
		map[string]any{"code": l.Code, "hostname": name, "os": "Windows", "version": version}, &r)
	if err != nil {
		var h *HTTPError
		if errors.As(err, &h) && h.Status == 403 {
			return errors.New("That link has expired or was already used. In the Aegida console, click + Add agent for a new one.")
		}
		return fmt.Errorf("Couldn't connect to Aegida's computer. Check that Tailscale is on here and that the Mac is awake.\n\nDetail: %w", err)
	}
	if r.AgentID == "" || r.Token == "" || len(r.SignKey) != 64 {
		return errors.New("the console sent something unreadable")
	}
	a.S = State{Console: l.Console, Fingerprint: l.Fingerprint, Host: name, AgentID: r.AgentID, Token: r.Token, SignKey: r.SignKey}
	a.pausing.Store(false)
	return a.save()
}

func (a *Agent) call(method, path string, body, out any) error {
	return callConsole(a.S.Console, a.S.Fingerprint, a.S.Token, method, path, body, out)
}

func (a *Agent) pause() {
	a.pausing.Store(true)
	if a.S.Paused || !a.enrolled() {
		return
	}
	a.S.Paused = true
	a.save() // paused from here on, whether or not the console can be told
	m := a.meta(a.Now(), nil)
	m["paused"], m["categories"] = true, []string{} // no categories: the console keeps its findings as they are
	if err := a.call("POST", "/api/agent/report", map[string]any{"meta": m, "findings": []any{}}, nil); err != nil {
		logf("telling the console about the pause: %v", err)
	}
}

func (a *Agent) resume() {
	a.pausing.Store(false)
	a.S.Paused, a.S.Scanned = false, 0
	a.save()
}

// sync scans if it's due (or forced), sends what's waiting, then does what the console asked. False if it didn't get through.
func (a *Agent) sync(force bool) bool {
	if !a.enrolled() || a.pausing.Load() {
		return false
	}
	now := a.Now()
	last := time.UnixMilli(a.S.Scanned)
	if force || now.Sub(last) >= scanEvery || last.After(now) {
		a.scan()
	}
	err := a.send()
	if err == nil {
		err = a.poll()
	}
	before := a.S.Error
	var h *HTTPError
	switch {
	case a.pausing.Load():
		return false
	case err == nil:
		a.S.Contact, a.S.Error = a.Now().UnixMilli(), ""
	case errors.As(err, &h):
		if h.Status == 401 {
			a.S.Removed = true
		}
		a.S.Error = "Aegida's computer answered: " + h.Msg + "."
	default:
		a.S.Error = "Couldn't reach Aegida's computer. It may be asleep, or Tailscale may be off."
		if before != a.S.Error {
			logf("%v", err)
		}
	}
	a.save()
	return err == nil
}

// scan keeps only the newest unsent report: it would replace older ones on the console anyway.
func (a *Agent) scan() {
	a.scanning = true
	a.writeStatus()
	s := a.Read()
	a.scanning = false
	now := a.Now()
	fs := []map[string]any{}
	for _, f := range evaluate(s, now) {
		fs = append(fs, f.toMap(a.S.Host, now, a.S.Baseline))
	}
	b, err := json.Marshal(map[string]any{"meta": a.meta(now, s), "findings": fs})
	if err != nil {
		logf("report: %v", err)
		return
	}
	a.S.Report, a.S.Unsent, a.S.Scanned = b, true, now.UnixMilli()
	a.save()
}

func (a *Agent) send() error {
	if !a.S.Unsent || a.pausing.Load() {
		return nil
	}
	if err := a.call("POST", "/api/agent/report", a.S.Report, nil); err != nil {
		return err
	}
	a.S.Unsent = false
	return nil
}

func (a *Agent) meta(now time.Time, s *Snapshot) map[string]any {
	m := map[string]any{"host": a.S.Host, "os": "Windows", "agent_version": version, "started": unix(now), "finished": unix(now),
		"baseline_exists": a.S.Baseline != nil, "categories": categories}
	if s == nil {
		return m
	}
	m["windows"] = map[string]any{"product": s.productName(), "version": s.DisplayVersion, "build": fmt.Sprintf("%d.%d", s.Build, s.UBR), "last_update": s.LastUpdate}
	c := map[string]any{}
	for k, v := range s.Failed {
		c[k] = map[string]any{"ok": false, "error": v}
		if k == psCheck { // most checks are missing from this report: don't let the console mark their findings as fixed
			m["categories"] = []string{}
		}
	}
	m["collectors"] = c
	return m
}

// ---------------------------------------------------------------- commands

type command struct {
	Signed string `json:"signed"`
	Sig    string `json:"sig"`
}

func (a *Agent) poll() error {
	if a.pausing.Load() {
		return nil
	}
	var r struct{ Commands []command }
	if err := a.call("GET", "/api/agent/poll", nil, &r); err != nil {
		return err
	}
	for _, c := range r.Commands {
		if res := a.handle(c); res != nil {
			if err := a.call("POST", "/api/agent/result", res, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// handle returns the result to send, or nil for a command that isn't validly signed for this computer.
// The signature covers the exact text the console signed, and only that text is parsed.
func (a *Agent) handle(c command) map[string]any {
	key, err := hex.DecodeString(a.S.SignKey)
	if err != nil || len(key) != 32 {
		return nil
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(c.Signed))
	if !hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(c.Sig)) {
		return nil
	}
	var p struct {
		AgentID   string  `json:"agent_id"`
		CommandID string  `json:"command_id"`
		Type      string  `json:"type"`
		IssuedAt  float64 `json:"issued_at"`
	}
	if json.Unmarshal([]byte(c.Signed), &p) != nil || p.CommandID == "" || p.AgentID != a.S.AgentID {
		return nil
	}
	res := func(ok bool, msg string) map[string]any {
		return map[string]any{"command_id": p.CommandID, "ok": ok, "message": msg}
	}
	age := unix(a.Now()) - p.IssuedAt
	if age > maxAge.Seconds() || age < -300 {
		return res(false, "expired before the computer checked in; send it again")
	}
	if slices.Contains(a.S.Done, p.CommandID) {
		return res(false, "rejected: replayed command")
	}
	a.S.Done = append(a.S.Done, p.CommandID)
	if n := len(a.S.Done); n > 500 {
		a.S.Done = a.S.Done[n-500:]
	}
	a.save()
	switch p.Type {
	case "scan", "deep_scan":
		a.scan()
	case "rebaseline":
		a.scan()
		var r struct {
			Findings []struct{ ID, Fingerprint string }
		}
		if err := json.Unmarshal(a.S.Report, &r); err != nil {
			return res(false, "error: "+err.Error())
		}
		a.S.Baseline = map[string]string{}
		for _, f := range r.Findings {
			a.S.Baseline[f.ID] = f.Fingerprint
		}
		a.markKnown()
	default:
		return res(false, "refused: this computer only accepts scan and rebaseline")
	}
	if err := a.send(); err != nil {
		return res(false, "scanned, but the report didn't get through: "+err.Error())
	}
	a.save()
	if p.Type == "rebaseline" {
		return res(true, "baseline rebuilt")
	}
	return res(true, fmt.Sprintf("scan complete: %d findings", len(a.lastFindings())))
}

// markKnown rewrites the fresh report so everything in it counts as known, instead of scanning twice.
func (a *Agent) markKnown() {
	var r map[string]any
	if json.Unmarshal(a.S.Report, &r) != nil {
		return
	}
	if m, ok := r["meta"].(map[string]any); ok {
		m["baseline_exists"] = true
	}
	fs, _ := r["findings"].([]any)
	for _, f := range fs {
		if m, ok := f.(map[string]any); ok {
			m["new_since_baseline"] = false
		}
	}
	if b, err := json.Marshal(r); err == nil {
		a.S.Report = b
	}
}

type shownFinding struct {
	Severity, Title string
	Evidence        struct{ Fix string }
}

func (a *Agent) lastFindings() []shownFinding { return findingsOf(a.S.Report) }

// findingsOf lists what a report contains, worst first, for the window.
func findingsOf(report json.RawMessage) []shownFinding {
	var r struct{ Findings []shownFinding }
	if len(report) == 0 || json.Unmarshal(report, &r) != nil {
		return nil
	}
	slices.SortStableFunc(r.Findings, func(x, y shownFinding) int { return sevRank[y.Severity] - sevRank[x.Severity] })
	return r.Findings
}
