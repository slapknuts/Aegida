package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

const psCheck = "windows_checks"

// Autostart is something that runs without anyone starting it.
type Autostart struct {
	Kind, Name, Source, Command, Target, Signature, User string // Signature: see sig* below, "" if not checked
}

const (
	sigValid    = "valid"
	sigNone     = "unsigned"
	sigBad      = "doesn't match the file (changed after signing)"
	sigDistrust = "not trusted by Windows"
)

type Process struct{ Name, Exe, Signature string }

type Product struct {
	Name        string
	On, Current bool
}

type Defender struct {
	RealTime, Tamper bool
	Mode             string
	SignatureAge     int
}

type Threat struct {
	Name, When string
	Active     bool
}

type Listener struct {
	Port    int
	Process string
}

type Proxy struct{ User, Server, Script string }

// Snapshot is the raw state read from Windows (read_windows.go fills it, rules.go judges it). It stays on the
// computer: only findings are sent. nil means Windows wouldn't say.
type Snapshot struct {
	Product, Edition, DisplayVersion string
	Client                           bool
	Build, UBR                       int
	LastUpdate                       string // yyyy-mm-dd

	UAC, SecureBoot, SMB1, RDP, NLA, Guest, Encrypted, Tailscale *bool
	RebootPending, UpdatesOff, SavedLogonPassword                bool
	TailscaleInstalled                                           bool
	KeysExposed                                                  bool // Aegida's own token and key can be read by ordinary accounts

	Antivirus, Firewalls []Product
	AVKnown, FWKnown     bool
	FirewallOff          []string
	Defender             *Defender
	Exclusions           []string
	Threats              []Threat

	Autostarts     []Autostart
	Hijacks        []Autostart // logon and accessibility hooks that point somewhere unusual
	Processes      []Process   // running from folders any program can write to
	Software       []string    // installed programs, services and running processes; matched against lists, never sent
	WMIConsumers   []string
	Listeners      []Listener
	Proxies        []Proxy
	HostsLines     []string
	RootsWithKeys  []string
	Admins         []string
	FailedSignIns  int
	DisguisedFiles []string // file names only

	Failed map[string]string // check -> error; shown on the console's agent card
}

func (s *Snapshot) productName() string {
	// Windows 11 still calls itself "Windows 10" in the registry
	if s.Client && s.Build >= 22000 {
		return strings.Replace(s.Product, "Windows 10", "Windows 11", 1)
	}
	return s.Product
}

func (s *Snapshot) fail(check string, err error) {
	if s.Failed == nil {
		s.Failed = map[string]string{}
	}
	msg := strings.TrimSpace(err.Error())
	if r := []rune(msg); len(r) > 200 {
		msg = string(r[:200])
	}
	s.Failed[check] = msg
}

// mergeChecks adds the output of checks.ps1: {"name": {"ok": true, "data": [...]}, "other": {"ok": false, "error": "..."}}.
func (s *Snapshot) mergeChecks(out []byte) error {
	var all map[string]struct {
		OK    bool
		Error string
		Data  json.RawMessage
	}
	i := strings.IndexByte(string(out), '{')
	if i < 0 {
		return fmt.Errorf("PowerShell gave no result")
	}
	if err := json.Unmarshal(out[i:], &all); err != nil {
		return fmt.Errorf("PowerShell gave an unreadable result: %w", err)
	}
	get := func(name string, into any) bool {
		c, ok := all[name]
		if !ok {
			s.fail(name, fmt.Errorf("missing from the result"))
			return false
		}
		if !c.OK {
			s.fail(name, fmt.Errorf("%s", c.Error))
			return false
		}
		if err := json.Unmarshal(c.Data, into); err != nil {
			s.fail(name, err)
			return false
		}
		return true
	}
	flag := func(name string) *bool { // empty: the check doesn't apply to this computer
		var v []bool
		if get(name, &v) && len(v) == 1 {
			return &v[0]
		}
		return nil
	}
	type state struct {
		Name  string
		State int
	}
	products := func(name string) (ps []Product, ok bool) {
		var v []state
		ok = get(name, &v)
		for _, p := range v { // Security Center's bit field: 0x1000 = running, 0x10 = out of date
			ps = append(ps, Product{p.Name, p.State&0xF000 == 0x1000, p.State&0xF0 == 0})
		}
		return
	}
	s.Antivirus, s.AVKnown = products("antivirus")
	s.Firewalls, s.FWKnown = products("firewall_products")
	get("firewall", &s.FirewallOff)
	var d []Defender
	if get("defender", &d) && len(d) == 1 {
		s.Defender = &d[0]
	}
	get("defender_exclusions", &s.Exclusions)
	get("defender_history", &s.Threats)
	var last []string
	if get("updates", &last) && len(last) == 1 {
		s.LastUpdate = last[0]
	}
	s.Encrypted, s.SMB1, s.Guest = flag("encryption"), flag("smb1"), flag("guest")
	var tasks []struct{ Name, Command, User string }
	get("scheduled_tasks", &tasks)
	for _, t := range tasks {
		s.Autostarts = append(s.Autostarts, Autostart{Kind: "scheduled task", Name: t.Name, Source: "Task Scheduler", Command: t.Command, User: t.User})
	}
	get("wmi_consumers", &s.WMIConsumers)
	get("listeners", &s.Listeners)
	get("root_certificates", &s.RootsWithKeys)
	get("administrators", &s.Admins)
	var n []int
	if get("failed_sign_ins", &n) && len(n) == 1 {
		s.FailedSignIns = n[0]
	}
	return nil
}
