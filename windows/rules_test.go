package main

import (
	"strings"
	"testing"
	"time"
)

var day = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

func find(s *Snapshot, key string) *Finding {
	for _, f := range evaluate(s, day) {
		if f.Key == key {
			return &f
		}
	}
	return nil
}

func TestWindowsVersion(t *testing.T) {
	for _, c := range []struct {
		build            int
		edition, updated string
		want             string
	}{
		{26200, "Core", "2026-12-10", ""}, {26100, "Core", "2026-10-13", "high"}, {26100, "Enterprise", "2026-12-10", ""},
		{22631, "Professional", "", "high"}, {28000, "Core", "", ""}, {99999, "Core", "", ""},
		{19045, "Core", "2026-12-10", "low"}, {19045, "Core", "2025-10-14", "medium"}, {19045, "Core", "", "medium"}, {18363, "Core", "", "high"},
		{19044, "EnterpriseS", "", ""},
	} {
		got := ""
		if f := find(&Snapshot{Client: true, Build: c.build, Edition: c.edition, LastUpdate: c.updated}, "windows_version"); f != nil {
			got = f.Severity
		}
		if got != c.want {
			t.Errorf("build %d %s updated %q: got %q, want %q", c.build, c.edition, c.updated, got, c.want)
		}
	}
}

func TestAutostart(t *testing.T) {
	for _, c := range []struct{ cmd, target, sig, want string }{
		{`"C:\Program Files\Google\Chrome\Application\chrome.exe" --no-startup-window`, `C:\Program Files\Google\Chrome\Application\chrome.exe`, sigValid, "info"},
		{`"C:\Users\sam\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background`, `C:\Users\sam\AppData\Local\Microsoft\OneDrive\OneDrive.exe`, sigValid, "info"},
		{`C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.6-0\MsMpEng.exe`, `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26110.6-0\MsMpEng.exe`, sigValid, "info"},
		{`C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /ua /installsource scheduler`, `C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe`, sigValid, "info"},
		{`C:\Program Files\Brother\x.exe`, `C:\Program Files\Brother\x.exe`, sigNone, "low"},
		{`C:\Users\sam\AppData\Roaming\x\x.exe`, `C:\Users\sam\AppData\Roaming\x\x.exe`, sigNone, "medium"},
		{`C:\Users\sam\AppData\Local\Temp\x.exe`, `C:\Users\sam\AppData\Local\Temp\x.exe`, sigNone, "high"},
		{`powershell.exe -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, sigValid, "medium"},
		{`wscript.exe C:\Users\Public\a.vbs`, `C:\Windows\System32\wscript.exe`, sigValid, "medium"},
		{`C:\Program Files\A\a.exe`, `C:\Program Files\A\a.exe`, sigBad, "high"},
		{`\\10.0.0.9\s\a.exe`, `\\10.0.0.9\s\a.exe`, "", "medium"},
	} {
		s := &Snapshot{Autostarts: []Autostart{{Kind: "service", Name: "x", Command: c.cmd, Target: c.target, Signature: c.sig}}}
		if f := find(s, "service::x"); f == nil || f.Severity != c.want {
			t.Errorf("%s (%s): got %+v, want %s", c.cmd, c.sig, f, c.want)
		}
	}
}

func TestUpdatesDontLookNew(t *testing.T) {
	at := func(v string) *Finding {
		c := `C:\P\Updater\` + v + `\u.exe`
		return find(&Snapshot{Autostarts: []Autostart{{Kind: "scheduled task", Name: `\Upd` + v + `{3F2504E0-4F89-11D3-9A0C-0305E82C3301}`, Command: c, Target: c, Signature: sigValid}}}, `scheduled task::\upd##`)
	}
	a, b := at("140.0.7300.1"), at("141.0.7400.22")
	if a == nil || b == nil || a.id("h") != b.id("h") || a.fingerprint() != b.fingerprint() {
		t.Fatalf("a new version looks like a new program: %+v %+v", a, b)
	}
}

func TestOrdinarySoftwareIsQuiet(t *testing.T) {
	s := &Snapshot{Software: []string{"Google Chrome", "Microsoft Teams", "Zoom Workplace", "Remote Desktop Connection", "TermService", "RemoteRegistry",
		"Spotify", "Supremo Pizza Recipes", "Norton 360", "QuickBooks", "Steam", "msedge.exe", "Parsec Physics", "Intel(R) Management Engine Components"}}
	if fs := evaluate(s, day); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
	for _, n := range []string{"AnyDesk", "TeamViewer Host", "ScreenConnect Client (abc)", "Chrome Remote Desktop Host", "TightVNC", "GoToAssist", "LogMeIn Client"} {
		if fs := evaluate(&Snapshot{Software: []string{n}}, day); len(fs) != 1 || !strings.HasPrefix(fs[0].Key, "remote_control:") {
			t.Errorf("%s: %+v", n, fs)
		}
	}
}

func TestAntivirusStates(t *testing.T) {
	on, off := Product{"A", true, true}, Product{"B", false, true}
	if f := find(&Snapshot{Client: true, AVKnown: true, Antivirus: []Product{off, on}}, "antivirus_off"); f != nil {
		t.Error("one running antivirus is enough")
	}
	if f := find(&Snapshot{Client: true, AVKnown: true, Antivirus: []Product{off}}, "antivirus_off"); f == nil {
		t.Error("missed: none running")
	}
	if f := find(&Snapshot{Client: true}, "antivirus_off"); f != nil {
		t.Error("unknown isn't off")
	}
	if f := find(&Snapshot{FirewallOff: []string{"Public"}, Firewalls: []Product{on}}, "firewall_off"); f != nil {
		t.Error("another firewall is in charge")
	}
}

func TestSecretsAreHidden(t *testing.T) {
	for in, want := range map[string]string{
		`a.exe --password=hunter2 /q`:               `a.exe --password=[hidden] /q`,
		`a.exe -token "two words" x`:                `a.exe -token [hidden] x`,
		`curl https://me:hunter2@host/x`:            `curl https://me:[hidden]@host/x`,
		`C:\Program Files\Bypass\a.exe /background`: `C:\Program Files\Bypass\a.exe /background`,
	} {
		if got := scrub(in); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
}
