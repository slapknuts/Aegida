package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Last day of updates for the Home and Pro editions of each Windows 11 build.
// https://learn.microsoft.com/lifecycle/products/windows-11-home-and-pro (read 2026-12-31). Builds not listed here
// (26H2 and later) are not judged.
var endOfUpdates = map[int]string{22000: "2023-10-10", 22621: "2024-10-08", 22631: "2025-11-11", 26100: "2026-10-13",
	26200: "2027-10-12", 28000: "2028-03-14"}

// Remote-control programs. All legitimate, and all used in "tech support" phone scams.
var remoteControl = []struct {
	Name string
	RE   *regexp.Regexp
}{
	{"AnyDesk", regexp.MustCompile(`(?i)\banydesk\b`)},
	{"TeamViewer", regexp.MustCompile(`(?i)\bteamviewer`)},
	{"RustDesk", regexp.MustCompile(`(?i)\brustdesk\b`)},
	{"UltraViewer", regexp.MustCompile(`(?i)\bultraviewer`)},
	{"ScreenConnect", regexp.MustCompile(`(?i)\bscreenconnect\b`)},
	{"Supremo", regexp.MustCompile(`(?i)\bsupremo(\.exe|service|\b.*remote)`)},
	{"LogMeIn / GoTo", regexp.MustCompile(`(?i)\b(logmein|gotoassist|gotomypc|goto resolve)`)},
	{"Splashtop", regexp.MustCompile(`(?i)\bsplashtop`)},
	{"Zoho Assist", regexp.MustCompile(`(?i)\bzoho ?assist`)},
	{"Atera", regexp.MustCompile(`(?i)\bateraagent`)},
	{"NetSupport", regexp.MustCompile(`(?i)\b(netsupport|client32\.exe)`)},
	{"Chrome Remote Desktop", regexp.MustCompile(`(?i)\bchrome remote desktop host|remoting_host\.exe`)},
	{"VNC", regexp.MustCompile(`(?i)\b(tightvnc|ultravnc|realvnc|vnc server|vncserver|winvnc)`)},
	{"DWService", regexp.MustCompile(`(?i)\b(dwagent|dwservice)`)},
	{"Parsec", regexp.MustCompile(`(?i)^parsec(d\.exe)?$`)},
}

var spyware = regexp.MustCompile(`(?i)\b(mspy|flexispy|spyrix|refog|ardamax|kidlogger|revealer keylogger|elite keylogger|` +
	`actual keylogger|hoverwatch|webwatcher|spyagent|spytech|iwantsoft|all in one keylogger|perfect keylogger|pykeylogger|keylogger)`)

var (
	tempOrShared = regexp.MustCompile(`(?i)(\\temp\\|\\tmp\\|\\users\\public\\|\\\$recycle\.bin\\|\\windows\\(tasks|debug|fonts)\\|\\programdata\\[^\\]+\.(exe|dll|bat|cmd|ps1|vbs|js)|\\perflogs\\)`)
	userWritable = regexp.MustCompile(`(?i)(\\appdata\\|\\programdata\\|\\users\\[^\\]+\\(downloads|desktop|documents|music|pictures|videos)\\|\\temp\\|\\users\\public\\)`)
	scriptFile   = regexp.MustCompile(`(?i)\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr|pif)$`)
	badCommand   = regexp.MustCompile(`(?i)(invoke-webrequest|\biwr |\biex\b|invoke-expression|downloadstring|downloadfile|frombase64string|` +
		`\s-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{40,}|-w(indowstyle)?\s+hid|\bmshta(\.exe)?\b|rundll32.*javascript|regsvr32.*/i:http|` +
		`\bbitsadmin\b.*/transfer|certutil.*-(urlcache|decode)|\bcurl(\.exe)?\b.*https?:|https?://[^ ]+\.(ps1|exe|vbs|hta))`)
	guarded = regexp.MustCompile(`(?i)(microsoft|windowsupdate|defender|kaspersky|malwarebytes|norton|symantec|mcafee|avast|avg\.|bitdefender|eset|sophos|virustotal|trendmicro)`)
)

func is(b *bool, want bool) bool { return b != nil && *b == want }

// evaluate turns a Snapshot into findings. It makes no Windows calls, so it is tested on any computer.
func evaluate(s *Snapshot, now time.Time) []Finding {
	var out []Finding
	add := func(category, key, title, severity, confidence, fix string, ev map[string]any, mitre ...string) *Finding {
		if ev == nil {
			ev = map[string]any{}
		}
		if fix != "" {
			ev["fix"] = fix
		}
		out = append(out, Finding{Category: category, Key: key, Title: title, Severity: severity, Confidence: confidence, Evidence: ev, Mitre: mitre})
		return &out[len(out)-1]
	}
	vuln := func(key, title, severity, confidence, fix string, ev map[string]any, mitre ...string) {
		add("vuln", key, title, severity, confidence, fix, ev, mitre...)
	}

	windowsVersion(s, now, vuln)
	if days, ok := daysSince(s.LastUpdate, now); ok && days > 60 {
		sev := "medium"
		if days > 120 {
			sev = "high"
		}
		vuln("update_age", fmt.Sprintf("No Windows update installed in %d months", days/30), sev, "likely",
			"Settings > Windows Update > Check for updates. Install everything it offers and restart.", map[string]any{"newest_update": s.LastUpdate})
	}
	if s.UpdatesOff {
		vuln("updates_off", "Automatic Windows updates are turned off", "high", "confirmed",
			"Settings > Windows Update. If it says updates are managed or paused, find out who changed that; malware sometimes does.", nil, "T1562.001")
	}
	if s.RebootPending {
		vuln("restart_pending", "Windows needs a restart to finish installing updates", "low", "confirmed", "Restart the computer.", nil)
	}

	// --- antivirus and firewall
	anyOn := func(ps []Product) bool { return slices.ContainsFunc(ps, func(p Product) bool { return p.On }) }
	defenderActive := s.Defender != nil && s.Defender.RealTime
	if s.Client && s.AVKnown && !anyOn(s.Antivirus) && !defenderActive {
		vuln("antivirus_off", "No antivirus is running", "high", "likely",
			"Windows Security > Virus & threat protection: turn on real-time protection. If it turns itself off again, get help: malware does that.",
			map[string]any{"installed": names(s.Antivirus)}, "T1562.001")
	}
	for _, p := range s.Antivirus {
		if p.On && !p.Current {
			vuln("antivirus_old:"+p.Name, p.Name+" is out of date", "medium", "likely", "Open "+p.Name+" and update it. If its subscription ended, uninstall it: Windows' own antivirus then takes over.", nil)
		}
	}
	if defenderActive {
		if s.Defender.SignatureAge > 7 {
			vuln("defender_signatures", "Windows' antivirus hasn't updated its virus list in over a week", "medium", "confirmed",
				"Windows Security > Virus & threat protection > Protection updates > Check for updates.", map[string]any{"age_days": s.Defender.SignatureAge})
		}
		if !s.Defender.Tamper {
			vuln("tamper_protection", "Tamper Protection is off, so malware could switch off the antivirus", "low", "confirmed",
				"Windows Security > Virus & threat protection > Manage settings: turn on Tamper Protection.", nil, "T1562.001")
		}
	}
	for _, x := range s.Exclusions {
		sev, low := "medium", strings.ToLower(x)
		if regexp.MustCompile(`(?i): ([a-z]:\\?|\.?(exe|dll|ps1|bat|vbs|js|\*)|.*\\(temp|downloads|appdata|public)\\?\*?)$`).MatchString(low) {
			sev = "high"
		}
		vuln("exclusion:"+low, "The antivirus is told to ignore a "+x, sev, "heuristic",
			"If nobody added this on purpose, remove it: Windows Security > Virus & threat protection > Manage settings > Exclusions. Then run a full scan.", map[string]any{"exclusion": x}, "T1562.001")
	}
	for _, t := range s.Threats {
		if t.Active {
			add("file", "threat:"+t.Name, "Malware found and still active: "+t.Name, "critical", "confirmed",
				"Windows Security > Virus & threat protection > Protection history: remove it, then run a Microsoft Defender Offline scan.", map[string]any{"last_seen": t.When})
		} else {
			add("file", "threat:"+t.Name, "Antivirus dealt with a threat: "+t.Name, "low", "confirmed",
				"Nothing to do unless it keeps coming back. Worth asking what was being opened or downloaded that day.", map[string]any{"last_seen": t.When})
		}
	}
	if len(s.FirewallOff) > 0 && !anyOn(s.Firewalls) {
		vuln("firewall_off", "Windows Firewall is off for: "+strings.Join(s.FirewallOff, ", "), "high", "confirmed",
			"Windows Security > Firewall & network protection: turn it on for every network type.", map[string]any{"profiles": s.FirewallOff}, "T1562.004")
	}

	// --- settings
	if is(s.UAC, false) {
		vuln("uac_off", "Windows no longer asks before programs change the system (UAC is off)", "high", "confirmed",
			"Search Start for \"Change User Account Control settings\" and move the slider back to the default, then restart.", nil, "T1548.002")
	}
	if s.SavedLogonPassword {
		vuln("saved_logon_password", "Windows signs in by itself with a password stored in plain text", "medium", "confirmed",
			"Run \"netplwiz\", tick \"Users must enter a user name and password\", then change that password.", nil, "T1552.002")
	}
	if is(s.RDP, true) {
		if is(s.NLA, false) {
			vuln("remote_desktop", "Remote Desktop is on without network-level sign-in", "high", "confirmed",
				"Settings > System > Remote Desktop: turn it off, or require Network Level Authentication.", nil, "T1021.001")
		} else {
			vuln("remote_desktop", "Remote Desktop is on", "medium", "confirmed", "If nobody uses it: Settings > System > Remote Desktop: off.", nil, "T1021.001")
		}
	}
	if is(s.SMB1, true) {
		vuln("smb1", "The old, unsafe file-sharing version SMB 1 is on", "medium", "confirmed",
			"Search Start for \"Turn Windows features on or off\" and untick SMB 1.0/CIFS File Sharing Support. Very old printers or drives may need it.", nil, "T1210")
	}
	if is(s.Guest, true) {
		vuln("guest", "The Guest account is on", "medium", "confirmed", "In a Terminal run as administrator: net user guest /active:no", nil, "T1078.001")
	}
	if is(s.Encrypted, false) {
		vuln("encryption", "The Windows drive isn't encrypted", "low", "likely",
			"Matters most for a laptop. Settings > Privacy & security > Device encryption (or BitLocker). Save the recovery key first.", nil)
	}
	if is(s.SecureBoot, false) {
		vuln("secure_boot", "Secure Boot is off", "low", "confirmed", "It's a setting in the computer's UEFI/BIOS menu. Look up the steps for this model first.", nil)
	}
	for _, r := range s.RootsWithKeys {
		vuln("root_key:"+r, "A trusted root certificate has its secret key on this computer: "+r, "high", "heuristic",
			"Whoever has that key can read encrypted web traffic here. Some antivirus and ad-blocking programs do this; if none of yours did, remove it with certlm.msc.", map[string]any{"certificate": r}, "T1553.004")
	}
	for _, a := range s.Admins {
		add("auth", "admin:"+strings.ToLower(a), "Administrator account: "+a, "info", "confirmed", "", map[string]any{"account": a}, "T1078.003")
	}
	if s.FailedSignIns > 20 {
		sev := "medium"
		if s.FailedSignIns > 200 && is(s.RDP, true) {
			sev = "high"
		}
		add("auth", "failed_sign_ins", "Many failed sign-ins in the last day", sev, "heuristic",
			"If nobody was mistyping a password, someone may be guessing it. Turn off Remote Desktop and use a long password.", map[string]any{"count": s.FailedSignIns}, "T1110")
	}

	if s.KeysExposed {
		vuln("aegida_keys", "Aegida's own settings can be read by every account on this computer", "medium", "confirmed",
			"Uninstall Aegida and install it again with a new setup link.", nil)
	}

	// --- network
	for _, l := range s.Listeners {
		sev, conf := "medium", "confirmed"
		switch l.Port {
		case 22:
			sev = "low"
		case 1337, 4444, 31337:
			sev, conf = "high", "heuristic"
		}
		what := l.Process
		if what == "" {
			what = "A program"
		}
		f := add("network", fmt.Sprintf("listen:%d", l.Port), fmt.Sprintf("%s accepts connections from the network on port %d", what, l.Port), sev, conf,
			"If nobody set this up on purpose, uninstall or turn off that program.", map[string]any{"port": l.Port, "process": l.Process}, "T1133")
		f.Stable = l.Process
	}
	for _, p := range s.Proxies {
		p.Server, p.Script = scrub(p.Server), scrub(p.Script)
		v := p.Server
		if v == "" {
			v = p.Script
		}
		f := add("network", "proxy:"+strings.ToLower(p.User), "Web traffic is sent through a proxy: "+v, "medium", "heuristic",
			"Normal for some work computers and filters. Otherwise: Settings > Network & internet > Proxy: turn off the script and the manual proxy.", map[string]any{"user": p.User, "server": p.Server, "script": p.Script}, "T1090")
		f.Stable = v
	}
	for _, h := range s.HostsLines {
		sev := "medium"
		if guarded.MatchString(h) {
			sev = "high"
		}
		add("network", "hosts:"+strings.ToLower(h), "Windows is told to send a website somewhere else: "+h, sev, "heuristic",
			`If nobody added it on purpose, remove that line from C:\Windows\System32\drivers\etc\hosts.`, map[string]any{"line": h}, "T1565.001")
	}
	if is(s.Tailscale, false) {
		title := "Tailscale isn't installed"
		if s.TailscaleInstalled {
			title = "Tailscale is off"
		}
		add("network", "tailscale_off", title, "low", "likely", "Open Tailscale and connect. Without it, this computer can't report to Aegida away from home.", nil)
	}

	// --- programs
	software(s, add)
	for _, p := range s.Processes {
		if p.Signature == sigValid || p.Signature == "" {
			continue
		}
		sev := "medium"
		if p.Signature == sigBad || tempOrShared.MatchString(p.Exe) {
			sev = "high"
		}
		f := add("keylogger", "unsigned_userpath:"+normalize(strings.ToLower(p.Exe)), "Running program has no trusted signature: "+p.Name, sev, "heuristic",
			"It runs from a folder any program can write to, where malware usually lands. Small or home-made programs look the same, so find out what it is first.",
			map[string]any{"exe": p.Exe, "signature": p.Signature}, "T1056.001")
		f.Stable = p.Signature
	}
	for _, a := range s.Autostarts {
		autostart(a, add)
	}
	for _, h := range s.Hijacks {
		sev := "high"
		if h.Kind == "debugger" {
			sev = "medium"
		}
		f := add("persistence", "hijack:"+h.Kind+":"+strings.ToLower(h.Name), strings.ToUpper(h.Kind[:1])+h.Kind[1:]+" changed: "+h.Name, sev, "likely",
			"Windows runs this command where it would normally run its own program. Unless you know the tool that did it, treat the computer as infected.",
			map[string]any{"source": h.Source, "cmdline": scrub(h.Command)}, "T1546")
		f.Stable = h.Command
	}
	for _, w := range s.WMIConsumers {
		w = scrub(w)
		add("persistence", "wmi:"+normalize(w), "Hidden command in Windows' event system (WMI)", "high", "likely",
			"Rare in ordinary programs and common in malware that leaves no files. Get it looked at.", map[string]any{"consumer": w}, "T1546.003")
	}
	for _, n := range s.DisguisedFiles {
		add("file", "disguised:"+strings.ToLower(n), "Program disguised as a document: "+n, "high", "likely",
			"Don't open it. Delete it, then empty the Recycle Bin.", map[string]any{"name": n}, "T1036.007")
	}
	return dedupe(out)
}

func windowsVersion(s *Snapshot, now time.Time, vuln func(key, title, severity, confidence, fix string, ev map[string]any, mitre ...string)) {
	home := strings.HasPrefix(s.Edition, "Core") || strings.HasPrefix(s.Edition, "Professional")
	if !s.Client || !home || s.Build == 0 {
		return
	}
	ev := map[string]any{"version": s.DisplayVersion, "build": fmt.Sprintf("%d", s.Build)}
	if s.Build < 19045 {
		vuln("windows_version", "This version of Windows no longer gets security updates", "high", "confirmed",
			"Move to Windows 11, or replace the computer if it can't run it.", ev)
		return
	}
	if s.Build < 22000 { // Windows 10 22H2: free updates for enrolled home PCs run until 2027-10-12
		if now.Format("2006-01-02") > "2027-10-12" {
			vuln("windows_version", "Windows 10 no longer gets security updates", "high", "confirmed", "Move to Windows 11, or replace the computer if it can't run it.", ev)
			return
		}
		days, ok := daysSince(s.LastUpdate, now)
		if ok && days <= 60 {
			vuln("windows_version", "Windows 10 stops getting security updates on October 12, 2027", "low", "confirmed", "It's still being updated. Plan the move to Windows 11 before then.", ev)
		} else {
			vuln("windows_version", "Windows 10 only gets security updates if it's enrolled for extended updates", "medium", "likely",
				"Settings > Windows Update: look for \"Enroll now\" under Extended Security Updates, or move to Windows 11.", ev)
		}
		return
	}
	end, known := endOfUpdates[s.Build]
	if !known {
		return
	}
	left := -1
	if d, ok := daysSince(end, now); ok {
		left = -d
	}
	ev["updates_end"] = end
	switch fix := "Settings > Windows Update > Check for updates, then install the newest Windows 11 version it offers."; {
	case left < 0:
		vuln("windows_version", "Windows 11 "+s.DisplayVersion+" no longer gets security updates", "high", "confirmed", fix, ev)
	case left <= 60:
		vuln("windows_version", "Windows 11 "+s.DisplayVersion+" stops getting security updates on "+end, "low", "confirmed", fix, ev)
	}
}

type adder func(category, key, title, severity, confidence, fix string, ev map[string]any, mitre ...string) *Finding

func software(s *Snapshot, add adder) {
	seen := map[string]bool{}
	for _, n := range s.Software {
		for _, r := range remoteControl {
			if !seen[r.Name] && r.RE.MatchString(n) {
				seen[r.Name] = true
				add("network", "remote_control:"+r.Name, "Remote-control program installed: "+r.Name, "medium", "confirmed",
					"Ask who installed it and why. Phone scammers often ask people to install this kind of program. If nobody in the family uses it, uninstall it.",
					map[string]any{"program": n}, "T1219")
			}
		}
		if m := strings.ToLower(spyware.FindString(n)); m != "" && !seen["spy:"+m] {
			seen["spy:"+m] = true
			add("keylogger", "known:"+m, "Program that records what people type or do: "+n, "high", "likely",
				"Find out who installed it. If it isn't an agreed parental control, uninstall it, then change passwords from another device.", map[string]any{"program": n}, "T1056.001")
		}
	}
}

func autostart(a Autostart, add adder) {
	var reasons []string
	severe := false
	if tempOrShared.MatchString(a.Target) || tempOrShared.MatchString(a.Command) {
		reasons = append(reasons, "runs from a temporary or shared folder")
	}
	if strings.HasPrefix(a.Target, `\\`) {
		reasons = append(reasons, "the program is on another computer")
	}
	if badCommand.MatchString(a.Command) {
		reasons = append(reasons, "the command downloads, decodes or hides something")
	}
	if scriptFile.MatchString(a.Target) && userWritable.MatchString(a.Target) {
		reasons = append(reasons, "it's a script in a folder any program can write to")
	}
	switch a.Signature {
	case sigBad:
		reasons, severe = append(reasons, "its signature "+sigBad), true
	case sigDistrust:
		reasons = append(reasons, "its signature isn't trusted by Windows")
	case sigNone:
		if userWritable.MatchString(a.Target) {
			reasons = append(reasons, "unsigned program in a folder any program can write to")
		}
	}
	sev, conf := "info", "heuristic"
	switch {
	case severe || len(reasons) >= 2:
		sev, conf = "high", "likely"
	case len(reasons) == 1:
		sev = "medium"
	case a.Signature != sigValid:
		sev = "low"
	}
	mitre := map[string]string{"service": "T1543.003", "scheduled task": "T1053.005"}[a.Kind]
	if mitre == "" {
		mitre = "T1547.001"
	}
	fix := ""
	if len(reasons) > 0 {
		fix = "Find out what it is before removing it. If nobody recognizes it, run a full antivirus scan."
	}
	ev := map[string]any{"mechanism": a.Kind, "source": a.Source, "target": a.Target, "cmdline": clip(scrub(a.Command), 1000), "signature": a.Signature, "reasons": reasons}
	if a.User != "" {
		ev["user"] = a.User
	}
	if reasons == nil {
		delete(ev, "reasons")
	}
	f := add("persistence", strings.ToLower(a.Kind+":"+a.User+":"+normalize(a.Name)), "Starts by itself ("+a.Kind+"): "+a.Name, sev, conf, fix, ev, mitre)
	f.Stable = strings.ToLower(a.Command) + "|" + a.Signature
}

var secretArg = regexp.MustCompile(`(?i)((?:password|passwd|pwd|pass|token|secret|api-?key|apikey)["']?(?:\s*[=:]\s*|\s+))("[^"]*"|\S+)|(://[^/\s:@]+:)[^@\s]+(@)`)

// scrub hides passwords and keys that some programs carry in their command line.
func scrub(s string) string { return secretArg.ReplaceAllString(s, "${1}${3}[hidden]${4}") }

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func names(ps []Product) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, p.Name)
	}
	return out
}

func daysSince(day string, now time.Time) (int, bool) {
	t, err := time.ParseInLocation("2006-01-02", day, now.Location())
	if err != nil {
		return 0, false
	}
	return int(now.Sub(t).Hours() / 24), true
}

// dedupe keeps the worst finding for each identity (two versions of one updater, say, share theirs).
func dedupe(in []Finding) []Finding {
	at := map[string]int{}
	var out []Finding
	for _, f := range in {
		k := f.Category + "|" + f.Key
		if i, ok := at[k]; ok {
			if sevRank[f.Severity] > sevRank[out[i].Severity] {
				out[i] = f
			}
			continue
		}
		at[k] = len(out)
		out = append(out, f)
	}
	return out
}
