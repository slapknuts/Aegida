package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	cv     = `SOFTWARE\Microsoft\Windows\CurrentVersion`
	cvNT   = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	ccs    = `SYSTEM\CurrentControlSet`
	roAll  = registry.QUERY_VALUE | registry.ENUMERATE_SUB_KEYS
	maxRun = 4 * time.Minute
)

type userInfo struct{ sid, name, home string }

// readWindows only reads. The checks that need PowerShell are in checks.ps1, installed next to the program.
func readWindows() *Snapshot {
	s := &Snapshot{}
	users := usersOnDisk(s)
	step := func(name string, f func() error) {
		defer func() {
			if r := recover(); r != nil {
				s.fail(name, fmt.Errorf("%v", r))
			}
		}()
		if err := f(); err != nil {
			s.fail(name, err)
		}
	}
	step("windows_version", func() error { return readVersion(s) })
	step("settings", func() error { readSettings(s); return nil })
	step("own_settings", func() error { return checkOwnFolder(s) })
	step("autostart", func() error { readRunKeys(s, users); readStartupFolders(s, users); return nil })
	step("services", func() error { return readServices(s) })
	step("logon_hooks", func() error { readHijacks(s); return nil })
	step("programs", func() error { readPrograms(s, users); return nil })
	step("processes", func() error { return readProcesses(s) })
	step("hosts_file", func() error { return readHosts(s) })
	step("tailscale", func() error { return readTailscale(s) })
	step("downloads", func() error { readDisguised(s, users); return nil })
	step(psCheck, func() error { return runChecks(s) })
	step("signatures", func() error {
		cache := map[string]string{}
		sig := func(p string) string {
			k := strings.ToLower(p)
			if _, ok := cache[k]; !ok {
				cache[k] = signature(p)
			}
			return cache[k]
		}
		for i := range s.Autostarts {
			a := &s.Autostarts[i]
			if a.Target == "" {
				a.Target = resolveExe(expandFor(a.Command, homeOf(users, a.User)))
			}
			a.Signature = sig(a.Target)
		}
		for i := range s.Processes {
			s.Processes[i].Signature = sig(s.Processes[i].Exe)
		}
		return nil
	})
	return s
}

// ---------------------------------------------------------------- registry helpers

func openKey(root registry.Key, path string) (registry.Key, bool) {
	k, err := registry.OpenKey(root, path, roAll|registry.WOW64_64KEY)
	return k, err == nil
}

func regStr(root registry.Key, path, name string) string {
	k, ok := openKey(root, path)
	if !ok {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue(name)
	return v
}

func regInt(root registry.Key, path, name string) (int, bool) {
	k, ok := openKey(root, path)
	if !ok {
		return 0, false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(name)
	return int(v), err == nil
}

func keyExists(root registry.Key, path string) bool {
	k, ok := openKey(root, path)
	if ok {
		k.Close()
	}
	return ok
}

func eachSubkey(root registry.Key, path string, f func(name string)) {
	k, ok := openKey(root, path)
	if !ok {
		return
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	for _, n := range names {
		f(n)
	}
}

func ptr(b bool) *bool { return &b }

// ---------------------------------------------------------------- reads

func usersOnDisk(s *Snapshot) (out []userInfo) {
	eachSubkey(registry.LOCAL_MACHINE, cvNT+`\ProfileList`, func(sid string) {
		if !strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasPrefix(sid, "S-1-12-1-") {
			return
		}
		home := expandFor(regStr(registry.LOCAL_MACHINE, cvNT+`\ProfileList\`+sid, "ProfileImagePath"), "")
		if home != "" {
			out = append(out, userInfo{sid, filepath.Base(home), home})
		}
	})
	return
}

func homeOf(users []userInfo, name string) string {
	name = name[strings.LastIndex(name, `\`)+1:]
	for _, u := range users {
		if strings.EqualFold(u.name, name) || u.sid == name {
			return u.home
		}
	}
	return ""
}

func readVersion(s *Snapshot) error {
	hk := registry.LOCAL_MACHINE
	s.Product, s.Edition = regStr(hk, cvNT, "ProductName"), regStr(hk, cvNT, "EditionID")
	s.DisplayVersion = regStr(hk, cvNT, "DisplayVersion")
	s.Client = !strings.EqualFold(regStr(hk, cvNT, "InstallationType"), "Server")
	fmt.Sscan(regStr(hk, cvNT, "CurrentBuildNumber"), &s.Build)
	s.UBR, _ = regInt(hk, cvNT, "UBR")
	if s.Build == 0 {
		return errors.New("no build number in the registry")
	}
	return nil
}

func readSettings(s *Snapshot) {
	hk := registry.LOCAL_MACHINE
	flag := func(path, name string, on int) *bool {
		if v, ok := regInt(hk, path, name); ok {
			return ptr(v == on)
		}
		return nil
	}
	s.UAC = flag(cv+`\Policies\System`, "EnableLUA", 1)
	s.SecureBoot = flag(ccs+`\Control\SecureBoot\State`, "UEFISecureBootEnabled", 1)
	s.RDP = flag(ccs+`\Control\Terminal Server`, "fDenyTSConnections", 0)
	s.NLA = flag(ccs+`\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", 1)
	s.RebootPending = keyExists(hk, cv+`\WindowsUpdate\Auto Update\RebootRequired`)
	no, _ := regInt(hk, `SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`, "NoAutoUpdate")
	start, _ := regInt(hk, ccs+`\Services\wuauserv`, "Start")
	s.UpdatesOff = no == 1 || start == 4
	if k, ok := openKey(hk, cvNT+`\Winlogon`); ok {
		defer k.Close()
		auto, _, _ := k.GetStringValue("AutoAdminLogon")
		if auto == "1" { // only whether a password is there; its value is never read
			_, _, err := k.GetValue("DefaultPassword", nil)
			s.SavedLogonPassword = err == nil
		}
	}
}

// checkOwnFolder makes sure the installer's protection of the token and signing key really took hold.
func checkOwnFolder(s *Snapshot) error {
	sd, err := windows.GetNamedSecurityInfo(statePath(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	acl := sd.String()
	for _, who := range []string{"WD", "BU", "AU", "IU"} { // everyone, users, signed-in users
		if strings.Contains(acl, ";;;"+who+")") {
			s.KeysExposed = true
		}
	}
	return nil
}

func readRunKeys(s *Snapshot, users []userInfo) {
	read := func(root registry.Key, prefix, show string, u userInfo) {
		for _, sub := range []string{cv + `\Run`, cv + `\RunOnce`, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`} {
			k, ok := openKey(root, prefix+sub)
			if !ok {
				continue
			}
			names, _ := k.ReadValueNames(-1)
			for _, n := range names {
				v, _, err := k.GetStringValue(n)
				if err != nil || v == "" {
					continue
				}
				s.Autostarts = append(s.Autostarts, Autostart{Kind: "sign-in program", Name: n, Source: show + `\` + sub, Command: v,
					Target: resolveExe(expandFor(v, u.home)), User: u.name})
			}
			k.Close()
		}
		if k, ok := openKey(root, prefix+cv+`\Internet Settings`); ok {
			defer k.Close()
			p := Proxy{User: u.name}
			if on, _, _ := k.GetIntegerValue("ProxyEnable"); on == 1 {
				p.Server, _, _ = k.GetStringValue("ProxyServer")
			}
			p.Script, _, _ = k.GetStringValue("AutoConfigURL")
			if p.Server != "" || p.Script != "" {
				s.Proxies = append(s.Proxies, p)
			}
		}
	}
	read(registry.LOCAL_MACHINE, "", "HKLM", userInfo{})
	for _, u := range users { // only people signed in right now have their settings loaded
		if keyExists(registry.USERS, u.sid) {
			read(registry.USERS, u.sid+`\`, "HKCU", u)
		}
	}
}

func readStartupFolders(s *Snapshot, users []userInfo) {
	const tail = `Microsoft\Windows\Start Menu\Programs\Startup`
	dirs := map[string]string{filepath.Join(os.Getenv("ProgramData"), tail): ""}
	for _, u := range users {
		dirs[filepath.Join(u.home, `AppData\Roaming`, tail)] = u.name
	}
	for d, user := range dirs {
		es, _ := os.ReadDir(d)
		for _, e := range es {
			if e.IsDir() || strings.EqualFold(e.Name(), "desktop.ini") {
				continue
			}
			p := filepath.Join(d, e.Name())
			target := p
			if strings.EqualFold(filepath.Ext(p), ".lnk") {
				if t := shortcutTarget(p); t != "" {
					target = t
				}
			}
			s.Autostarts = append(s.Autostarts, Autostart{Kind: "startup folder", Name: e.Name(), Source: d, Command: target, Target: target, User: user})
		}
	}
}

func readServices(s *Snapshot) error {
	k, ok := openKey(registry.LOCAL_MACHINE, ccs+`\Services`)
	if !ok {
		return errors.New("can't read the list of services")
	}
	k.Close()
	win := strings.ToLower(windowsDir()) + `\`
	eachSubkey(registry.LOCAL_MACHINE, ccs+`\Services`, func(n string) {
		if strings.EqualFold(n, serviceName) {
			return
		}
		path := ccs + `\Services\` + n
		typ, _ := regInt(registry.LOCAL_MACHINE, path, "Type")
		start, _ := regInt(registry.LOCAL_MACHINE, path, "Start")
		// 0x30: ordinary services, not drivers. 0x80: per-session copies of a service that is already listed. 4: disabled
		if typ&0x30 == 0 || typ&0x80 != 0 || start == 4 {
			return
		}
		cmd := regStr(registry.LOCAL_MACHINE, path, "ImagePath")
		exe := resolveExe(expandFor(cmd, ""))
		if dll := expandFor(regStr(registry.LOCAL_MACHINE, path+`\Parameters`, "ServiceDll"), ""); dll != "" &&
			strings.EqualFold(filepath.Base(exe), "svchost.exe") {
			cmd, exe = dll, dll
		}
		if exe == "" || strings.HasPrefix(strings.ToLower(exe), win) && !tempOrShared.MatchString(exe) && !badCommand.MatchString(cmd) {
			return // part of Windows
		}
		s.Autostarts = append(s.Autostarts, Autostart{Kind: "service", Name: n, Source: "Services", Command: cmd, Target: exe})
	})
	return nil
}

func readHijacks(s *Snapshot) {
	hk := registry.LOCAL_MACHINE
	hook := func(kind, name, source, value string) {
		s.Hijacks = append(s.Hijacks, Autostart{Kind: kind, Name: name, Source: source, Command: value})
	}
	sys := strings.ToLower(windowsDir()) + `\system32\`
	if v := regStr(hk, cvNT+`\Winlogon`, "Shell"); v != "" && !strings.EqualFold(strings.TrimSpace(v), "explorer.exe") {
		hook("sign-in shell", "Shell", `HKLM\`+cvNT+`\Winlogon`, v)
	}
	if v := regStr(hk, cvNT+`\Winlogon`, "Userinit"); v != "" {
		switch strings.TrimRight(strings.ToLower(strings.TrimSpace(expandFor(v, ""))), ", ") {
		case sys + "userinit.exe", "userinit.exe", "userinit":
		default:
			hook("sign-in program", "Userinit", `HKLM\`+cvNT+`\Winlogon`, v)
		}
	}
	const ifeo = cvNT + `\Image File Execution Options`
	eachSubkey(hk, ifeo, func(n string) {
		if v := regStr(hk, ifeo+`\`+n, "Debugger"); v != "" {
			kind := "debugger"
			switch strings.ToLower(n) { // reachable from the lock screen without signing in
			case "sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe":
				kind = "lock-screen tool"
			}
			hook(kind, n, `HKLM\`+ifeo, v)
		}
	})
	if on, _ := regInt(hk, cvNT+`\Windows`, "LoadAppInit_DLLs"); on == 1 {
		if v := strings.TrimSpace(regStr(hk, cvNT+`\Windows`, "AppInit_DLLs")); v != "" {
			hook("library loaded into every program", "AppInit_DLLs", `HKLM\`+cvNT+`\Windows`, v)
		}
	}
}

func readPrograms(s *Snapshot, users []userInfo) {
	read := func(root registry.Key, path string) {
		eachSubkey(root, path, func(n string) {
			if v := regStr(root, path+`\`+n, "DisplayName"); v != "" {
				s.Software = append(s.Software, v)
			}
		})
	}
	read(registry.LOCAL_MACHINE, cv+`\Uninstall`)
	read(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`)
	for _, u := range users {
		read(registry.USERS, u.sid+`\`+cv+`\Uninstall`)
	}
	eachSubkey(registry.LOCAL_MACHINE, ccs+`\Services`, func(n string) {
		if strings.EqualFold(n, "Tailscale") {
			s.TailscaleInstalled = true
		}
		s.Software = append(s.Software, n)
	})
}

func readProcesses(s *Snapshot) error {
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	e := windows.ProcessEntry32{}
	e.Size = uint32(unsafe.Sizeof(e))
	seen := map[string]bool{}
	for err = windows.Process32First(h, &e); err == nil; err = windows.Process32Next(h, &e) {
		name := windows.UTF16ToString(e.ExeFile[:])
		s.Software = append(s.Software, name)
		exe := processPath(e.ProcessID)
		if exe == "" || seen[exe] || !userWritable.MatchString(exe) || isDefender(exe) {
			continue
		}
		seen[exe] = true
		s.Processes = append(s.Processes, Process{Name: name, Exe: exe})
	}
	return nil
}

func isDefender(p string) bool { // Defender updates itself inside a folder only the system can write to
	return strings.HasPrefix(strings.ToLower(p), strings.ToLower(os.Getenv("ProgramData"))+`\microsoft\windows defender\`)
}

func processPath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 2048)
	n := uint32(len(buf))
	if windows.QueryFullProcessImageName(h, 0, &buf[0], &n) != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

var quietHosts = regexp.MustCompile(`(?i)(docker\.internal|\.ts\.net|\.local|^localhost)$`)

func readHosts(s *Snapshot) error {
	b, err := os.ReadFile(windowsDir() + `\System32\drivers\etc\hosts`)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, l := range strings.Split(string(b), "\n") {
		l, _, _ = strings.Cut(l, "#")
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		blocks := strings.HasPrefix(f[0], "127.") || f[0] == "0.0.0.0" || strings.HasPrefix(f[0], "::")
		for _, n := range f[1:] {
			// a blocked ad site is fine; a blocked antivirus or update site isn't
			if quietHosts.MatchString(n) || blocks && !guarded.MatchString(n) {
				continue
			}
			if len(s.HostsLines) < 50 {
				s.HostsLines = append(s.HostsLines, f[0]+" "+n)
			}
		}
	}
	return nil
}

func readTailscale(s *Snapshot) error {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	_, ts, _ := net.ParseCIDR("100.64.0.0/10")
	up := false
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && ts.Contains(n.IP) {
			up = true
		}
	}
	s.Tailscale = &up
	return nil
}

var disguised = regexp.MustCompile(`(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk|msi)$`)

// readDisguised looks only at file names, two folders deep, and keeps only names like "invoice.pdf.exe".
func readDisguised(s *Snapshot, users []userInfo) {
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		es, _ := os.ReadDir(dir)
		for _, e := range es {
			if e.IsDir() && depth > 0 {
				walk(filepath.Join(dir, e.Name()), depth-1)
			} else if disguised.MatchString(e.Name()) && len(s.DisguisedFiles) < 50 &&
				// an ordinary shortcut to a document on the desktop is really called "letter.docx.lnk"
				!(strings.EqualFold(filepath.Ext(e.Name()), ".lnk") && strings.Contains(strings.ToLower(dir), `\desktop`)) {
				s.DisguisedFiles = append(s.DisguisedFiles, e.Name())
			}
		}
	}
	for _, u := range users {
		for _, d := range []string{"Downloads", "Desktop", `OneDrive\Desktop`} {
			walk(filepath.Join(u.home, d), 2)
		}
	}
}

func runChecks(s *Snapshot) error {
	ctx, cancel := context.WithTimeout(context.Background(), maxRun)
	defer cancel()
	c := exec.CommandContext(ctx, windowsDir()+`\System32\WindowsPowerShell\v1.0\powershell.exe`, "-NoLogo", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass", "-File", filepath.Join(installDir(), "checks.ps1"))
	c.SysProcAttr = &windows.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.BELOW_NORMAL_PRIORITY_CLASS}
	c.WaitDelay = 5 * time.Second
	var stderr strings.Builder
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil && len(out) == 0 {
		return fmt.Errorf("%w %s", err, clip(stderr.String(), 150))
	}
	return s.mergeChecks(out)
}

// ---------------------------------------------------------------- paths and signatures

func windowsDir() string {
	d, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return `C:\Windows`
	}
	return d
}

var envRef = regexp.MustCompile(`%([^%]+)%`)

// expandFor fills in %NAMES% as the given user would see them; the service itself runs as the system account.
func expandFor(cmd, home string) string {
	return envRef.ReplaceAllStringFunc(cmd, func(m string) string {
		switch n := strings.ToUpper(m[1 : len(m)-1]); {
		case home != "" && n == "USERPROFILE":
			return home
		case home != "" && n == "APPDATA":
			return home + `\AppData\Roaming`
		case home != "" && n == "LOCALAPPDATA":
			return home + `\AppData\Local`
		case home != "" && (n == "TEMP" || n == "TMP"):
			return home + `\AppData\Local\Temp`
		case n == "SYSTEMROOT" || n == "WINDIR":
			return windowsDir()
		default:
			if v := os.Getenv(n); v != "" {
				return v
			}
			return m
		}
	})
}

var exeRE = regexp.MustCompile(`(?i)^(.+?\.(exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|scr|com))(\s|,|$)`)

// resolveExe finds the program in a command line: quoted, with spaces, or just a name on the system path.
func resolveExe(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}
	exe := ""
	if cmd[0] == '"' {
		exe, _, _ = strings.Cut(cmd[1:], `"`)
	} else if m := exeRE.FindStringSubmatch(cmd); m != nil {
		exe = m[1]
	} else {
		exe, _, _ = strings.Cut(cmd, " ")
	}
	low := strings.ToLower(exe)
	switch {
	case strings.HasPrefix(low, `\??\`):
		exe = exe[4:]
	case strings.HasPrefix(low, `\systemroot\`):
		exe = windowsDir() + exe[len(`\systemroot`):]
	case strings.HasPrefix(low, `system32\`):
		exe = windowsDir() + `\` + exe
	}
	if !strings.ContainsAny(exe, `\/`) {
		n := exe
		if filepath.Ext(n) == "" {
			n += ".exe"
		}
		for _, d := range []string{`\System32\`, `\`, `\System32\WindowsPowerShell\v1.0\`} {
			if _, err := os.Stat(windowsDir() + d + n); err == nil {
				return windowsDir() + d + n
			}
		}
	}
	return exe
}

// signature asks Windows whether a program is signed by someone it trusts. "" when there's nothing to check.
// Windows' own files are signed through a catalog instead, which this call doesn't look at.
func signature(path string) string {
	if path == "" || scriptFile.MatchString(path) && !strings.HasSuffix(strings.ToLower(path), ".scr") {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(path), strings.ToLower(windowsDir())+`\`) && !tempOrShared.MatchString(path) {
		return sigValid
	}
	if strings.HasPrefix(path, `\\`) { // never reach out to another computer as the system account
		return ""
	}
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	fi := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p16}
	d := &windows.WinTrustData{Size: uint32(unsafe.Sizeof(windows.WinTrustData{})), UIChoice: windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE, StateAction: windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(fi), ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL}
	const noWindow = windows.HWND(^uintptr(0))
	err = windows.WinVerifyTrustEx(noWindow, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, d)
	d.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(noWindow, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, d)
	var code windows.Errno
	switch {
	case err == nil:
		return sigValid
	case errors.As(err, &code) && (uint32(code) == 0x800B0100 || uint32(code) == 0x800B0003 || uint32(code) == 0x800B0001):
		return sigNone
	case errors.As(err, &code) && uint32(code) == 0x80096010:
		return sigBad
	}
	return sigDistrust
}
