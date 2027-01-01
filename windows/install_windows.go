package main

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

//go:embed checks.ps1
var checksScript []byte

const uninstallKey = cv + `\Uninstall\Aegida`

// Everything lives in Program Files, which only administrators can write to, so no other program can swap the
// service's files or plant a folder there first.
func installDir() string {
	p, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		p = `C:\Program Files`
	}
	return filepath.Join(p, "Aegida")
}
func stateDir() string     { return filepath.Join(installDir(), "state") }
func statePath() string    { return filepath.Join(stateDir(), "agent.json") }
func statusPath() string   { return filepath.Join(installDir(), "status.json") }
func installedExe() string { return filepath.Join(installDir(), "aegida.exe") }

func shortcutPath() string {
	p, err := windows.KnownFolderPath(windows.FOLDERID_CommonPrograms, 0)
	if err != nil {
		p = filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs`)
	}
	return filepath.Join(p, "Aegida.lnk")
}

func isInstalled() bool {
	_, err := os.Stat(installedExe())
	return err == nil
}

// install needs administrator rights. link may be empty when updating a connected computer.
func install(link, name string) (err error) {
	var l SetupLink
	if link != "" {
		if l, err = parseLink(link); err != nil {
			return err
		}
	}
	fresh := !isInstalled()
	if fresh && link == "" {
		return errors.New("Paste the setup link from the Aegida console first.")
	}
	if err := os.MkdirAll(stateDir(), 0o755); err != nil {
		return err
	}
	// the token and signing key: SYSTEM and administrators only, whatever the parent folder allows
	if err := setACL(stateDir(), windows.SE_FILE_OBJECT, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"); err != nil {
		return fmt.Errorf("protecting Aegida's settings: %w", err)
	}
	a, err := loadAgent(statePath(), statusPath())
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if err := stopService(m); err != nil {
		return err
	}
	if link != "" {
		if err := a.enroll(l, name); err != nil {
			if fresh {
				os.RemoveAll(installDir())
			} else {
				startService(m)
			}
			return err
		}
	} else if !a.enrolled() {
		return errors.New("This computer isn't connected. Paste a new setup link from the Aegida console.")
	}
	if err := replaceExe(); err != nil {
		return fmt.Errorf("copying the program: %w", err)
	}
	if err := os.WriteFile(filepath.Join(installDir(), "checks.ps1"), checksScript, 0o644); err != nil {
		return err
	}
	if err := ensureService(m); err != nil {
		return fmt.Errorf("adding the background service: %w", err)
	}
	if err := makeShortcut(shortcutPath(), installedExe()); err != nil {
		logf("Start menu entry: %v", err) // the program works without it
	}
	if err := registerUninstall(); err != nil {
		return err
	}
	return startService(m)
}

func setACL(object string, kind windows.SE_OBJECT_TYPE, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	var info windows.SECURITY_INFORMATION = windows.DACL_SECURITY_INFORMATION
	if kind == windows.SE_FILE_OBJECT {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(object, kind, info, nil, nil, dacl, nil)
}

// replaceExe works while the old program is running: Windows allows renaming it, not overwriting it.
func replaceExe() error {
	src, err := os.Executable()
	if err != nil {
		return err
	}
	dst := installedExe()
	if strings.EqualFold(src, dst) {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if e := out.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err := discard(dst); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// discard moves a possibly running file out of the way and deletes it, at the next restart if need be.
func discard(p string) error {
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	old := fmt.Sprintf("%s.old-%d", p, time.Now().UnixNano())
	if err := os.Rename(p, old); err != nil {
		return err
	}
	if os.Remove(old) != nil {
		return deleteAtRestart(old)
	}
	return nil
}

func deleteAtRestart(p string) error {
	return windows.MoveFileEx(windows.StringToUTF16Ptr(p), nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func ensureService(m *mgr.Mgr) error {
	cfg := mgr.Config{DisplayName: "Aegida security check", StartType: mgr.StartAutomatic,
		Description: "Checks this computer's security settings and reports problems to your household's Aegida console. Open Aegida from the Start menu to see what it reports, or to pause it."}
	s, err := m.OpenService(serviceName)
	if err != nil {
		if s, err = m.CreateService(serviceName, installedExe(), cfg, "service"); err != nil {
			return err
		}
	}
	defer s.Close()
	late := uint32(1) // start a little after sign-in instead of slowing it down; fine if it can't be set
	windows.ChangeServiceConfig2(s.Handle, windows.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, (*byte)(unsafe.Pointer(&late)))
	s.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Minute}}, 86400)
	// Windows' usual rights for a service; CR for IU lets whoever is signed in use Pause, Resume and Scan now
	return setACL(serviceName, windows.SE_SERVICE,
		"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)")
}

func stopService(m *mgr.Mgr) error {
	s, err := m.OpenService(serviceName)
	if err != nil {
		return nil // not installed yet
	}
	defer s.Close()
	s.Control(svc.Stop)
	for i := 0; i < 100; i++ {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("The old version didn't stop. Restart the computer and try again.")
}

func startService(m *mgr.Mgr) error {
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the background service: %w", err)
	}
	for i := 0; i < 100; i++ {
		if st, err := s.Query(); err == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("The background service didn't start. Its log is in " + stateDir())
}

func registerUninstall() error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallKey, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	defer k.Close()
	q := `"` + installedExe() + `"`
	for n, v := range map[string]string{"DisplayName": "Aegida", "DisplayVersion": version, "Publisher": "Aegida (home network)",
		"DisplayIcon": installedExe(), "InstallLocation": installDir(), "UninstallString": q + " uninstall", "QuietUninstallString": q + " uninstall --quiet"} {
		if err := k.SetStringValue(n, v); err != nil {
			return err
		}
	}
	k.SetDWordValue("NoModify", 1)
	return k.SetDWordValue("NoRepair", 1)
}

// uninstall removes everything install put there, including the token and all saved reports.
func uninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if err := stopService(m); err != nil {
		return err
	}
	if s, err := m.OpenService(serviceName); err == nil {
		err = s.Delete()
		s.Close()
		if err != nil {
			return err
		}
	}
	os.Remove(shortcutPath())
	registry.DeleteKey(registry.LOCAL_MACHINE, uninstallKey)
	if err := os.RemoveAll(stateDir()); err != nil {
		return err
	}
	es, _ := os.ReadDir(installDir())
	for _, e := range es {
		if err := discard(filepath.Join(installDir(), e.Name())); err != nil {
			return err
		}
	}
	if os.Remove(installDir()) != nil {
		deleteAtRestart(installDir()) // still holds this running program
	}
	return nil
}

// ---------------------------------------------------------------- shortcuts

func withShell(f func(shell *ole.IDispatch) error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := ole.CoInitializeEx(0, ole.COINIT_APARTMENTTHREADED); err == nil || isSFalse(err) {
		defer ole.CoUninitialize()
	}
	u, err := oleutil.CreateObject("WScript.Shell")
	if err != nil {
		return err
	}
	defer u.Release()
	d, err := u.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return err
	}
	defer d.Release()
	return f(d)
}

func isSFalse(err error) bool {
	var e *ole.OleError
	return errors.As(err, &e) && e.Code() == 1
}

func makeShortcut(path, target string) error {
	return withShell(func(sh *ole.IDispatch) error {
		v, err := oleutil.CallMethod(sh, "CreateShortcut", path)
		if err != nil {
			return err
		}
		l := v.ToIDispatch()
		defer l.Release()
		if _, err := oleutil.PutProperty(l, "TargetPath", target); err != nil {
			return err
		}
		oleutil.PutProperty(l, "Description", "See what Aegida checks on this computer")
		_, err = oleutil.CallMethod(l, "Save")
		return err
	})
}

func shortcutTarget(path string) (target string) {
	withShell(func(sh *ole.IDispatch) error {
		v, err := oleutil.CallMethod(sh, "CreateShortcut", path)
		if err != nil {
			return err
		}
		l := v.ToIDispatch()
		defer l.Release()
		if t, err := oleutil.GetProperty(l, "TargetPath"); err == nil {
			target = t.ToString()
			t.Clear()
		}
		return nil
	})
	return
}

// ---------------------------------------------------------------- administrator rights

func isElevated() bool { return windows.GetCurrentProcessToken().IsElevated() }

type shellExecuteInfo struct {
	size, mask              uint32
	hwnd                    uintptr
	verb, file, params, dir *uint16
	show                    int32
	instApp, idList         uintptr
	class                   *uint16
	keyClass                uintptr
	hotKey                  uint32
	icon, process           uintptr
}

// runElevated starts this program again with administrator rights (Windows asks) and waits for it to finish.
func runElevated(hwnd uintptr, args ...string) (exit uint32, err error) {
	exe, err := os.Executable()
	if err != nil {
		return 1, err
	}
	for i := range args {
		args[i] = windows.EscapeArg(args[i])
	}
	si := shellExecuteInfo{mask: 0x40 /* SEE_MASK_NOCLOSEPROCESS */, hwnd: hwnd, verb: windows.StringToUTF16Ptr("runas"),
		file: windows.StringToUTF16Ptr(exe), params: windows.StringToUTF16Ptr(strings.Join(args, " ")), show: windows.SW_SHOWNORMAL}
	si.size = uint32(unsafe.Sizeof(si))
	if r, _, e := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&si))); r == 0 {
		return 1, e
	}
	if si.process == 0 {
		return 1, errors.New("Windows didn't start the installer")
	}
	h := windows.Handle(si.process)
	defer windows.CloseHandle(h)
	windows.WaitForSingleObject(h, windows.INFINITE)
	err = windows.GetExitCodeProcess(h, &exit)
	return exit, err
}
