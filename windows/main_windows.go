package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const usage = `aegida.exe                                    open the window
aegida.exe install --link LINK [--name NAME]  install and connect
aegida.exe install                            update a connected computer
aegida.exe uninstall

--quiet shows no messages; the exit code is 0 if it worked.`

func box(text string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(strings.ReplaceAll(text, "\x00", ""))
	return win.MessageBox(0, t, windows.StringToUTF16Ptr("Aegida"), flags|win.MB_SETFOREGROUND)
}

func main() {
	args := os.Args[1:]
	quiet := slices.Contains(args, "--quiet")
	opt := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	cmd := ""
	if len(args) > 0 {
		cmd = args[0]
	}
	finish := func(err error, done string) {
		if err != nil {
			if !quiet {
				box(err.Error(), win.MB_OK|win.MB_ICONERROR)
			}
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if !quiet && done != "" {
			box(done, win.MB_OK|win.MB_ICONINFORMATION)
		}
		os.Exit(0)
	}
	elevate := func() {
		if isElevated() {
			return
		}
		code, err := runElevated(0, args...)
		if err != nil {
			finish(fmt.Errorf("This needs an administrator's permission.\n\nDetail: %w", err), "")
		}
		os.Exit(int(code))
	}

	switch cmd {
	case "":
		showWindow()
	case "service":
		if err := svc.Run(serviceName, service{}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "install":
		elevate()
		name := opt("--name")
		if name == "" {
			name, _ = os.Hostname()
		}
		finish(install(opt("--link"), name), "")
	case "uninstall":
		if !quiet && slices.Index(args, "--yes") < 0 {
			if box("Remove Aegida from this computer?\n\nIt stops checking right away. What it already reported stays in the Aegida console until its owner deletes it there.",
				win.MB_YESNO|win.MB_ICONQUESTION) != win.IDYES {
				os.Exit(1)
			}
			args = append(args, "--yes")
		}
		elevate()
		finish(uninstall(), "Aegida was removed from this computer.")
	default:
		box(usage, win.MB_OK)
		os.Exit(2)
	}
}
