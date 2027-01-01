package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const whatItDoes = "Aegida checks this computer's security settings every 6 hours and reports problems to your household's Aegida console.\r\n\r\n" +
	"It reports: Windows and antivirus updates, firewall and sign-in settings, administrator accounts, programs that start by themselves, " +
	"unsigned programs, remote-control programs, and files disguised as documents (by name).\r\n\r\n" +
	"It never reads: messages, email, passwords, web history, what's typed, what's on the screen, or what's inside your files.\r\n\r\n" +
	"It can't change, lock or control anything here. You can see everything it sends, pause it, or uninstall it."

type findingsModel struct {
	walk.TableModelBase
	items []shownFinding
}

func (m *findingsModel) RowCount() int { return len(m.items) }
func (m *findingsModel) Value(row, col int) any {
	if col == 0 {
		return strings.ToUpper(m.items[row].Severity[:1]) + m.items[row].Severity[1:]
	}
	return m.items[row].Title
}

func readStatus() (s Status, ok bool) {
	b, err := os.ReadFile(statusPath())
	return s, err == nil && json.Unmarshal(b, &s) == nil
}

func showWindow() {
	icon, _ := walk.NewIconFromResourceId(1)
	st, ok := readStatus()
	exe, _ := os.Executable()
	running := strings.EqualFold(exe, installedExe())
	if !isInstalled() || !ok || st.Removed || !running {
		if !setupWindow(icon, st, isInstalled() && ok && !st.Removed) {
			return
		}
	}
	statusWindow(icon)
}

// setupWindow connects or updates this computer. True once that worked.
func setupWindow(icon *walk.Icon, st Status, update bool) bool {
	var mw *walk.MainWindow
	var link, name *walk.LineEdit
	var goButton *walk.PushButton
	var busy *walk.Label
	done := false
	host, _ := os.Hostname()
	if st.Host != "" {
		host = st.Host
	}
	title, button := "Set up Aegida on this computer", "Agree and install"
	if update {
		title, button = "Update Aegida on this computer", "Update to version "+version
	}
	run := func() {
		args := []string{"install"}
		if !update {
			l := strings.TrimSpace(link.Text())
			if _, err := parseLink(l); err != nil {
				walk.MsgBox(mw, "Aegida", err.Error(), walk.MsgBoxIconWarning)
				return
			}
			if strings.TrimSpace(name.Text()) == "" {
				walk.MsgBox(mw, "Aegida", "Give this computer a name.", walk.MsgBoxIconWarning)
				return
			}
			args = append(args, "--link", l, "--name", strings.TrimSpace(name.Text()))
		}
		goButton.SetEnabled(false)
		busy.SetText("Installing. Windows may ask for permission…")
		hwnd := uintptr(mw.Handle())
		go func() {
			code, err := runElevated(hwnd, args...) // the installer shows its own errors
			mw.Synchronize(func() {
				goButton.SetEnabled(true)
				busy.SetText("")
				if errors.Is(err, windows.ERROR_CANCELLED) {
					busy.SetText("Not installed: Windows' permission question was answered with No.")
				} else if err != nil {
					walk.MsgBox(mw, "Aegida", "Couldn't start the installer.\n\n"+err.Error(), walk.MsgBoxIconError)
				} else if code == 0 {
					done = true
					mw.Close()
				}
			})
		}()
	}
	err := MainWindow{
		AssignTo: &mw, Title: "Aegida", Icon: icon, Size: Size{Width: 560, Height: 440}, MinSize: Size{Width: 480, Height: 400},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 10}, Font: Font{Family: "Segoe UI", PointSize: 10},
		Children: []Widget{
			Label{Text: title, Font: Font{Family: "Segoe UI", PointSize: 14, Bold: true}},
			TextEdit{Text: whatItDoes, ReadOnly: true, VScroll: true, MinSize: Size{Height: 190}},
			Composite{Visible: !update, Layout: Grid{Columns: 2, MarginsZero: true}, Children: []Widget{
				Label{Text: "Name in Aegida:"}, LineEdit{AssignTo: &name, Text: host, MaxLength: 60},
				Label{Text: "Setup link:"}, LineEdit{AssignTo: &link, CueBanner: "aegida://enroll?…  from + Add agent in the console"},
			}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				Label{AssignTo: &busy}, HSpacer{},
				PushButton{AssignTo: &goButton, Text: button, MinSize: Size{Width: 180}, OnClicked: run},
			}},
		},
	}.Create()
	if err != nil {
		box("Couldn't open the window: "+err.Error(), 0)
		return false
	}
	mw.Run()
	return done
}

func statusWindow(icon *walk.Icon) {
	var mw *walk.MainWindow
	var headline *walk.Label
	var detail, fix *walk.TextEdit // labels don't wrap
	var table *walk.TableView
	var pauseButton, scanButton *walk.PushButton
	model := &findingsModel{}
	var st Status
	shown := ""

	ask := func(c svc.Cmd) {
		if err := tell(c); err != nil {
			walk.MsgBox(mw, "Aegida", "Aegida's background service didn't answer. Restarting the computer usually fixes that.\n\n"+err.Error(), walk.MsgBoxIconWarning)
		}
	}
	refresh := func() {
		s, ok := readStatus()
		alive := serviceRunning()
		if !ok {
			return // being rewritten right now
		}
		st = s
		h, d := describe(s, alive, time.Now())
		if headline.Text() != h {
			headline.SetText(h)
		}
		if detail.Text() != d {
			detail.SetText(d)
		}
		text := "Pause"
		if s.Paused {
			text = "Resume"
		}
		if pauseButton.Text() != text {
			pauseButton.SetText(text)
		}
		pauseButton.SetEnabled(alive && !s.Removed)
		scanButton.SetEnabled(alive && !s.Removed && !s.Paused && !s.Scanning)
		if string(s.Report) != shown {
			shown = string(s.Report)
			model.items = nil
			for _, f := range findingsOf(s.Report) {
				if f.Severity != "info" && f.Severity != "" {
					model.items = append(model.items, f)
				}
			}
			model.PublishRowsReset()
			fix.SetText("Select a line to see what to do about it.")
		}
	}
	err := MainWindow{
		AssignTo: &mw, Title: "Aegida", Icon: icon, Size: Size{Width: 700, Height: 520}, MinSize: Size{Width: 560, Height: 400},
		Layout: VBox{Margins: Margins{Left: 18, Top: 16, Right: 18, Bottom: 16}, Spacing: 10}, Font: Font{Family: "Segoe UI", PointSize: 10},
		Children: []Widget{
			Label{AssignTo: &headline, Text: "Aegida", Font: Font{Family: "Segoe UI", PointSize: 14, Bold: true}},
			TextEdit{AssignTo: &detail, Text: "Reading…", ReadOnly: true, MinSize: Size{Height: 44}, MaxSize: Size{Height: 44}},
			TableView{AssignTo: &table, Model: model, AlternatingRowBG: true, MinSize: Size{Height: 180},
				Columns: []TableViewColumn{{Title: "Severity", Width: 80}, {Title: "What was found", Width: 545}},
				OnCurrentIndexChanged: func() {
					if i := table.CurrentIndex(); i >= 0 && i < len(model.items) {
						t := model.items[i].Evidence.Fix
						if t == "" {
							t = "Nothing to do. It's listed so that Aegida notices if it changes."
						}
						fix.SetText(t)
					}
				}},
			TextEdit{AssignTo: &fix, Text: "Select a line to see what to do about it.", ReadOnly: true, MinSize: Size{Height: 62}, MaxSize: Size{Height: 62}},
			Composite{Layout: HBox{MarginsZero: true}, Children: []Widget{
				PushButton{AssignTo: &scanButton, Text: "Scan now", OnClicked: func() { ask(ctlScan) }},
				PushButton{AssignTo: &pauseButton, Text: "Pause", OnClicked: func() {
					if st.Paused {
						ask(ctlResume)
					} else {
						ask(ctlPause)
					}
				}},
				HSpacer{},
				PushButton{Text: "What it does", OnClicked: func() { showText(mw, icon, "What Aegida does", whatItDoes) }},
				PushButton{Text: "Everything it sent", MinSize: Size{Width: 130}, OnClicked: func() { showText(mw, icon, "The last report, exactly as sent", pretty(st.Report)) }},
				PushButton{Text: "Uninstall", OnClicked: func() {
					if exec.Command(installedExe(), "uninstall").Start() == nil {
						mw.Close()
					}
				}},
			}},
		},
	}.Create()
	if err != nil {
		box("Couldn't open the window: "+err.Error(), 0)
		return
	}
	refresh()
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Second):
				mw.Synchronize(refresh)
			}
		}
	}()
	mw.Run()
	close(stop)
}

func describe(s Status, alive bool, now time.Time) (headline, detail string) {
	when := func(ms int64) string {
		if ms == 0 {
			return "never"
		}
		return time.UnixMilli(ms).Format("Jan 2, 3:04 PM")
	}
	detail = fmt.Sprintf("Connected as \"%s\". Last scan: %s. Last contact with Aegida's computer: %s.", s.Host, when(s.Scanned), when(s.Contact))
	switch {
	case s.Removed:
		return "Disconnected by the Aegida console", "Nothing is checked or sent. Uninstall Aegida, or open the installer again with a new setup link."
	case !alive:
		return "Aegida isn't running", "Its background service has stopped. Restart the computer; if that doesn't help, run the installer again."
	case s.Paused:
		return "Paused", "Nothing is checked or sent until someone presses Resume."
	case s.Scanning:
		return "Checking this computer…", detail
	case s.Error != "":
		return "Waiting for Aegida's computer", s.Error + " The newest report is kept and sent later."
	}
	return "Aegida is on", detail
}

func pretty(r json.RawMessage) string {
	if len(r) == 0 {
		return "Nothing has been sent yet."
	}
	var v any
	if json.Unmarshal(r, &v) != nil {
		return string(r)
	}
	b, _ := json.MarshalIndent(v, "", "    ")
	return strings.ReplaceAll(string(b), "\n", "\r\n")
}

func showText(owner walk.Form, icon *walk.Icon, title, text string) {
	var dlg *walk.Dialog
	var te *walk.TextEdit
	if (Dialog{AssignTo: &dlg, Title: title, Icon: icon, Size: Size{Width: 640, Height: 480}, MinSize: Size{Width: 400, Height: 300}, Layout: VBox{},
		Font:     Font{Family: "Segoe UI", PointSize: 10},
		Children: []Widget{TextEdit{AssignTo: &te, Text: text, ReadOnly: true, VScroll: true, MaxLength: 1 << 24}}}).Create(owner) != nil {
		return
	}
	dlg.Starting().Attach(func() { dlg.Synchronize(func() { te.SetTextSelection(0, 0) }) }) // otherwise it opens with everything selected
	dlg.Run()
}
