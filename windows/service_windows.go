package main

import (
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	serviceName = "Aegida"
	// Sent by the window to the service. Windows lets anyone signed in at the computer send these three and nothing else.
	ctlPause, ctlResume, ctlScan = svc.Cmd(128), svc.Cmd(129), svc.Cmd(130)
)

var logger = log.New(os.Stderr, "", log.LstdFlags)

func logf(f string, a ...any) { logger.Printf(f, a...) }

func openLog() {
	p := filepath.Join(stateDir(), "aegida.log")
	if st, err := os.Stat(p); err == nil && st.Size() > 1<<20 {
		os.Rename(p, p+".old")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		logger.SetOutput(f)
	}
}

type service struct{}

func (service) Execute(_ []string, reqs <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	openLog()
	a, err := loadAgent(statePath(), statusPath())
	if err != nil {
		logf("can't start: %v", err)
		return true, 1
	}
	a.Read = readWindows
	logf("aegida %s started", version)
	jobs := make(chan svc.Cmd, 8)
	go work(a, jobs)
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for r := range reqs {
		switch r.Cmd {
		case svc.Interrogate:
			st <- r.CurrentStatus
		case svc.Stop, svc.Shutdown:
			st <- svc.Status{State: svc.StopPending}
			return false, 0
		case ctlPause, ctlResume, ctlScan:
			if r.Cmd == ctlPause {
				a.pausing.Store(true) // takes effect at once, even in the middle of a scan
			}
			select {
			case jobs <- r.Cmd:
			default:
			}
		}
	}
	return false, 0
}

func work(a *Agent, jobs <-chan svc.Cmd) {
	guard := func(f func()) {
		defer func() {
			if r := recover(); r != nil {
				logf("error: %v", r)
			}
		}()
		f()
	}
	a.writeStatus()
	for {
		wait := 60 * time.Second // console asleep, paused or not connected
		guard(func() {
			if a.sync(false) {
				wait = 15 * time.Second
			}
		})
		select {
		case c := <-jobs:
			guard(func() {
				switch c {
				case ctlPause:
					a.pause()
				case ctlResume:
					a.resume()
				case ctlScan:
					a.sync(true)
				}
			})
		case <-time.After(wait):
		}
	}
}

// tell sends one of the three requests to the service; it needs no administrator rights.
func tell(c svc.Cmd) error {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(m)
	h, err := windows.OpenService(m, windows.StringToUTF16Ptr(serviceName), windows.SERVICE_USER_DEFINED_CONTROL)
	if err != nil {
		return err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	return windows.ControlService(h, uint32(c), &st)
}

func serviceRunning() bool {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(m)
	h, err := windows.OpenService(m, windows.StringToUTF16Ptr(serviceName), windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	return windows.QueryServiceStatus(h, &st) == nil && st.CurrentState == windows.SERVICE_RUNNING
}
