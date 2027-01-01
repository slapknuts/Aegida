//go:build !windows

package main

// Test harness: the agent's own code (all but the window, the installer and the Windows reads) driven over stdin by
// tests/windows_e2e.py. Each line is a JSON array [command, args...]; each reply is one JSON object.
import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

func logf(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }

func main() {
	a, err := loadAgent(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	snap := &Snapshot{}
	a.Read = func() *Snapshot { return snap }
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(nil, 1<<22)
	for in.Scan() {
		var c []json.RawMessage
		if err := json.Unmarshal(in.Bytes(), &c); err != nil {
			panic(err)
		}
		str := func(i int) (s string) { json.Unmarshal(c[i], &s); return }
		var skew int64
		r := map[string]any{}
		switch str(0) {
		case "enroll":
			l, err := parseLink(str(1))
			if err == nil {
				err = a.enroll(l, str(2))
			}
			if err != nil {
				r["error"] = err.Error()
			}
		case "snapshot":
			snap = &Snapshot{}
			if err := json.Unmarshal(c[1], snap); err != nil {
				panic(err)
			}
			if len(c) > 2 {
				if err := snap.mergeChecks(c[2]); err != nil {
					snap.fail(psCheck, err)
				}
			}
		case "sync":
			var force bool
			json.Unmarshal(c[1], &force)
			json.Unmarshal(c[2], &skew)
			a.Now = func() time.Time { return time.Now().Add(time.Duration(skew) * time.Second) }
			r["ok"] = a.sync(force)
			a.Now = time.Now
		case "handle":
			var cmd command
			json.Unmarshal(c[1], &cmd)
			r["result"] = a.handle(cmd)
		case "console":
			a.S.Console = str(1)
		case "pause":
			a.pause()
		case "resume":
			a.resume()
		case "reload":
			read := a.Read
			if a, err = loadAgent(os.Args[1], os.Args[2]); err != nil {
				panic(err)
			}
			a.Read = read
		}
		r["enrolled"], r["paused"], r["removed"], r["last_error"] = a.enrolled(), a.S.Paused, a.S.Removed, a.S.Error
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
	}
}
