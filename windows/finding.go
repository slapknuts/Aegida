package main

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"time"
)

// Finding has the shape the console's /api/agent/report expects (aegida_agent/model.py).
type Finding struct {
	Category, Key, Title, Severity, Confidence string
	Evidence                                   map[string]any
	Mitre                                      []string
	Stable                                     string // with key and severity, decides whether an item changed since the baseline
}

var sevRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// Version numbers and GUIDs change at every update of an ordinary program; they must not make it look new.
var volatileText = regexp.MustCompile(`(?i)\{?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?|\d+(\.\d+){2,}(-\d+)?`)

func normalize(s string) string { return volatileText.ReplaceAllString(s, "#") }

func hash16(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:16]
}

func (f Finding) id(host string) string { return hash16(host + "|" + f.Category + "|" + f.Key) }

func (f Finding) fingerprint() string {
	return hash16(f.Key + "|" + f.Severity + "|" + normalize(f.Stable))
}

func (f Finding) toMap(host string, now time.Time, baseline map[string]string) map[string]any {
	id := f.id(host)
	var isNew any // no baseline yet: null, like the other agents
	if baseline != nil {
		isNew = baseline[id] != f.fingerprint()
	}
	mitre := f.Mitre
	if mitre == nil {
		mitre = []string{}
	}
	return map[string]any{"id": id, "category": f.Category, "key": f.Key, "title": f.Title, "severity": f.Severity,
		"confidence": f.Confidence, "evidence": f.Evidence, "host": host, "observed_at": unix(now),
		"fingerprint": f.fingerprint(), "mitre": mitre, "action": nil, "new_since_baseline": isNew}
}

func unix(t time.Time) float64 { return float64(t.UnixMilli()) / 1000 }
