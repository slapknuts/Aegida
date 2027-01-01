package main

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

// SetupLink is aegida://enroll?c=https://100.x.y.z:8766&k=CODE&f=SHA256, made by the console's "Add agent" window.
type SetupLink struct{ Console, Code, Fingerprint string }

var (
	errDamaged = errors.New("The setup link is incomplete or damaged. Copy all of it, or make a new one.")
	codeRE     = regexp.MustCompile(`^[A-Za-z0-9_-]{6,64}$`)
	fpRE       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	localName  = regexp.MustCompile(`(?i)^[a-z0-9-]+(\.[a-z0-9-]+)*\.(ts\.net|local)$`)
	privateNet = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10")}
)

func parseLink(text string) (SetupLink, error) {
	var l SetupLink
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "aegida://enroll?") {
		return l, errors.New("That isn't an Aegida setup link.")
	}
	q, err := url.ParseQuery(t[strings.Index(t, "?")+1:])
	if err != nil {
		return l, errDamaged
	}
	u, err := url.Parse(q.Get("c"))
	fp := strings.ToLower(strings.ReplaceAll(q.Get("f"), ":", ""))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Port() == "" || u.User != nil ||
		!codeRE.MatchString(q.Get("k")) || !fpRE.MatchString(fp) {
		return l, errDamaged
	}
	// a link can come from any web page or message: never connect to a computer out on the internet
	if !isPrivateHost(u.Hostname()) {
		return l, errors.New("Refused: this link points to a computer outside your home and Tailscale networks.")
	}
	return SetupLink{"https://" + u.Hostname() + ":" + u.Port(), q.Get("k"), fp}, nil
}

func isPrivateHost(h string) bool {
	if localName.MatchString(h) {
		return true
	}
	a, err := netip.ParseAddr(h)
	if err != nil || !a.Is4() {
		return false
	}
	for _, p := range privateNet {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
