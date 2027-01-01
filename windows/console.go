package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HTTPError is an answer from the real console (its certificate matched), but not a 200.
type HTTPError struct {
	Status int
	Msg    string
}

func (e *HTTPError) Error() string { return e.Msg }

const maxReply = 1 << 20

// callConsole trusts exactly one certificate, the one whose SHA-256 was in the setup link. Any other fails the TLS
// handshake, so nothing (token, code, report) is ever sent to it.
func callConsole(base, fingerprint, token, method, path string, body, out any) error {
	tr := &http.Transport{DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second, TLSClientConfig: &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check on the next line
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("no certificate")
			}
			if h := sha256.Sum256(raw[0]); len(fingerprint) != 64 || hex.EncodeToString(h[:]) != fingerprint {
				return errors.New("certificate fingerprint mismatch")
			}
			return nil
		}}} // Proxy stays nil: Windows' proxy settings are ignored on purpose
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	c := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Do(req)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	data, err := io.ReadAll(io.LimitReader(r.Body, maxReply+1))
	if err != nil {
		return err
	}
	if len(data) > maxReply {
		return errors.New("reply too large")
	}
	if r.StatusCode != 200 {
		var e struct{ Error string }
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = fmt.Sprintf("HTTP %d", r.StatusCode)
		}
		return &HTTPError{r.StatusCode, e.Error}
	}
	if out == nil {
		return nil
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("the console sent something unreadable")
	}
	return nil
}
