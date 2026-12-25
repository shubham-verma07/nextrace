package main

import (
	"bufio"
	"log/slog"
	"os"
	"strings"

	"nextrace/agent/internal/agent"
	"nextrace/agent/internal/state"
)

// pendingEnrollment is what an installer left for the first start: the server URL and a one-time token
// (Linux: /etc/nextrace-agent/enroll.conf, root-only; Windows: registry values written by the MSI).
type pendingEnrollment struct {
	Server, Token, CAFile, PinSHA256 string
	clear                            func() // removes the token once it has been used
}

// bootstrapEnroll enrolls an unenrolled agent from installer-provided settings. It returns false when there is
// nothing to do or enrollment failed (the caller exits non-zero so the service manager retries later).
func bootstrapEnroll(dir string, log *slog.Logger) bool {
	if _, err := state.LoadIdentity(dir); err == nil {
		return true
	}
	p := loadPendingEnrollment()
	if p == nil || p.Server == "" || p.Token == "" {
		log.Error("not enrolled and no installer enrollment settings found; run: nextrace-agent enroll --server URL --token TOKEN")
		return false
	}
	id, err := agent.Enroll(dir, agent.EnrollOptions{Server: p.Server, Token: p.Token, CAFile: p.CAFile, PinSHA256: p.PinSHA256})
	if err != nil {
		log.Error("enrollment from installer settings failed; will retry", "server", p.Server, "err", err)
		return false
	}
	p.clear()
	log.Info("enrolled from installer settings", "agent", id, "server", p.Server)
	return true
}

// parseEnrollConf reads KEY=VALUE lines (SERVER_URL, ENROLLMENT_TOKEN, CA_FILE, PIN_SHA256).
func parseEnrollConf(path string) *pendingEnrollment {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	p := &pendingEnrollment{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch strings.TrimSpace(k) {
		case "SERVER_URL":
			p.Server = v
		case "ENROLLMENT_TOKEN":
			p.Token = v
		case "CA_FILE":
			p.CAFile = v
		case "PIN_SHA256":
			p.PinSHA256 = v
		}
	}
	return p
}
