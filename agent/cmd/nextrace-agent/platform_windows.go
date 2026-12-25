//go:build windows

package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

// The MSI writes the SERVER_URL / ENROLLMENT_TOKEN / CA_FILE / PIN_SHA256 properties here; the service enrolls
// at first start and deletes the token value immediately.
const regKey = `SOFTWARE\NexTrace\Agent`

func loadPendingEnrollment() *pendingEnrollment {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, regKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil
	}
	get := func(n string) string { v, _, _ := k.GetStringValue(n); return v }
	p := &pendingEnrollment{Server: get("ServerURL"), Token: get("EnrollmentToken"), CAFile: get("CAFile"), PinSHA256: get("PinSHA256")}
	p.clear = func() { k.DeleteValue("EnrollmentToken"); k.Close() }
	return p
}

func programData() string {
	if p := os.Getenv("ProgramData"); p != "" {
		return filepath.Join(p, "NexTrace", "Agent")
	}
	return `C:\ProgramData\NexTrace\Agent`
}

func defaultStateDir() string { return programData() }
func fixOwnership(string)      {}
func keysFile() string        { return filepath.Join(programData(), "update-keys") }

func isService() bool {
	ok, _ := svc.IsWindowsService()
	return ok
}

// rotatingFile keeps the service log under ~10 MB (agent.log + agent.log.1).
type rotatingFile struct {
	mu   sync.Mutex
	path string
	f    *os.File
	n    int64
}

func (r *rotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil || r.n > 5<<20 {
		if r.f != nil {
			r.f.Close()
			os.Rename(r.path, r.path+".1")
		}
		f, err := os.OpenFile(r.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return len(p), nil
		}
		st, _ := f.Stat()
		r.f, r.n = f, st.Size()
	}
	n, err := r.f.Write(p)
	r.n += int64(n)
	return n, err
}

type service struct{}

func (service) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	dir := defaultStateDir()
	os.MkdirAll(dir, 0o700)
	var w io.Writer = &rotatingFile{path: filepath.Join(dir, "agent.log")}
	log := slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo}))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		// Retry failures (server unreachable at first start, enrollment not yet possible) inside the service, so the
		// agent recovers without relying on Service Control Manager recovery settings. 0 (stopped/revoked) ends it.
		backoff := 30 * time.Second
		for {
			code := run(ctx, dir, log)
			if code == 0 || ctx.Err() != nil {
				done <- code
				return
			}
			log.Warn("agent exited; retrying", "code", code, "in", backoff)
			select {
			case <-ctx.Done():
				done <- 0
				return
			case <-time.After(backoff):
			}
			if backoff < 10*time.Minute {
				backoff *= 2
			}
		}
	}()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				code := <-done
				return false, uint32(code)
			}
		case code := <-done:
			cancel()
			// non-zero exit lets the Service Control Manager's recovery actions restart the agent
			return code != 0, uint32(code)
		}
	}
}

func runService() {
	_ = svc.Run("NexTraceAgent", service{})
}
