// Command nextrace-agent is the NexTrace endpoint agent.
//
//	nextrace-agent enroll --server https://nextrace.example.lan:8443 --token ntenr_...
//	nextrace-agent run          # foreground (systemd runs this; Windows runs it as a service)
//	nextrace-agent status
//	nextrace-agent version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"nextrace/agent/internal/agent"
	"nextrace/agent/internal/buffer"
	"nextrace/agent/internal/state"
)

func usage() {
	fmt.Fprintf(os.Stderr, `NexTrace endpoint agent %s

Usage:
  nextrace-agent enroll --server URL --token TOKEN [--ca-file FILE] [--pin-sha256 HEX] [--state-dir DIR]
  nextrace-agent run [--state-dir DIR]
  nextrace-agent status [--state-dir DIR]
  nextrace-agent version

The agent measures network interface counters and per-application socket bytes and reports them to
your NexTrace server over HTTPS. It only connects out; it accepts no inbound connections and runs no
remote commands. It does not collect browsing history, keystrokes, screenshots or file contents.
`, agent.Version)
}

func main() {
	if len(os.Args) < 2 {
		if isService() {
			runService()
			return
		}
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("state-dir", defaultStateDir(), "state directory (identity, buffer)")
	switch cmd {
	case "enroll":
		server := fs.String("server", "", "NexTrace server URL, e.g. https://nextrace.example.lan:8443")
		token := fs.String("token", "", "one-time enrollment token from NexTrace › Endpoint Agents")
		ca := fs.String("ca-file", "", "PEM CA bundle for a server certificate from an internal CA")
		pin := fs.String("pin-sha256", "", "optional SHA-256 of the server certificate public key")
		insecure := fs.Bool("allow-insecure-http", false, "DEVELOPMENT ONLY: allow http:// (credentials in clear text)")
		fs.Parse(args)
		if *server == "" || *token == "" {
			fmt.Fprintln(os.Stderr, "enroll needs --server and --token")
			os.Exit(2)
		}
		if *insecure {
			fmt.Fprintln(os.Stderr, "WARNING: --allow-insecure-http sends the agent credential unencrypted. Use only on a development machine.")
		}
		id, err := agent.Enroll(*dir, agent.EnrollOptions{Server: *server, Token: *token, CAFile: *ca, PinSHA256: *pin, AllowHTTP: *insecure})
		if err != nil {
			fmt.Fprintln(os.Stderr, "enrollment failed:", err)
			os.Exit(1)
		}
		fixOwnership(*dir)
		fmt.Printf("enrolled as agent %s; state in %s\n", id, *dir)
	case "run":
		fs.Parse(args)
		agent.ExecStaged(*dir, append([]string{"run"}, args...))
		log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(run(ctx, *dir, log))
	case "status":
		fs.Parse(args)
		id, err := state.LoadIdentity(*dir)
		if err != nil {
			fmt.Println("not enrolled:", err)
			os.Exit(1)
		}
		q, _ := buffer.Open(filepath.Join(*dir, "queue"), 1<<30)
		n, size := q.Len()
		fmt.Printf("agent:    %s\nserver:   %s\nrevoked:  %v\nbuffered: %d batches (%d bytes)\nversion:  %s\n", id.AgentUUID, id.ServerURL, id.Revoked, n, size, agent.Version)
	case "version":
		fmt.Println(agent.Version)
	default:
		usage()
		os.Exit(2)
	}
}

// run executes the agent and maps the outcome to an exit code the service manager understands.
func run(ctx context.Context, dir string, log *slog.Logger) int {
	if !bootstrapEnroll(dir, log) {
		return 1
	}
	a, err := agent.New(dir, log)
	if err != nil {
		log.Error("cannot start", "err", err)
		if errors.Is(err, agent.ErrRevoked) {
			return 0 // do not restart-loop a revoked agent
		}
		return 1
	}
	a.KeysFile = keysFile()
	switch err := a.Run(ctx); {
	case err == nil:
		return 0
	case errors.Is(err, agent.ErrRevoked):
		return 0
	case errors.Is(err, agent.ErrRestartForUpdate):
		return 75 // EX_TEMPFAIL: systemd restarts the unit, which execs the staged binary
	default:
		log.Error("agent stopped", "err", err)
		return 1
	}
}
