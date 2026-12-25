//go:build !windows

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// fixOwnership gives files a root-run "enroll" created to the owner of the state directory (the service user).
func fixOwnership(dir string) {
	st, err := os.Stat(dir)
	if err != nil || os.Geteuid() != 0 {
		return
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys.Uid == 0 {
		return
	}
	filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err == nil {
			os.Lchown(p, int(sys.Uid), int(sys.Gid))
		}
		return nil
	})
}

const enrollConf = "/etc/nextrace-agent/enroll.conf"

func defaultStateDir() string { return "/var/lib/nextrace-agent" }
func keysFile() string        { return "/etc/nextrace-agent/update-keys" }
func isService() bool         { return false }
func runService()             {}

func loadPendingEnrollment() *pendingEnrollment {
	st, err := os.Stat(enrollConf)
	if err != nil || st.Mode().Perm()&0o077 != 0 {
		return nil // refuse a token file other users can read
	}
	p := parseEnrollConf(enrollConf)
	if p == nil {
		return nil
	}
	p.clear = func() {
		// keep the server URL for reference; drop the spent token
		b, err := os.ReadFile(enrollConf)
		if err != nil {
			return
		}
		var keep []string
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "ENROLLMENT_TOKEN") {
				keep = append(keep, l)
			}
		}
		os.WriteFile(enrollConf, []byte(strings.Join(keep, "\n")), 0o600)
	}
	return p
}
