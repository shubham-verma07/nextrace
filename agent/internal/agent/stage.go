package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"nextrace/agent/internal/state"
	"nextrace/agent/internal/update"
)

type stagedInfo struct {
	Version  string `json:"version"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Attempts int    `json:"attempts"`
}

// stage downloads a release file into <dir>/bin, verifying size and SHA-256 from the signed manifest.
func stage(a *Agent, version string, f *update.File) (string, error) {
	bin := filepath.Join(a.Dir, "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		return "", err
	}
	if filepath.Base(f.Name) != f.Name || f.Name == "" {
		return "", errors.New("unsafe file name in manifest")
	}
	dst := filepath.Join(bin, version+"-"+f.Name)
	tmp := dst + ".part"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	err = a.cli.Download("/api/agent/v1/download/"+f.Name, io.MultiWriter(out, h), f.Size)
	out.Close()
	if err != nil {
		os.Remove(tmp)
		return "", err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != f.SHA256 {
		os.Remove(tmp)
		return "", errors.New("SHA-256 mismatch: the downloaded file does not match the signed manifest")
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	_ = state.SaveJSON(a.Dir, "staged.json", stagedInfo{Version: version, Path: dst, SHA256: f.SHA256})
	return dst, nil
}

// ExecStaged replaces the current process with a verified staged update (Linux), if one is newer than
// this binary. A staged binary that failed to start three times is discarded (automatic rollback to the
// packaged version). It returns only when nothing was executed.
func ExecStaged(dir string, args []string) {
	var s stagedInfo
	if state.LoadJSON(dir, "staged.json", &s) != nil || !update.Newer(s.Version, Version) {
		return
	}
	if s.Attempts >= 3 {
		os.Remove(s.Path)
		os.Remove(filepath.Join(dir, "staged.json"))
		return
	}
	sum, _, err := update.HashFile(s.Path)
	if err != nil || sum != s.SHA256 {
		os.Remove(filepath.Join(dir, "staged.json"))
		return
	}
	s.Attempts++
	_ = state.SaveJSON(dir, "staged.json", s)
	_ = syscall.Exec(s.Path, append([]string{s.Path}, args...), os.Environ())
}

// MarkStagedHealthy resets the start-attempt counter once the updated agent has talked to the server.
func MarkStagedHealthy(dir string) {
	var s stagedInfo
	if state.LoadJSON(dir, "staged.json", &s) == nil && s.Version == Version && s.Attempts != 0 {
		s.Attempts = 0
		_ = state.SaveJSON(dir, "staged.json", s)
	}
}
