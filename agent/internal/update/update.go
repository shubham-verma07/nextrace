// Package update verifies and stages signed agent updates.
//
// A release has a manifest (JSON listing each file's platform, arch, kind, name, size and SHA-256)
// signed offline with an Ed25519 release key. The agent trusts only public keys compiled into the
// binary (or listed in the local update-keys file written by the installer). It refuses unsigned
// manifests, unknown keys, hash mismatches and downgrades. Nothing is executed before verification.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// TrustedKeys is set at build time: -ldflags "-X nextrace/agent/internal/update.TrustedKeys=<b64>,<b64>".
var TrustedKeys = ""

// File is one release artifact.
type File struct {
	Platform string `json:"platform"`
	Arch     string `json:"arch"`
	Kind     string `json:"kind"` // binary|msi|deb
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

// Manifest describes a release.
type Manifest struct {
	Version    string `json:"version"`
	ReleasedAt string `json:"released_at"`
	Files      []File `json:"files"`
}

// Keys returns the trusted public keys (compiled-in plus the optional keys file).
func Keys(extraFile string) []ed25519.PublicKey {
	var src []string
	src = append(src, strings.Split(TrustedKeys, ",")...)
	if b, err := os.ReadFile(extraFile); err == nil && extraFile != "" {
		src = append(src, strings.Fields(string(b))...)
	}
	var out []ed25519.PublicKey
	for _, s := range src {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err == nil && len(k) == ed25519.PublicKeySize {
			out = append(out, ed25519.PublicKey(k))
		}
	}
	return out
}

// Verify checks the signature over the exact manifest bytes and parses it.
func Verify(manifest []byte, signatureB64 string, keys []ed25519.PublicKey) (*Manifest, error) {
	if len(keys) == 0 {
		return nil, errors.New("no trusted update keys configured: updates are disabled")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("malformed signature")
	}
	ok := false
	for _, k := range keys {
		if ed25519.Verify(k, manifest, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, errors.New("manifest signature is not valid for any trusted key")
	}
	var m Manifest
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	return &m, nil
}

// Pick returns the file for this platform/arch/kind.
func (m *Manifest) Pick(platform, arch, kind string) (*File, bool) {
	for i := range m.Files {
		f := &m.Files[i]
		if f.Platform == platform && f.Arch == arch && f.Kind == kind {
			return f, true
		}
	}
	return nil, false
}

// Newer reports whether version a is newer than b (semantic x.y.z, pre-release suffix ignored).
func Newer(a, b string) bool {
	pa, pb := parse(a), parse(b)
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] > pb[i]
		}
	}
	return false
}

func parse(v string) [3]int {
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	var out [3]int
	for i, p := range strings.SplitN(v, ".", 3) {
		out[i], _ = strconv.Atoi(p)
	}
	return out
}

// HashFile returns the hex SHA-256 and size of a file.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}
