// Command nextrace-release creates the offline Ed25519 release key and signs agent release manifests.
//
//	nextrace-release keygen  --out DIR                       # writes release.key (private, 0600) and release.pub
//	nextrace-release manifest --version 1.0.1 --dir DIST [--key release.key] [--out RELEASES/1.0.1]
//	nextrace-release verify  --dir RELEASES/1.0.1 --pub release.pub
//
// Keep release.key offline (not on the NexTrace server). The public key is compiled into agents with
// -ldflags "-X nextrace/agent/internal/update.TrustedKeys=$(cat release.pub)" or written by the installer
// to the update-keys file. The server only serves what this tool produced; it can never sign anything.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"nextrace/agent/internal/update"
)

var versionRE = regexp.MustCompile(`^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]{1,32})?$`)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "manifest":
		err = manifest(os.Args[2:])
	case "verify":
		err = verify(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  nextrace-release keygen   --out DIR
  nextrace-release manifest --version X.Y.Z --dir DIST [--key FILE] [--out DIR]
  nextrace-release verify   --dir RELEASE_DIR --pub FILE`)
	os.Exit(2)
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", ".", "directory for release.key and release.pub")
	force := fs.Bool("force", false, "overwrite an existing key")
	fs.Parse(args)
	keyPath := filepath.Join(*out, "release.key")
	if _, err := os.Stat(keyPath); err == nil && !*force {
		return fmt.Errorf("%s exists; refusing to overwrite a release key (agents trust it). Use --force only if you mean it", keyPath)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return err
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := os.WriteFile(filepath.Join(*out, "release.pub"), []byte(pubB64+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Println("public key:", pubB64)
	fmt.Println("keep", keyPath, "offline and backed up; losing it means agents can no longer be updated automatically")
	return nil
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PrivateKeySize {
		return nil, errors.New("malformed private key")
	}
	return ed25519.PrivateKey(k), nil
}

// classify maps a file name from the build output to (platform, arch, kind).
func classify(name string) (string, string, string, bool) {
	n := strings.ToLower(name)
	arch := "amd64"
	if strings.Contains(n, "arm64") || strings.Contains(n, "aarch64") {
		arch = "arm64"
	}
	switch {
	case strings.HasSuffix(n, ".msi"):
		return "windows", arch, "msi", true
	case strings.HasSuffix(n, ".deb"):
		return "linux", arch, "deb", true
	case strings.HasPrefix(n, "nextrace-agent") && strings.HasSuffix(n, ".exe"):
		return "windows", arch, "binary", true
	case strings.HasPrefix(n, "nextrace-agent-linux"):
		return "linux", arch, "binary", true
	}
	return "", "", "", false
}

func manifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	version := fs.String("version", "", "release version, e.g. 1.0.1")
	dir := fs.String("dir", "dist", "directory with the built artifacts")
	keyPath := fs.String("key", "release.key", "Ed25519 private key from keygen")
	out := fs.String("out", "", "release directory to create (default DIR/../releases/VERSION)")
	fs.Parse(args)
	if !versionRE.MatchString(*version) {
		return errors.New("--version must look like 1.0.1")
	}
	key, err := loadKey(*keyPath)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	if *out == "" {
		*out = filepath.Join(filepath.Dir(filepath.Clean(*dir)), "releases", *version)
	}
	entries, err := os.ReadDir(*dir)
	if err != nil {
		return err
	}
	m := update.Manifest{Version: *version, ReleasedAt: time.Now().UTC().Format(time.RFC3339)}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		plat, arch, kind, ok := classify(e.Name())
		if !ok {
			continue
		}
		src := filepath.Join(*dir, e.Name())
		sum, size, err := update.HashFile(src)
		if err != nil {
			return err
		}
		if filepath.Clean(*out) != filepath.Clean(*dir) {
			if err := copyFile(src, filepath.Join(*out, e.Name())); err != nil {
				return err
			}
		}
		m.Files = append(m.Files, update.File{Platform: plat, Arch: arch, Kind: kind, Name: e.Name(), Size: size, SHA256: sum})
	}
	if len(m.Files) == 0 {
		return fmt.Errorf("no agent artifacts found in %s", *dir)
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Name < m.Files[j].Name })
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw))
	if err := os.WriteFile(filepath.Join(*out, "manifest.json"), raw, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "manifest.sig"), []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %d files into %s\n", len(m.Files), *out)
	for _, f := range m.Files {
		fmt.Printf("  %-8s %-6s %-7s %s %s\n", f.Platform, f.Arch, f.Kind, f.SHA256[:16], f.Name)
	}
	return nil
}

func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := fs.String("dir", "", "release directory with manifest.json and manifest.sig")
	pub := fs.String("pub", "release.pub", "public key file")
	fs.Parse(args)
	raw, err := os.ReadFile(filepath.Join(*dir, "manifest.json"))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(*dir, "manifest.sig"))
	if err != nil {
		return err
	}
	m, err := update.Verify(raw, string(sig), update.Keys(*pub))
	if err != nil {
		return err
	}
	for _, f := range m.Files {
		sum, size, err := update.HashFile(filepath.Join(*dir, f.Name))
		if err != nil {
			return err
		}
		if sum != f.SHA256 || size != f.Size {
			return fmt.Errorf("%s does not match the manifest", f.Name)
		}
	}
	fmt.Printf("release %s: signature valid, %d files match\n", m.Version, len(m.Files))
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
