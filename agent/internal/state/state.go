// Package state persists the agent identity and credential. The credential is protected at rest:
// Linux relies on a root-only (0600) file in a 0700 directory; Windows additionally encrypts it with
// DPAPI (machine scope), so a copied file is useless on another computer.
package state

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Identity is written at enrolment.
type Identity struct {
	AgentUUID  string `json:"agent_uuid"`
	ServerURL  string `json:"server_url"`
	Credential string `json:"credential,omitempty"` // only in memory; on disk it is CredentialProtected
	Protected  string `json:"credential_protected"`
	CAFile     string `json:"ca_file,omitempty"`
	PinSHA256  string `json:"pin_sha256,omitempty"`
	AllowHTTP  bool   `json:"allow_insecure_http,omitempty"`
	Revoked    bool   `json:"revoked,omitempty"`
}

// NewUUID returns a random (v4) UUID.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func identityPath(dir string) string { return filepath.Join(dir, "identity.json") }

// LoadIdentity reads and unprotects the identity file.
func LoadIdentity(dir string) (*Identity, error) {
	data, err := os.ReadFile(identityPath(dir))
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, err
	}
	cred, err := unprotect(id.Protected)
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt the stored credential (copied from another machine?): %w", err)
	}
	id.Credential = cred
	return &id, nil
}

// SaveIdentity protects the credential and writes the file atomically with owner-only permissions.
func SaveIdentity(dir string, id *Identity) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	p, err := protect(id.Credential)
	if err != nil {
		return err
	}
	out := *id
	out.Credential, out.Protected = "", p
	data, _ := json.MarshalIndent(out, "", "  ")
	tmp := identityPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, identityPath(dir))
}

// LoadJSON / SaveJSON persist small runtime state files (baselines, last config).
func LoadJSON(dir, name string, v any) error {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func SaveJSON(dir, name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, name+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, name))
}
