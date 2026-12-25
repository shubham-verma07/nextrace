package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	m := []byte(`{"version":"1.0.1","files":[{"platform":"linux","arch":"amd64","kind":"binary","name":"x","size":1,"sha256":"ab"}]}`)
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, m))
	if _, err := Verify(m, sig, nil); err == nil {
		t.Fatal("must refuse without trusted keys")
	}
	if _, err := Verify(m, sig, []ed25519.PublicKey{other}); err == nil {
		t.Fatal("must refuse an untrusted key")
	}
	tampered := append([]byte{}, m...)
	tampered[15] = '2'
	if _, err := Verify(tampered, sig, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("must refuse a tampered manifest")
	}
	man, err := Verify(m, sig, []ed25519.PublicKey{pub})
	if err != nil || man.Version != "1.0.1" {
		t.Fatal(err)
	}
	if f, ok := man.Pick("linux", "amd64", "binary"); !ok || f.Name != "x" {
		t.Fatal("pick")
	}
}

func TestNewer(t *testing.T) {
	if !Newer("1.0.10", "1.0.9") || Newer("1.0.0", "1.0.0") || Newer("0.9.9", "1.0.0") || !Newer("2.0.0-rc1", "1.9.9") {
		t.Fatal("version comparison")
	}
}
