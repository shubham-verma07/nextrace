package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseEnrollConf(t *testing.T) {
	p := filepath.Join(t.TempDir(), "enroll.conf")
	os.WriteFile(p, []byte("# set by the package\nSERVER_URL=\"https://nextrace.lan\"\nENROLLMENT_TOKEN=ntenr_abc\nCA_FILE=/etc/ca.pem\nbogus line\n"), 0o600)
	e := parseEnrollConf(p)
	if e == nil || e.Server != "https://nextrace.lan" || e.Token != "ntenr_abc" || e.CAFile != "/etc/ca.pem" || e.PinSHA256 != "" {
		t.Fatalf("got %+v", e)
	}
	if parseEnrollConf(filepath.Join(t.TempDir(), "missing")) != nil {
		t.Fatal("missing file must give nil")
	}
}
