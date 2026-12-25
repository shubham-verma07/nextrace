//go:build !windows

package state

import "encoding/base64"

// On Linux the credential file is root-only (0600 in a 0700 directory owned by root); there is no
// machine-bound secret store comparable to DPAPI available without extra daemons.
func protect(s string) (string, error) {
	return "plain:" + base64.StdEncoding.EncodeToString([]byte(s)), nil
}

func unprotect(s string) (string, error) {
	if len(s) > 6 && s[:6] == "plain:" {
		b, err := base64.StdEncoding.DecodeString(s[6:])
		return string(b), err
	}
	return "", errUnsupported
}
