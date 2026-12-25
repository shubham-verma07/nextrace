// Package sysinfo reports host identity facts: hostname, OS, a hashed machine id and the boot id.
package sysinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
)

// Info is static host information.
type Info struct {
	Hostname    string
	OSName      string
	OSVersion   string
	MachineHash string // SHA-256 of the OS machine id; the raw id never leaves the host
	BootID      string
}

func hashID(s string) string {
	if s == "" {
		return ""
	}
	h := sha256.Sum256([]byte("nextrace-machine:" + s))
	return hex.EncodeToString(h[:])
}

// Get collects the host information.
func Get() Info {
	h, _ := os.Hostname()
	name, ver := osRelease()
	return Info{Hostname: h, OSName: name, OSVersion: ver, MachineHash: hashID(machineID()), BootID: bootID()}
}
