//go:build windows

package state

import (
	"encoding/base64"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DPAPI, machine scope: only this computer can decrypt it; the file ACL (ProgramData\NexTrace,
// set by the installer) restricts it to SYSTEM and Administrators.
func protect(s string) (string, error) {
	in := windows.DataBlob{Size: uint32(len(s)), Data: unsafe.SliceData([]byte(s))}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return "dpapi:" + base64.StdEncoding.EncodeToString(unsafe.Slice(out.Data, out.Size)), nil
}

func unprotect(s string) (string, error) {
	if len(s) < 7 || s[:6] != "dpapi:" {
		return "", errUnsupported
	}
	raw, err := base64.StdEncoding.DecodeString(s[6:])
	if err != nil {
		return "", err
	}
	in := windows.DataBlob{Size: uint32(len(raw)), Data: unsafe.SliceData(raw)}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size)), nil
}
