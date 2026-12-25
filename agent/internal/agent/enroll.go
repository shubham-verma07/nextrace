package agent

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"nextrace/agent/internal/client"
	"nextrace/agent/internal/model"
	"nextrace/agent/internal/state"
	"nextrace/agent/internal/sysinfo"
)

// EnrollOptions are the enrol command's flags.
type EnrollOptions struct {
	Server, Token, CAFile, PinSHA256 string
	AllowHTTP                        bool
}

// Enroll exchanges a one-time token for a device credential and stores the identity in dir.
// Re-enrolling keeps the existing agent UUID so history stays attached to the same device.
func Enroll(dir string, o EnrollOptions) (string, error) {
	if !strings.HasPrefix(o.Token, "ntenr_") {
		return "", errors.New("the enrollment token should start with ntenr_ (create one in NexTrace › Endpoint Agents)")
	}
	cli, err := client.New(o.Server, client.Options{CAFile: o.CAFile, PinSHA256: o.PinSHA256, AllowHTTP: o.AllowHTTP})
	if err != nil {
		return "", err
	}
	cli.UserAgent = "nextrace-agent/" + Version
	uuid := state.NewUUID()
	if old, err := state.LoadIdentity(dir); err == nil && old.AgentUUID != "" {
		uuid = old.AgentUUID
	}
	inv, err := Inventory()
	if err != nil {
		return "", fmt.Errorf("read network interfaces: %w", err)
	}
	info := sysinfo.Get()
	h, _ := os.Hostname()
	var resp struct {
		AgentUUID  string        `json:"agent_uuid"`
		Credential string        `json:"credential"`
		Config     *model.Config `json:"config"`
	}
	err = cli.Do("POST", "/api/agent/v1/enroll", map[string]any{
		"token": o.Token, "agent_uuid": uuid, "hostname": h, "platform": runtime.GOOS, "os_name": info.OSName, "os_version": info.OSVersion,
		"arch": runtime.GOARCH, "agent_version": Version, "machine_id_hash": info.MachineHash, "inventory": inv,
	}, &resp)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(resp.Credential, "ntag_") {
		return "", errors.New("server did not return a credential")
	}
	id := &state.Identity{AgentUUID: resp.AgentUUID, ServerURL: o.Server, Credential: resp.Credential, CAFile: o.CAFile, PinSHA256: o.PinSHA256, AllowHTTP: o.AllowHTTP}
	if err := state.SaveIdentity(dir, id); err != nil {
		return "", err
	}
	if resp.Config != nil {
		_ = state.SaveJSON(dir, "config.json", resp.Config.Sanitize())
	}
	return resp.AgentUUID, nil
}
