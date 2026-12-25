//go:build linux

package sysinfo

import (
	"bufio"
	"os"
	"strings"
	"syscall"
	"time"
)

func readTrim(p string) string {
	b, _ := os.ReadFile(p)
	return strings.TrimSpace(string(b))
}

func osRelease() (string, string) {
	f, err := os.Open("/etc/os-release")
	if err != nil {
		return "Linux", ""
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok {
			kv[k] = strings.Trim(v, `"`)
		}
	}
	name := kv["NAME"]
	if name == "" {
		name = "Linux"
	}
	return name, kv["VERSION_ID"]
}

func machineID() string {
	if id := readTrim("/etc/machine-id"); id != "" {
		return id
	}
	return readTrim("/var/lib/dbus/machine-id")
}

func bootID() string { return readTrim("/proc/sys/kernel/random/boot_id") }

// CPUTime returns the agent's own user+system CPU time (for the <5% CPU budget in health).
func CPUTime() time.Duration {
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) != nil {
		return 0
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// RSSBytes returns the agent's resident memory.
func RSSBytes() uint64 {
	for _, l := range strings.Split(readTrim("/proc/self/status"), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			var kb uint64
			for _, f := range strings.Fields(l)[1:2] {
				for _, c := range f {
					kb = kb*10 + uint64(c-'0')
				}
			}
			return kb * 1024
		}
	}
	return 0
}
