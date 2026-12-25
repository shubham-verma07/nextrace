//go:build linux

package procnet

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

var procRoot = func() string {
	if v := os.Getenv("NEXTRACE_AGENT_PROC"); v != "" {
		return v
	}
	return "/proc"
}()

var (
	btimeOnce sync.Once
	btime     int64
)

func bootTime() int64 {
	btimeOnce.Do(func() {
		b, _ := os.ReadFile(filepath.Join(procRoot, "stat"))
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "btime ") {
				btime, _ = strconv.ParseInt(strings.TrimSpace(l[6:]), 10, 64)
			}
		}
	})
	return btime
}

// LookupProc reads name, executable and start time of a PID from /proc.
func LookupProc(pid int) (Proc, bool) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Proc{}, false
	}
	s := string(stat)
	// comm is in parentheses and may contain spaces; fields after the last ')' are space separated
	lp, rp := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if lp < 0 || rp < lp {
		return Proc{}, false
	}
	name := s[lp+1 : rp]
	f := strings.Fields(s[rp+1:])
	var start int64
	if len(f) > 19 {
		ticks, _ := strconv.ParseInt(f[19], 10, 64) // field 22 overall: starttime in clock ticks (USER_HZ=100)
		start = (bootTime()*100 + ticks) * 10
	}
	exe, _ := os.Readlink(filepath.Join(dir, "exe"))
	exe = strings.TrimSuffix(exe, " (deleted)")
	if exe != "" {
		if b := filepath.Base(exe); b != "" && len(name) == 15 && strings.HasPrefix(b, name) {
			name = b // comm is truncated to 15 characters
		}
	}
	return Proc{Name: name, Exe: exe, StartMs: start}, true
}

// inodeOwners maps socket inodes to PIDs by scanning /proc/<pid>/fd (needs CAP_SYS_PTRACE and
// CAP_DAC_READ_SEARCH for other users' processes).
func inodeOwners() map[uint64]int {
	out := map[uint64]int{}
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return out
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join(procRoot, e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			l, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(l, "socket:[") {
				continue
			}
			ino, err := strconv.ParseUint(l[8:len(l)-1], 10, 64)
			if err == nil {
				if _, seen := out[ino]; !seen {
					out[ino] = pid
				}
			}
		}
	}
	return out
}
