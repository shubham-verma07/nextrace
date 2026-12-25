// Package agent runs the NexTrace endpoint agent: it samples interface counters, attributes socket
// bytes to processes, classifies traffic by route, buffers samples on disk and uploads them over
// HTTPS. It only ever makes outbound requests and has no remote command execution.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"nextrace/agent/internal/buffer"
	"nextrace/agent/internal/classify"
	"nextrace/agent/internal/client"
	"nextrace/agent/internal/delta"
	"nextrace/agent/internal/ebpf"
	"nextrace/agent/internal/model"
	"nextrace/agent/internal/netif"
	"nextrace/agent/internal/procnet"
	"nextrace/agent/internal/routes"
	"nextrace/agent/internal/state"
	"nextrace/agent/internal/sysinfo"
	"nextrace/agent/internal/update"
)

// Version is set at build time (-X nextrace/agent/internal/agent.Version=1.0.0).
var Version = "1.0.0-dev"

// ErrRevoked stops the agent: the server revoked it; a new enrolment token is required.
var ErrRevoked = errors.New("this agent was revoked by the NexTrace server; re-enroll with a new token")

// Agent is one running agent.
type Agent struct {
	Dir      string
	KeysFile string // optional extra trusted update keys
	Log      *slog.Logger

	mu               sync.Mutex
	id               *state.Identity
	cli              *client.Client
	cfg              model.Config
	q                *buffer.Queue
	tracker          *delta.Tracker
	routes           *routes.Cache
	cls              *classify.Classifier
	apps             procnet.Collector
	appsInfo         string
	snap             netif.Snapshot
	byIndex          map[int]model.IfInfo
	pending          []model.Sample
	pendingAt        time.Time
	recentBps        []float64
	info             sysinfo.Info
	lastErr          string
	uploadsOK        uint64
	uploadsBad       uint64
	rejected         uint64
	adjusted         uint64
	cpuPrev          time.Duration
	cpuAt            time.Time
	cpuPct           float64
	updateNote       map[string]any
	restartForUpdate bool
}

// New loads the identity from dir.
func New(dir string, log *slog.Logger) (*Agent, error) {
	id, err := state.LoadIdentity(dir)
	if err != nil {
		return nil, fmt.Errorf("not enrolled (run: nextrace-agent enroll --server https://... --token ...): %w", err)
	}
	if id.Revoked {
		return nil, ErrRevoked
	}
	cli, err := client.New(id.ServerURL, client.Options{CAFile: id.CAFile, PinSHA256: id.PinSHA256, AllowHTTP: id.AllowHTTP})
	if err != nil {
		return nil, err
	}
	cli.AgentUUID, cli.Credential, cli.UserAgent = id.AgentUUID, id.Credential, "nextrace-agent/"+Version+" ("+runtime.GOOS+"/"+runtime.GOARCH+")"
	a := &Agent{Dir: dir, Log: log, id: id, cli: cli, cfg: model.DefaultConfig(), tracker: delta.New(), routes: routes.NewCache(30*time.Second, 8192),
		cls: &classify.Classifier{}, info: sysinfo.Get(), cpuAt: time.Now()}
	var saved model.Config
	if state.LoadJSON(dir, "config.json", &saved) == nil {
		a.cfg = saved.Sanitize()
	}
	a.q, err = buffer.Open(filepath.Join(dir, "queue"), int64(a.cfg.BufferMaxMB)<<20)
	if err != nil {
		return nil, err
	}
	a.applyLAN()
	return a, nil
}

func (a *Agent) applyLAN() {
	var ps []netip.Prefix
	for _, s := range a.cfg.LANSubnets {
		if p, err := netip.ParsePrefix(s); err == nil {
			ps = append(ps, p.Masked())
		}
	}
	a.cls.LAN = ps
}

// startApps picks the best available per-process collector.
func (a *Agent) startApps() {
	if a.apps != nil {
		return
	}
	if c, err := ebpf.Load(); err == nil {
		a.apps, a.appsInfo = c, "ebpf ("+ebpf.Mode+")"
		a.Log.Info("per-process accounting: eBPF", "mode", ebpf.Mode)
		return
	} else if runtime.GOOS == "linux" {
		a.appsInfo = "sock_diag (eBPF unavailable: " + err.Error() + ")"
		a.Log.Warn("eBPF unavailable, using sock_diag fallback (TCP only)", "reason", err)
	} else {
		a.appsInfo = "estats (TCP only; UDP unattributed)"
	}
	a.apps = procnet.Fallback()
}

func (a *Agent) stopApps() {
	if a.apps != nil {
		a.apps.Close()
		a.apps = nil
	}
}

// ---------------------------------------------------------------------------- inventory

func (a *Agent) refreshInventory() (model.Inventory, error) {
	snap, err := netif.Read()
	if err != nil {
		return model.Inventory{}, err
	}
	byIndex := map[int]model.IfInfo{}
	bcast := map[netip.Addr]bool{}
	for _, i := range snap.Infos {
		byIndex[i.Index] = i
		for _, s := range i.Addresses {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() && p.Bits() < 31 {
				bcast[broadcast(p)] = true
			}
		}
	}
	// default route interface + primary IP: the route the OS uses to reach the internet
	primaryIP := ""
	if r := routes.Lookup(netip.MustParseAddr("1.1.1.1")); r.OK {
		for k, i := range snap.Infos {
			if i.Index == r.IfIndex {
				snap.Infos[k].IsDefaultRoute = true
				for _, s := range i.Addresses {
					if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
						primaryIP = p.Addr().String()
						break
					}
				}
			}
		}
	}
	a.mu.Lock()
	a.snap, a.byIndex = snap, byIndex
	a.cls.Broadcasts = bcast
	a.mu.Unlock()
	a.routes.Flush()
	h, _ := os.Hostname()
	return model.Inventory{Hostname: h, PrimaryIP: primaryIP, OSName: a.info.OSName, OSVersion: a.info.OSVersion, Interfaces: snap.Infos,
		Routes: routes.Table(), Collectors: map[string]string{"interfaces": runtime.GOOS + " native counters", "applications": a.appsInfo}}, nil
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(math.MaxUint32) >> p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Inventory returns the current inventory (used at enrolment).
func Inventory() (model.Inventory, error) {
	a := &Agent{tracker: delta.New(), routes: routes.NewCache(time.Second, 16), cls: &classify.Classifier{}, info: sysinfo.Get(), Log: slog.Default()}
	return a.refreshInventory()
}

// ---------------------------------------------------------------------------- sampling

func (a *Agent) categorize(f procnet.Flow) string {
	dst := f.Remote.Addr()
	if f.Local.Addr().IsLoopback() || dst.IsLoopback() {
		return model.CatLocalhost
	}
	r := a.routes.Get(dst)
	cr := classify.Route{OK: r.OK, Gateway: r.Gateway}
	if r.OK {
		a.mu.Lock()
		info, ok := a.byIndex[r.IfIndex]
		a.mu.Unlock()
		if ok {
			cr.IfName, cr.IfType = info.Name, info.Type
		} else {
			cr.OK = false
		}
	}
	return a.cls.Category(dst, cr)
}

// sample takes one measurement and returns it (nil while baselining).
func (a *Agent) sample(now time.Time) (*model.Sample, error) {
	snap, err := netif.Read()
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	inv := a.snap.ByName()
	a.mu.Unlock()
	results := a.tracker.Observe(now, snap.Counters, snap.Speeds())
	var flows []procnet.Flow
	if a.cfg.CollectApps && a.apps != nil {
		if flows, err = a.apps.Collect(); err != nil {
			a.Log.Warn("application collector failed; restarting it", "err", err)
			a.stopApps()
		}
	}
	if len(results) == 0 {
		return nil, nil
	}
	s := &model.Sample{TS: now.UTC().Format(time.RFC3339), IntervalS: results[0].Interval.Seconds()}
	var totRx, totTx, vpnRx, vpnTx uint64
	for _, r := range results {
		info, ok := inv[r.Name]
		if !ok {
			for _, i := range snap.Infos {
				if i.Name == r.Name {
					info, ok = i, true
				}
			}
		}
		counted := ok && info.Counted
		idle := r.Delta.RxBytes == 0 && r.Delta.TxBytes == 0 && !r.Reset
		if !counted && idle {
			// a down or idle virtual/loopback interface adds nothing; skipping it keeps raw storage small.
			// Counted interfaces are always sent, so a quiet interval is recorded as zero, not as missing data.
			continue
		}
		s.Interfaces = append(s.Interfaces, model.IfSample{Name: r.Name, RxBytes: r.Delta.RxBytes, TxBytes: r.Delta.TxBytes, RxPackets: r.Delta.RxPackets,
			TxPackets: r.Delta.TxPackets, Counted: counted, Reset: r.Reset})
		if counted {
			totRx += r.Delta.RxBytes
			totTx += r.Delta.TxBytes
		}
		if ok && info.Type == model.IfVPN {
			vpnRx += r.Delta.RxBytes
			vpnTx += r.Delta.TxBytes
		}
		if r.Interval.Seconds() > s.IntervalS {
			s.IntervalS = r.Interval.Seconds()
		}
	}
	sort.Slice(s.Interfaces, func(i, j int) bool { return s.Interfaces[i].Name < s.Interfaces[j].Name })
	source, conf := "unattributed", "none"
	if a.apps != nil {
		source, conf = a.apps.Name(), a.apps.Confidence()
	}
	apps, flowCats := procnet.Aggregate(flows, procnet.LookupProc, a.categorize, source, conf)
	s.Categories, s.Apps = reconcile(totRx, totTx, vpnRx, vpnTx, flowCats, apps, &a.adjusted)
	a.recentBps = append(a.recentBps, float64(totRx+totTx)*8/s.IntervalS)
	if len(a.recentBps) > 12 {
		a.recentBps = a.recentBps[len(a.recentBps)-12:]
	}
	return s, nil
}

// reconcile builds the category breakdown so that internet + lan + vpn + multicast + unclassified
// equals the counted (physical) interface total. VPN comes from the tunnel interfaces' own counters.
// Localhost never touches a physical interface and is reported outside that sum.
func reconcile(totRx, totTx, vpnRx, vpnTx uint64, flowCats map[string][2]uint64, apps []model.AppSample, adjusted *uint64) ([]model.CatSample, []model.AppSample) {
	attrib := func(dir int) map[string]uint64 {
		return map[string]uint64{
			model.CatInternet:  flowCats[model.CatInternet][dir],
			model.CatLAN:       flowCats[model.CatLAN][dir],
			model.CatMulticast: flowCats[model.CatMulticast][dir],
		}
	}
	fit := func(total, vpn uint64, m map[string]uint64) (map[string]uint64, uint64, bool) {
		if vpn > total {
			vpn = total // tunnel bytes ride inside the physical total; never more than it
		}
		room := total - vpn
		var sum uint64
		for _, v := range m {
			sum += v
		}
		scaled := false
		if sum > room && sum > 0 { // socket and interface reads are a few ms apart: trim, never exceed the total
			f := float64(room) / float64(sum)
			sum = 0
			for k, v := range m {
				m[k] = uint64(float64(v) * f)
				sum += m[k]
			}
			scaled = true
		}
		return m, room - sum, scaled
	}
	rx, unRx, s1 := fit(totRx, vpnRx, attrib(0))
	tx, unTx, s2 := fit(totTx, vpnTx, attrib(1))
	if s1 || s2 {
		*adjusted++
	}
	vRx, vTx := min(vpnRx, totRx), min(vpnTx, totTx)
	cats := []model.CatSample{}
	for _, c := range []string{model.CatInternet, model.CatLAN, model.CatMulticast} {
		if rx[c] > 0 || tx[c] > 0 {
			cats = append(cats, model.CatSample{Category: c, RxBytes: rx[c], TxBytes: tx[c]})
		}
	}
	if vRx > 0 || vTx > 0 {
		cats = append(cats, model.CatSample{Category: model.CatVPN, RxBytes: vRx, TxBytes: vTx})
	}
	if unRx > 0 || unTx > 0 {
		cats = append(cats, model.CatSample{Category: model.CatUnclassified, RxBytes: unRx, TxBytes: unTx})
	}
	if l := flowCats[model.CatLocalhost]; l[0] > 0 || l[1] > 0 {
		cats = append(cats, model.CatSample{Category: model.CatLocalhost, RxBytes: l[0], TxBytes: l[1]})
	}
	if len(apps) > 200 {
		apps = apps[:200] // bounded payload: the long tail joins the unattributed row below
	}
	if unRx > 0 || unTx > 0 {
		apps = append(apps, model.AppSample{AppName: "(unattributed)", Protocol: "other", Category: model.CatUnclassified, RxBytes: unRx, TxBytes: unTx,
			Source: "unattributed", Confidence: "none"})
	}
	return cats, apps
}

// ---------------------------------------------------------------------------- upload

func (a *Agent) uploadInterval() time.Duration {
	if len(a.recentBps) >= 6 {
		var sum float64
		for _, v := range a.recentBps {
			sum += v
		}
		if sum/float64(len(a.recentBps)) < a.cfg.IdleThresholdBps {
			return time.Duration(a.cfg.IdleUploadIntervalS) * time.Second
		}
	}
	return time.Duration(a.cfg.UploadIntervalS) * time.Second
}

func (a *Agent) flushPending() {
	if len(a.pending) == 0 {
		return
	}
	b := model.Batch{BatchID: state.NewUUID(), Samples: a.pending}
	if err := a.q.Push(b); err != nil {
		a.Log.Error("cannot buffer telemetry", "err", err)
	}
	a.pending, a.pendingAt = nil, time.Time{}
	_ = state.SaveJSON(a.Dir, "baselines.json", baselines{BootID: a.info.BootID, Counters: a.tracker.Snapshot()})
}

type baselines struct {
	BootID   string                        `json:"boot_id"`
	Counters map[string]delta.SavedCounter `json:"counters"`
}

// uploader drains the queue, oldest first, with exponential back-off on failures.
func (a *Agent) uploader(ctx context.Context, wake <-chan struct{}) error {
	backoff := time.Second
	for {
		b, h, ok := a.q.Peek()
		if !ok {
			select {
			case <-ctx.Done():
				return nil
			case <-wake:
				continue
			}
		}
		var res struct {
			Accepted  int  `json:"accepted"`
			Rejected  int  `json:"rejected"`
			Duplicate bool `json:"duplicate"`
		}
		err := a.cli.Do("POST", "/api/agent/v1/telemetry", b, &res)
		var api *client.APIError
		switch {
		case err == nil:
			a.q.Ack(h)
			a.uploadsOK++
			a.rejected += uint64(res.Rejected)
			backoff = time.Second
			continue
		case errors.As(err, &api) && api.Revoked:
			return ErrRevoked
		case errors.As(err, &api) && !api.Retryable() && api.Status != 401 && api.Status != 403:
			a.Log.Error("server rejected a telemetry batch permanently; dropping it", "status", api.Status, "detail", api.Detail)
			a.q.Ack(h)
			a.uploadsBad++
			continue
		}
		a.uploadsBad++
		a.lastErr = err.Error()
		a.Log.Warn("upload failed; samples stay buffered", "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

// ---------------------------------------------------------------------------- heartbeat

type directives struct {
	Config           *model.Config `json:"config"`
	ConfigHash       string        `json:"config_hash"`
	RotateCredential bool          `json:"rotate_credential"`
	Update           *struct {
		Version   string `json:"version"`
		Manifest  string `json:"manifest"`
		Signature string `json:"signature"`
	} `json:"update"`
}

func (a *Agent) health() map[string]any {
	n, size := a.q.Len()
	now := time.Now()
	cpu := sysinfo.CPUTime()
	if wall := now.Sub(a.cpuAt); wall > 10*time.Second {
		a.cpuPct = float64(cpu-a.cpuPrev) / float64(wall) * 100 / float64(runtime.NumCPU())
		a.cpuPrev, a.cpuAt = cpu, now
	}
	h := map[string]any{
		"buffer_batches": n, "buffer_bytes": size, "buffer_dropped": a.q.Dropped, "uploads_ok": a.uploadsOK, "uploads_failed": a.uploadsBad,
		"samples_rejected": a.rejected, "reconcile_trims": a.adjusted, "last_error": a.lastErr, "cpu_pct": math.Round(a.cpuPct*100) / 100,
		"rss_bytes": sysinfo.RSSBytes(), "goroutines": runtime.NumGoroutine(), "app_collector": a.appsInfo, "os": runtime.GOOS, "arch": runtime.GOARCH,
	}
	if a.updateNote != nil {
		h["update"] = a.updateNote
	}
	return h
}

func (a *Agent) capabilities() map[string]any {
	return map[string]any{"interface_counters": true, "route_classification": true, "app_collector": a.appsInfo,
		"udp_attribution": strings.HasPrefix(a.appsInfo, "ebpf"), "signed_updates": len(update.Keys(a.KeysFile)) > 0}
}

func (a *Agent) heartbeat() error {
	primary := ""
	a.mu.Lock()
	for _, i := range a.snap.Infos {
		if i.IsDefaultRoute {
			for _, s := range i.Addresses {
				if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
					primary = p.Addr().String()
				}
			}
		}
	}
	a.mu.Unlock()
	var d directives
	err := a.cli.Do("POST", "/api/agent/v1/heartbeat", map[string]any{"agent_version": Version, "config_hash": a.cfg.Hash, "health": a.health(),
		"capabilities": a.capabilities(), "primary_ip": primary, "update_status": a.updateNote}, &d)
	if err != nil {
		return err
	}
	a.applyDirectives(d)
	return nil
}

func (a *Agent) applyDirectives(d directives) {
	if d.Config != nil {
		a.cfg = d.Config.Sanitize()
		a.q.SetLimit(int64(a.cfg.BufferMaxMB) << 20)
		a.applyLAN()
		_ = state.SaveJSON(a.Dir, "config.json", a.cfg)
		a.Log.Info("configuration updated from server", "hash", a.cfg.Hash)
	}
	if d.RotateCredential {
		if err := a.rotate(); err != nil {
			a.Log.Warn("credential rotation failed; will retry", "err", err)
		}
	}
	if d.Update != nil {
		a.handleUpdate(d.Update.Version, d.Update.Manifest, d.Update.Signature)
	}
}

// rotate obtains a new credential and stores it before using it (the old one keeps working briefly).
func (a *Agent) rotate() error {
	var r struct {
		Credential string `json:"credential"`
	}
	if err := a.cli.Do("POST", "/api/agent/v1/rotate", nil, &r); err != nil {
		return err
	}
	if !strings.HasPrefix(r.Credential, "ntag_") {
		return errors.New("server returned no credential")
	}
	a.id.Credential = r.Credential
	if err := state.SaveIdentity(a.Dir, a.id); err != nil {
		return err
	}
	a.cli.Credential = r.Credential
	a.Log.Info("credential rotated")
	return nil
}

func (a *Agent) handleUpdate(version, manifest, sig string) {
	note := map[string]any{"offered": version, "at": time.Now().UTC().Format(time.RFC3339)}
	defer func() { a.updateNote = note }()
	if !update.Newer(version, Version) {
		note["state"] = "ignored: not newer than " + Version
		return
	}
	m, err := update.Verify([]byte(manifest), sig, update.Keys(a.KeysFile))
	if err != nil {
		note["state"] = "refused: " + err.Error()
		a.Log.Warn("update refused", "version", version, "err", err)
		return
	}
	kind := "binary"
	f, ok := m.Pick(runtime.GOOS, runtime.GOARCH, kind)
	if !ok {
		note["state"] = "no file for " + runtime.GOOS + "/" + runtime.GOARCH
		return
	}
	staged, err := stage(a, m.Version, f)
	if err != nil {
		note["state"] = "download failed: " + err.Error()
		return
	}
	if runtime.GOOS != "linux" {
		note["state"] = "verified and staged at " + staged + "; apply with the signed MSI (automatic apply is Linux only)"
		return
	}
	note["state"] = "verified; restarting into " + m.Version
	a.Log.Info("signed update verified and staged; restarting", "version", m.Version)
	a.updateNote = note
	a.restartForUpdate = true
}

// ---------------------------------------------------------------------------- main loop

// Run blocks until ctx is cancelled or the agent is revoked.
func (a *Agent) Run(ctx context.Context) error {
	a.Log.Info("NexTrace agent starting", "version", Version, "agent", a.id.AgentUUID, "server", a.id.ServerURL)
	var bl baselines
	if state.LoadJSON(a.Dir, "baselines.json", &bl) == nil && bl.BootID == a.info.BootID && bl.BootID != "" {
		a.tracker.Restore(bl.Counters) // same boot: resume from the last saved counters (gap <= delta.MaxGap)
	}
	if inv, err := a.refreshInventory(); err == nil {
		if err := a.cli.Do("POST", "/api/agent/v1/inventory", inv, nil); err != nil {
			a.Log.Warn("inventory upload failed", "err", err)
		}
	}
	if a.cfg.CollectApps {
		a.startApps()
	}
	defer a.stopApps()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wake := make(chan struct{}, 1)
	upErr := make(chan error, 1)
	go func() { upErr <- a.uploader(ctx, wake) }()
	if err := a.heartbeat(); err != nil {
		var api *client.APIError
		if errors.As(err, &api) && api.Revoked {
			return a.revoked()
		}
		a.Log.Warn("heartbeat failed", "err", err)
	} else {
		MarkStagedHealthy(a.Dir)
	}
	if a.restartForUpdate { // the first heartbeat offered a newer signed release
		return ErrRestartForUpdate
	}
	sampleT := time.NewTicker(time.Duration(a.cfg.InterfaceIntervalS) * time.Second)
	hbT := time.NewTicker(time.Duration(a.cfg.HeartbeatIntervalS) * time.Second)
	invT := time.NewTicker(time.Duration(a.cfg.InventoryIntervalS) * time.Second)
	defer sampleT.Stop()
	defer hbT.Stop()
	defer invT.Stop()
	curIv, curHb, curInv := a.cfg.InterfaceIntervalS, a.cfg.HeartbeatIntervalS, a.cfg.InventoryIntervalS
	for {
		select {
		case <-ctx.Done():
			a.flushPending()
			a.Log.Info("agent stopping; samples flushed to the local buffer")
			return nil
		case err := <-upErr:
			if errors.Is(err, ErrRevoked) {
				return a.revoked()
			}
			return err
		case now := <-sampleT.C:
			s, err := a.sample(now)
			if err != nil {
				a.Log.Warn("sampling failed", "err", err)
				continue
			}
			if s != nil {
				if a.pendingAt.IsZero() {
					a.pendingAt = now
				}
				a.pending = append(a.pending, *s)
			}
			if !a.pendingAt.IsZero() && (now.Sub(a.pendingAt) >= a.uploadInterval() || len(a.pending) >= 500) {
				a.flushPending()
				select {
				case wake <- struct{}{}:
				default:
				}
			}
			if a.cfg.CollectApps && a.apps == nil {
				a.startApps()
			} else if !a.cfg.CollectApps && a.apps != nil {
				a.stopApps()
			}
		case <-hbT.C:
			if err := a.heartbeat(); err != nil {
				var api *client.APIError
				if errors.As(err, &api) && api.Revoked {
					return a.revoked()
				}
				a.lastErr = err.Error()
				a.Log.Warn("heartbeat failed", "err", err)
			}
			if a.restartForUpdate {
				a.flushPending()
				return ErrRestartForUpdate
			}
		case <-invT.C:
			if inv, err := a.refreshInventory(); err == nil {
				if err := a.cli.Do("POST", "/api/agent/v1/inventory", inv, nil); err != nil {
					a.Log.Warn("inventory upload failed", "err", err)
				}
			}
		}
		if a.cfg.InterfaceIntervalS != curIv {
			curIv = a.cfg.InterfaceIntervalS
			sampleT.Reset(time.Duration(curIv) * time.Second)
		}
		if a.cfg.HeartbeatIntervalS != curHb {
			curHb = a.cfg.HeartbeatIntervalS
			hbT.Reset(time.Duration(curHb) * time.Second)
		}
		if a.cfg.InventoryIntervalS != curInv {
			curInv = a.cfg.InventoryIntervalS
			invT.Reset(time.Duration(curInv) * time.Second)
		}
	}
}

// ErrRestartForUpdate asks the service manager to restart the agent into a verified, staged update.
var ErrRestartForUpdate = errors.New("restarting into a verified update")

func (a *Agent) revoked() error {
	a.id.Revoked = true
	_ = state.SaveIdentity(a.Dir, a.id)
	a.Log.Error("the server revoked this agent; it stops reporting until it is enrolled again")
	return ErrRevoked
}
