// Package model holds the wire types shared by the agent and the NexTrace API (protocol v1).
package model

// Interface types. Only physical uplinks (ethernet, wifi, cellular) are "counted" into the
// endpoint total; loopback, virtual (bridges, veth, Hyper-V, Docker) and VPN tunnels are reported
// but excluded so tunnelled or host-internal traffic is never double counted.
const (
	IfEthernet = "ethernet"
	IfWifi     = "wifi"
	IfCellular = "cellular"
	IfVPN      = "vpn"
	IfVirtual  = "virtual"
	IfLoopback = "loopback"
	IfOther    = "other"
)

// Traffic categories.
const (
	CatInternet     = "internet"
	CatLAN          = "lan"
	CatVPN          = "vpn"
	CatLocalhost    = "localhost"
	CatMulticast    = "multicast"
	CatUnclassified = "unclassified"
)

// IsUplink reports whether an interface type is inside the measurement boundary.
func IsUplink(t string) bool { return t == IfEthernet || t == IfWifi || t == IfCellular }

// Counters are raw, monotonically increasing OS interface counters.
type Counters struct {
	RxBytes, TxBytes, RxPackets, TxPackets uint64
}

// IfInfo describes one network interface (inventory).
type IfInfo struct {
	Name           string   `json:"name"`
	Index          int      `json:"index,omitempty"`
	Description    string   `json:"description,omitempty"`
	MAC            string   `json:"mac,omitempty"`
	Type           string   `json:"if_type"`
	Counted        bool     `json:"counted"`
	State          string   `json:"state"`
	SpeedMbps      int64    `json:"speed_mbps,omitempty"`
	MTU            int      `json:"mtu,omitempty"`
	Addresses      []string `json:"addresses,omitempty"`
	IsDefaultRoute bool     `json:"is_default_route"`
}

// IfSample is one interval's delta for one interface.
type IfSample struct {
	Name      string `json:"name"`
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	TxPackets uint64 `json:"tx_packets"`
	Counted   bool   `json:"counted"`
	Reset     bool   `json:"reset,omitempty"`
}

// CatSample is one interval's bytes for one traffic category.
type CatSample struct {
	Category string `json:"category"`
	RxBytes  uint64 `json:"rx_bytes"`
	TxBytes  uint64 `json:"tx_bytes"`
}

// AppSample is one interval's bytes for one process (and protocol/category).
type AppSample struct {
	AppName     string `json:"app_name"`
	ExePath     string `json:"exe_path,omitempty"`
	PID         int    `json:"pid,omitempty"`
	ProcStart   int64  `json:"proc_start,omitempty"` // unix ms
	Protocol    string `json:"protocol"`
	Category    string `json:"category"`
	RxBytes     uint64 `json:"rx_bytes"`
	TxBytes     uint64 `json:"tx_bytes"`
	Connections int    `json:"connections"`
	TopRemote   string `json:"top_remote,omitempty"`
	Source      string `json:"source"`
	Confidence  string `json:"confidence"`
}

// Sample is everything measured in one collection interval.
type Sample struct {
	TS         string      `json:"ts"`
	IntervalS  float64     `json:"interval_s"`
	Interfaces []IfSample  `json:"interfaces"`
	Categories []CatSample `json:"categories,omitempty"`
	Apps       []AppSample `json:"apps,omitempty"`
}

// Batch is one upload.
type Batch struct {
	BatchID string   `json:"batch_id"`
	Samples []Sample `json:"samples"`
}

// Route is a routing table entry (inventory only; classification asks the OS per destination).
type Route struct {
	Dst     string `json:"dst"`
	Gateway string `json:"gw,omitempty"`
	Dev     string `json:"dev"`
	Metric  int    `json:"metric,omitempty"`
	Table   int    `json:"table,omitempty"`
}

// Inventory is sent at enrolment and every inventory interval.
type Inventory struct {
	Hostname   string            `json:"hostname"`
	PrimaryIP  string            `json:"primary_ip,omitempty"`
	OSName     string            `json:"os_name,omitempty"`
	OSVersion  string            `json:"os_version,omitempty"`
	Interfaces []IfInfo          `json:"interfaces"`
	Routes     []Route           `json:"routes,omitempty"`
	Collectors map[string]string `json:"collectors,omitempty"`
}

// Config is delivered by the server (Settings › Endpoint agents, plus per-agent overrides).
type Config struct {
	InterfaceIntervalS  int      `json:"interface_interval_s"`
	AppIntervalS        int      `json:"app_interval_s"`
	HeartbeatIntervalS  int      `json:"heartbeat_interval_s"`
	InventoryIntervalS  int      `json:"inventory_interval_s"`
	ProcessIntervalS    int      `json:"process_interval_s"`
	UploadIntervalS     int      `json:"upload_interval_s"`
	IdleUploadIntervalS int      `json:"idle_upload_interval_s"`
	IdleThresholdBps    float64  `json:"idle_threshold_bps"`
	BufferMaxMB         int      `json:"buffer_max_mb"`
	CollectApps         bool     `json:"collect_apps"`
	LANSubnets          []string `json:"lan_subnets"`
	Hash                string   `json:"hash"`
}

// DefaultConfig matches the server defaults (Part 16 collection intervals).
func DefaultConfig() Config {
	return Config{InterfaceIntervalS: 5, AppIntervalS: 5, HeartbeatIntervalS: 30, InventoryIntervalS: 300, ProcessIntervalS: 60,
		UploadIntervalS: 30, IdleUploadIntervalS: 120, IdleThresholdBps: 8000, BufferMaxMB: 64, CollectApps: true}
}

// Sanitize clamps a server-delivered config to safe bounds.
func (c Config) Sanitize() Config {
	clamp := func(v, lo, hi, def int) int {
		if v == 0 {
			return def
		}
		if v < lo {
			return lo
		}
		if v > hi {
			return hi
		}
		return v
	}
	d := DefaultConfig()
	c.InterfaceIntervalS = clamp(c.InterfaceIntervalS, 2, 60, d.InterfaceIntervalS)
	c.AppIntervalS = clamp(c.AppIntervalS, 2, 60, d.AppIntervalS)
	c.HeartbeatIntervalS = clamp(c.HeartbeatIntervalS, 10, 300, d.HeartbeatIntervalS)
	c.InventoryIntervalS = clamp(c.InventoryIntervalS, 60, 3600, d.InventoryIntervalS)
	c.ProcessIntervalS = clamp(c.ProcessIntervalS, 10, 600, d.ProcessIntervalS)
	c.UploadIntervalS = clamp(c.UploadIntervalS, 5, 300, d.UploadIntervalS)
	c.IdleUploadIntervalS = clamp(c.IdleUploadIntervalS, 30, 900, d.IdleUploadIntervalS)
	c.BufferMaxMB = clamp(c.BufferMaxMB, 4, 1024, d.BufferMaxMB)
	return c
}
