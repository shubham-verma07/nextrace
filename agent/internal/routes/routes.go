// Package routes asks the operating system which route it would use for a destination
// (Linux: netlink RTM_GETROUTE, which applies policy routing rules exactly like
// `ip route get`; Windows: GetBestRoute2). Results are cached briefly so route changes
// (VPN connect/disconnect, Wi-Fi roaming) are picked up within the TTL.
package routes

import (
	"net/netip"
	"sync"
	"time"
)

// Result of one lookup.
type Result struct {
	OK      bool
	IfIndex int
	Gateway netip.Addr // invalid when the destination is on-link
}

// Cache wraps a platform lookup with a TTL cache bounded in size.
type Cache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	entries map[netip.Addr]entry
	lookup  func(netip.Addr) Result
}

type entry struct {
	r  Result
	at time.Time
}

// NewCache returns a cache over the platform resolver.
func NewCache(ttl time.Duration, max int) *Cache {
	return &Cache{ttl: ttl, max: max, entries: map[netip.Addr]entry{}, lookup: Lookup}
}

// Get resolves dst, from cache when fresh.
func (c *Cache) Get(dst netip.Addr) Result {
	now := time.Now()
	c.mu.Lock()
	if e, ok := c.entries[dst]; ok && now.Sub(e.at) < c.ttl {
		c.mu.Unlock()
		return e.r
	}
	c.mu.Unlock()
	r := c.lookup(dst)
	c.mu.Lock()
	if len(c.entries) >= c.max {
		c.entries = map[netip.Addr]entry{} // bounded: start over rather than grow
	}
	c.entries[dst] = entry{r, now}
	c.mu.Unlock()
	return r
}

// Flush drops cached results (call after an interface/route change).
func (c *Cache) Flush() {
	c.mu.Lock()
	c.entries = map[netip.Addr]entry{}
	c.mu.Unlock()
}
