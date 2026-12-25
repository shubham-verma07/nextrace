//go:build linux

package procnet

// Fallback returns the platform's non-eBPF collector.
func Fallback() Collector { return NewSockDiag() }
