//go:build windows

package procnet

// Fallback returns the platform's collector.
func Fallback() Collector { return NewEStats() }
