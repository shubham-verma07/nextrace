//go:build !linux

package ebpf

import (
	"errors"

	"nextrace/agent/internal/procnet"
)

// Collector is unavailable outside Linux.
type Collector struct{}

// Mode is unused outside Linux.
var Mode string

func Check() error                                    { return errors.New("eBPF is Linux only") }
func Load() (*Collector, error)                       { return nil, Check() }
func (c *Collector) Name() string                     { return "ebpf" }
func (c *Collector) Confidence() string               { return "high" }
func (c *Collector) Close()                           {}
func (c *Collector) Collect() ([]procnet.Flow, error) { return nil, Check() }
