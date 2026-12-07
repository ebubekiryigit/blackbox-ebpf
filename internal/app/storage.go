package app

import "github.com/ebubekiryigit/blackbox-ebpf/internal/model"

// Metadata is sampled off-loop. Captures retain the immutable latest view and
// its own observation time, not a claim about historical stack membership.
func (e *Engine) captureHost(host model.Host) model.Host {
	for _, s := range e.sensors {
		if s.Name() != "block_io" {
			continue
		}
		if provider, ok := s.(interface{ StorageTopology() *model.StorageTopology }); ok {
			host.Storage = provider.StorageTopology()
		}
	}
	return host
}
