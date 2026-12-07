package sensor

import (
	"fmt"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
)

func deviceCapacity(cpus, valueSize int) (uint32, error) {
	if cpus <= 0 || valueSize <= 0 || uint64(cpus) > uint64(config.BlockDeviceValueBudget)/uint64(valueSize) {
		return 0, fmt.Errorf("device aggregate value budget cannot cover possible CPUs")
	}
	return uint32(min(uint64(config.BlockDeviceCapacity), uint64(config.BlockDeviceValueBudget)/(uint64(cpus)*uint64(valueSize)))), nil
}
