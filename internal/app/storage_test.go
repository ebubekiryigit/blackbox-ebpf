package app

import (
	"testing"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/sensor"
)

type topologySensor struct {
	*failingSensor
	topology *model.StorageTopology
}

func (s *topologySensor) StorageTopology() *model.StorageTopology { return s.topology }

func TestCaptureHostPreservesBlockTopologyAcrossOtherSensorProviders(t *testing.T) {
	topology := &model.StorageTopology{ObservedMonoNS: 100, Devices: []model.BlockDevice{{Name: "vda"}}}
	e := &Engine{sensors: []sensor.Sensor{&topologySensor{&failingSensor{name: "block_io"}, topology}, &topologySensor{&failingSensor{name: "tcp"}, nil}}}
	if got := e.captureHost(model.Host{}); got.Storage != topology {
		t.Fatal("another sensor erased saved block topology")
	}
}
