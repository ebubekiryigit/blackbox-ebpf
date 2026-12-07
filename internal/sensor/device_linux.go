//go:build linux

package sensor

import (
	"fmt"
	"sort"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/storage"
)

func (s *kernelSensor) StorageTopology() *model.StorageTopology { return s.topology.Load() }

func (s *kernelSensor) deviceSnapshot(start, end uint64) (*model.BlockMetrics, error) {
	out := &model.BlockMetrics{HistogramMinNS: model.DeviceHistogramMinNS}
	m := s.collection.Maps["devices"]
	if m == nil {
		return nil, fmt.Errorf("device aggregate map is missing")
	}
	iterator := m.Iterate()
	var key blockDeviceKey
	topology := s.topology.Load()
	// Keys are never removed while hooks are attached. Retired generations retain
	// their final deltas and consume capacity until daemon restart, avoiding a
	// delete/update race that could silently reset cumulative observations.
	for n := uint32(0); iterator.Next(&key, s.devicePerCPU); n++ {
		if n >= m.MaxEntries() {
			return nil, fmt.Errorf("device aggregate iteration exceeded capacity")
		}
		var sum blockDeviceStats
		for _, cpu := range s.devicePerCPU {
			for i, o := range cpu.Operations {
				v := &sum.Operations[i]
				v.Count += o.Count
				v.Bytes += o.Bytes
				v.Anomalies += o.Anomalies
				v.Critical += o.Critical
				for j, b := range o.Histogram {
					v.Histogram[j] += b
				}
			}
		}
		prev := s.devicePrevious[key]
		s.devicePrevious[key] = sum
		id := model.DeviceID{Major: key.Major, Minor: key.Minor, DiskSeq: key.DiskSeq}
		metadata := storage.Metadata(topology, id, end)
		for i, o := range sum.Operations {
			p := prev.Operations[i]
			d := model.DeviceMetric{Device: id, Operation: []string{"read", "write", "flush", "other"}[i], Count: delta(o.Count, p.Count), Bytes: delta(o.Bytes, p.Bytes), Anomalies: delta(o.Anomalies, p.Anomalies), Critical: delta(o.Critical, p.Critical)}
			for j, b := range o.Histogram {
				d.Histogram[j] = delta(b, p.Histogram[j])
			}
			d.Metadata = metadata
			d.CoveredNS = end - start
			out.Devices = append(out.Devices, d)
		}
	}
	if err := iterator.Err(); err != nil {
		return nil, fmt.Errorf("read device aggregates: %w", err)
	}
	sort.Slice(out.Devices, func(i, j int) bool {
		a, b := out.Devices[i], out.Devices[j]
		if a.Device.Major != b.Device.Major {
			return a.Device.Major < b.Device.Major
		}
		if a.Device.Minor != b.Device.Minor {
			return a.Device.Minor < b.Device.Minor
		}
		if a.Device.DiskSeq != b.Device.DiskSeq {
			return a.Device.DiskSeq < b.Device.DiskSeq
		}
		return a.Operation < b.Operation
	})
	return out, nil
}
