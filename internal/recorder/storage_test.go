package recorder

import (
	"testing"
	"time"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/analyzer"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
)

func TestDeviceRollupOwnsSlicesAndSeparatesIdentities(t *testing.T) {
	r := New(time.Hour, 1<<20, 0)
	id := model.DeviceID{Major: 259, Minor: 0, DiskSeq: 10}
	m := model.Metric{Family: "block_io", StartMonoNS: 0, EndMonoNS: 1, Block: &model.BlockMetrics{HistogramMinNS: 10000, Devices: []model.DeviceMetric{{Device: id, Operation: "read", Count: 3, Histogram: model.DeviceHistogram{3}}}}}
	r.rollupActive = &retained{}
	r.addRollupMetric(m)
	// A selected mutable rollup must not change when a following interval merges.
	snap := r.SnapshotWindow(0, 1, model.Host{}, model.Health{}, "test")
	m.StartMonoNS, m.EndMonoNS = 1, 2
	m.Block.Devices[0].Count = 7
	m.Block.Devices[0].Device.DiskSeq = 11
	r.addRollupMetric(m)
	got := r.rollupActive.segment.Metrics[0].Block.Devices
	if len(got) != 2 || got[0].Count != 3 || got[1].Count != 7 {
		t.Fatal(got)
	}
	if snap.Segments[0].Metrics[0].Block.Devices[0].Count != 3 {
		t.Fatal("snapshot mutated")
	}
}

func TestRollupPreservesNewDeviceRateDenominator(t *testing.T) {
	r := New(time.Hour, 1<<20, 0)
	r.rollupActive = &retained{}
	for second := uint64(0); second < 10; second++ {
		m := model.Metric{Family: "block_io", StartMonoNS: second * 1e9, EndMonoNS: (second + 1) * 1e9, Block: &model.BlockMetrics{HistogramMinNS: 10000}}
		if second == 9 {
			m.Block.Devices = []model.DeviceMetric{{Device: model.DeviceID{Major: 259, DiskSeq: 1}, Operation: "read", Count: 100, CoveredNS: 1e9}}
		}
		r.addRollupMetric(m)
	}
	c := model.Capture{Segments: []model.Segment{r.rollupActive.segment}}
	got := analyzer.Analyze(c).Devices[0]
	if got.CoveredNS != 1e9 || got.Count != 100 {
		t.Fatalf("rollup diluted newly admitted device rates: %+v", got)
	}
}
