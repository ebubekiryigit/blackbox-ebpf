//go:build linux && integration

package sensor

import (
	"context"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"github.com/ebubekiryigit/blackbox-ebpf/test/kernelworkload"
)

func TestDeviceAggregatesSurviveNoDetailsAndCapacityExhaustion(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = []string{"block_io"}
	cfg.Strict = true
	cfg.BlockThreshold = 10 * time.Second
	cfg.BlockCritical = 20 * time.Second
	// Preallocate only this fault-injection fixture so allocator pressure cannot
	// make the full-map boundary nondeterministic. Production remains lazy.
	defs := definitions(cfg)
	defs[0].load = func() (*ebpf.CollectionSpec, error) {
		spec, err := loadBlock()
		if err == nil {
			spec.Maps["devices"].Flags = 0
		}
		return spec, err
	}
	ss, _, err := openDefinitions(cfg, defs)
	if err != nil {
		t.Fatal(err)
	}
	s := ss[0].(*kernelSensor)
	defer s.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err = s.Start(ctx, func(model.Event) {}); err != nil {
		t.Fatal(err)
	}
	f := kernelworkload.Open(t)
	workload := func() {
		for i := 0; i < 16; i++ {
			if _, err := f.Write(make([]byte, 64<<10)); err != nil {
				t.Fatal(err)
			}
			if err := f.Sync(); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err = s.Snapshot(0, 0); err != nil {
		t.Fatal(err)
	}
	workload()
	m, err := s.Snapshot(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	var measured uint64
	for _, d := range m.Block.Devices {
		measured += d.Count
		if d.Operation == "flush" && d.Bytes != 0 {
			t.Fatal("flush has bytes", d)
		}
	}
	if measured == 0 || m.Anomalies != 0 {
		t.Fatal("normal requests missing without event details", m)
	}
	// A full map never evicts an admitted generation. Unknown devices keep
	// their family counters, and explicitly lose only device attribution.
	devices := s.collection.Maps["devices"]
	// Detach only this fixture's hooks while replacing its private keys. Otherwise
	// background host I/O could re-admit the live disk between delete and fill.
	for _, l := range s.links {
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	s.links = nil
	iterator := devices.Iterate()
	var key blockDeviceKey
	var keys []blockDeviceKey
	for iterator.Next(&key, s.devicePerCPU) {
		keys = append(keys, key)
	}
	if err := iterator.Err(); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if err := devices.Delete(key); err != nil {
			t.Fatal(err)
		}
	}
	s.devicePrevious = make(map[blockDeviceKey]blockDeviceStats)
	for i := uint32(0); i < devices.MaxEntries(); i++ {
		if err := devices.Update(blockDeviceKey{Major: ^uint32(0), Minor: i, DiskSeq: uint64(i) + 1}, make([]blockDeviceStats, len(s.perCPU)), ebpf.UpdateNoExist); err != nil {
			t.Fatal(err)
		}
	}
	for program, hook := range defs[0].hooks {
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: hook, Program: s.collection.Programs[program]})
		if err != nil {
			t.Fatal(err)
		}
		s.links = append(s.links, l)
	}
	workload()
	m, err = s.Snapshot(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if m.Count == 0 || m.Block.AttributionMisses == 0 || s.Health().State != "healthy" {
		t.Fatalf("capacity broke aggregate collection: %+v %+v", m, s.Health())
	}
	t.Logf("capacity=%d value_budget=%d bytes, matched=%d attribution_misses=%d", s.Health().DeviceCapacity, s.Health().DeviceValueBudget, m.Count, m.Block.AttributionMisses)
}

func deviceMapFixture(t testing.TB, entries uint32) *kernelSensor {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	spec, err := loadBlock()
	if err != nil {
		t.Fatal(err)
	}
	mapping := spec.Maps["devices"].Copy()
	mapping.MaxEntries = entries
	mapping.Flags = 0
	m, err := ebpf.NewMap(mapping)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	return &kernelSensor{collection: &ebpf.Collection{Maps: map[string]*ebpf.Map{"devices": m}}, devicePerCPU: make([]blockDeviceStats, cpus), devicePrevious: make(map[blockDeviceKey]blockDeviceStats)}
}

func TestDeviceHistogramsRemainWhenAllDetailsAreSuppressed(t *testing.T) {
	cfg := config.Default()
	cfg.Enabled = []string{"block_io"}
	cfg.Strict = true
	cfg.BlockThreshold = time.Nanosecond
	cfg.BlockCritical = 2 * time.Nanosecond
	cfg.DetailRate = 1
	ss, _, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := ss[0].(*kernelSensor)
	defer s.Close()
	if _, err = s.Snapshot(0, 0); err != nil {
		t.Fatal(err)
	}
	var boot unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		t.Fatal(err)
	}
	for second := uint64(boot.Sec); second <= uint64(boot.Sec)+2; second++ {
		if err := s.collection.Maps["detail_budgets"].Update(second, uint64(1), ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	f := kernelworkload.Open(t)
	for i := 0; i < 8; i++ {
		if _, err := f.Write(make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
		if err := f.Sync(); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	m, err := s.Snapshot(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	var observed uint64
	for _, d := range m.Block.Devices {
		observed += d.Count
	}
	if observed == 0 || m.Loss.Suppressed == 0 || m.Loss.RingFailures != 0 {
		t.Fatalf("detail admission changed device aggregates: %+v", m)
	}
}

func TestDevicePollDeltasSeparateReusedAddresses(t *testing.T) {
	s := deviceMapFixture(t, 3)
	for _, seq := range []uint64{10, 11, 12} {
		values := make([]blockDeviceStats, len(s.devicePerCPU))
		values[0].Operations[0].Count = seq
		values[0].Operations[0].Histogram[0] = seq
		if err := s.collection.Maps["devices"].Update(blockDeviceKey{Major: 259, DiskSeq: seq}, values, ebpf.UpdateAny); err != nil {
			t.Fatal(err)
		}
	}
	s.topology.Store(&model.StorageTopology{ObservedMonoNS: 50, Devices: []model.BlockDevice{{Device: model.DeviceID{Major: 259, DiskSeq: 12}, Name: "replacement"}}})
	first, err := s.deviceSnapshot(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Devices) != 12 {
		t.Fatal(first)
	}
	for _, d := range first.Devices {
		if d.Operation == "read" && d.Count != d.Device.DiskSeq {
			t.Fatal("generations merged", d)
		}
		if (d.Metadata != nil) != (d.Device.DiskSeq == 12) {
			t.Fatal("address reuse mislabeled", d)
		}
	}
	second, err := s.deviceSnapshot(100, 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range second.Devices {
		if d.Count != 0 || d.Bytes != 0 {
			t.Fatal("cumulative counters counted twice", d)
		}
	}
}

func BenchmarkDeviceSnapshot(b *testing.B) {
	s := deviceMapFixture(b, 128)
	for i := uint32(0); i < 128; i++ {
		if err := s.collection.Maps["devices"].Update(blockDeviceKey{Major: 259, Minor: i, DiskSeq: uint64(i) + 1}, make([]blockDeviceStats, len(s.devicePerCPU)), ebpf.UpdateAny); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.deviceSnapshot(uint64(i), uint64(i+1)); err != nil {
			b.Fatal(err)
		}
	}
}
