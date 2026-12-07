package capture_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/capture"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/recorder"
)

func TestFullDeviceHistoryFitsCaptureBudget(t *testing.T) {
	cfg := config.Default()
	now := uint64(time.Hour)
	r := recorder.New(24*time.Hour, cfg.RecorderBudgetBytes, now)
	worst := strings.Repeat("\x01", config.StorageStringBytes)
	block := &model.BlockMetrics{HistogramMinNS: 10000}
	for disk := 0; disk < config.BlockDeviceCapacity; disk++ {
		id := model.DeviceID{Major: 259, Minor: uint32(disk), DiskSeq: uint64(disk) + 1}
		info := &model.BlockDevice{Device: id, Name: worst, Kind: worst, ObservedMonoNS: now, RAIDLevel: worst, MapperName: worst, Controller: worst}
		for _, op := range []string{"read", "write", "flush", "other"} {
			d := model.DeviceMetric{Device: id, CoveredNS: uint64(time.Second), Operation: op, Count: ^uint64(0), Bytes: ^uint64(0), Anomalies: ^uint64(0), Critical: ^uint64(0), Metadata: info}
			for i := range d.Histogram {
				d.Histogram[i] = ^uint64(0)
			}
			block.Devices = append(block.Devices, d)
		}
	}
	for i := 0; i < 2000; i++ {
		next := now + uint64(time.Second)
		if !r.Metric(model.Metric{Family: "block_io", StartMonoNS: now, EndMonoNS: next, Block: block}, next) {
			t.Fatal("device interval dropped before compaction")
		}
		now = next
		if r.Health().EvictedSegments > 0 {
			break
		}
	}
	if h := r.Health(); h.EvictedSegments == 0 || h.RetainedBytes > cfg.RecorderBudgetBytes {
		t.Fatal("device budget not exercised", h)
	}
	c := r.Snapshot(24*time.Hour, now, model.Host{ClockSource: "boottime", AnchorMonoNS: now, AnchorWall: time.Now().UTC()}, r.Health(), "ebpf")
	var encoded bytes.Buffer
	if err := (capture.Container{}).Write(&encoded, c); err != nil {
		t.Fatal(err)
	}
	decoded, err := (capture.Container{}).Read(bytes.NewReader(encoded.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Segments) != len(c.Segments) {
		t.Fatal("device history lost")
	}
}

func TestCaptureRejectsUnsupportedDeviceHistogramLayout(t *testing.T) {
	c := model.Capture{Host: model.Host{ClockSource: "synthetic", AnchorWall: time.Now()}, Manifest: model.Manifest{FormatVersion: model.FormatVersion, EndMonoNS: 1}, Segments: []model.Segment{{Metrics: []model.Metric{{Family: "block_io", EndMonoNS: 1, Block: &model.BlockMetrics{HistogramMinNS: 1000000}}}}}}
	var b bytes.Buffer
	if err := (capture.Container{}).Write(&b, c); err != nil {
		t.Fatal(err)
	}
	if _, err := (capture.Container{}).Read(&b); err == nil {
		t.Fatal("device buckets silently reinterpreted")
	}
}

func TestCaptureRejectsDeviceCoverageOutsideItsInterval(t *testing.T) {
	block := &model.BlockMetrics{HistogramMinNS: 10000, Devices: []model.DeviceMetric{{Operation: "read", CoveredNS: 2}}}
	c := model.Capture{Host: model.Host{ClockSource: "synthetic", AnchorWall: time.Now()}, Manifest: model.Manifest{FormatVersion: model.FormatVersion, EndMonoNS: 1}, Segments: []model.Segment{{Metrics: []model.Metric{{Family: "block_io", EndMonoNS: 1, Block: block}}}}}
	var b bytes.Buffer
	if err := (capture.Container{}).Write(&b, c); err != nil {
		t.Fatal(err)
	}
	if _, err := (capture.Container{}).Read(&b); err == nil || !strings.Contains(err.Error(), "coverage exceeds") {
		t.Fatal("invalid device interval accepted", err)
	}
}
