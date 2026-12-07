package analyzer

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
)

func TestDeviceAnalysisKeepsScopesAndFamilyTotalsSeparate(t *testing.T) {
	id := model.DeviceID{Major: 259, DiskSeq: 10}
	c := model.Capture{Host: model.Host{Storage: &model.StorageTopology{ObservedMonoNS: 2, Devices: []model.BlockDevice{{Device: model.DeviceID{Major: 9}, Name: "md0", Kind: "raid", RAIDLevel: "raid1", Members: []model.DeviceID{id}}}}}, Manifest: model.Manifest{EndMonoNS: 2e9}, Segments: []model.Segment{{Metrics: []model.Metric{
		{Family: "block_io", EndMonoNS: 1e9, Count: 4, Block: &model.BlockMetrics{HistogramMinNS: 10000, Devices: []model.DeviceMetric{{Device: id, CoveredNS: 1e9, Operation: "read", Count: 3, Bytes: 12288, Histogram: model.DeviceHistogram{3}, Metadata: &model.BlockDevice{Device: id, Name: "nvme0n1"}}, {Device: id, CoveredNS: 1e9, Operation: "flush", Count: 1, Histogram: model.DeviceHistogram{0, 1}}}}},
		{Family: "block_io", StartMonoNS: 1e9, EndMonoNS: 2e9, Count: 2, Block: &model.BlockMetrics{HistogramMinNS: 10000, Devices: []model.DeviceMetric{{Device: id, CoveredNS: 1e9, Operation: "read", Count: 2, Bytes: 8192, Histogram: model.DeviceHistogram{2}}}}},
	}}}}
	r := Analyze(c)
	if r.Signals[0].Count != 6 {
		t.Fatal("device subdivisions double-counted family totals")
	}
	if len(r.Devices) != 2 {
		t.Fatalf("device operation scopes lost: %+v", r.Devices)
	}
	for _, d := range r.Devices {
		if d.Operation == "read" && (d.Count != 5 || d.Bytes != 20480 || d.CoveredNS != 2e9) {
			t.Fatal(d)
		}
	}
	var out bytes.Buffer
	if err := Render(&out, r); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"BLOCK DEVICES", "nvme0n1", "<10µs", "md0", "unmeasured", "raid1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s: %s", want, out.String())
		}
	}
}

func TestDeviceAttributionLossCannotProduceCompleteEvidence(t *testing.T) {
	c := model.Capture{Segments: []model.Segment{{Metrics: []model.Metric{{Family: "block_io", EndMonoNS: 1e9, Count: 3, Block: &model.BlockMetrics{HistogramMinNS: 10000, AttributionMisses: 3}}}}}}
	r := Analyze(c)
	found := false
	for _, reason := range r.Assessment.Reasons {
		if reason.Code == "device_attribution_missing" && reason.Count == 3 && reason.Limited {
			found = true
		}
	}
	if !found {
		t.Fatal("device attribution loss hidden", r.Assessment)
	}
}

func TestDeviceIdentityLimitationDoesNotImplyLostFamilyEvidence(t *testing.T) {
	c := model.Capture{Manifest: model.Manifest{EndMonoNS: 1e9, Health: model.Health{Sensors: []model.SensorHealth{{Name: "block_io", State: "healthy", DeviceCapacity: 128}, {Name: "scheduler", State: "disabled"}, {Name: "tcp", State: "disabled"}, {Name: "oom", State: "disabled"}}}}, Segments: []model.Segment{{Metrics: []model.Metric{{Family: "block_io", EndMonoNS: 1e9, Count: 1}}}}}
	r := Analyze(c)
	if r.Assessment.EvidenceState != "complete" {
		t.Fatal(r.Assessment)
	}
	found := false
	for _, n := range r.Assessment.Reasons {
		if n.Code == "block_device_identity_limited" && !n.Limited {
			found = true
		}
	}
	if !found {
		t.Fatal("missing disk identity capability note")
	}
}

func TestTextDistinguishesReusedDiskAddresses(t *testing.T) {
	block := &model.BlockMetrics{HistogramMinNS: 10000, Devices: []model.DeviceMetric{
		{Device: model.DeviceID{Major: 259, DiskSeq: 10}, Operation: "read", Count: 1, CoveredNS: 1e9},
		{Device: model.DeviceID{Major: 259, DiskSeq: 11}, Operation: "read", Count: 1, CoveredNS: 1e9},
	}}
	c := model.Capture{Segments: []model.Segment{{Metrics: []model.Metric{{Family: "block_io", EndMonoNS: 1e9, Block: block}}}}}
	var out bytes.Buffer
	if err := Render(&out, Analyze(c)); err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"259:0#10", "259:0#11"} {
		if !strings.Contains(out.String(), label) {
			t.Fatal("indistinguishable device lifetimes", out.String())
		}
	}
}

func TestDeviceAnomalyEvidenceSurvivesIndependentMapSampling(t *testing.T) {
	for _, critical := range []uint64{0, 1} {
		block := &model.BlockMetrics{HistogramMinNS: 10000, Devices: []model.DeviceMetric{{Device: model.DeviceID{Major: 259, DiskSeq: 10}, Operation: "read", Count: 1, Anomalies: 1, Critical: critical, CoveredNS: 1e9}}}
		c := model.Capture{Manifest: model.Manifest{EndMonoNS: 1e9, Health: model.Health{Sensors: []model.SensorHealth{{Name: "block_io", State: "healthy"}, {Name: "scheduler", State: "disabled"}, {Name: "tcp", State: "disabled"}, {Name: "oom", State: "disabled"}}}}, Segments: []model.Segment{{Metrics: []model.Metric{{Family: "block_io", EndMonoNS: 1e9, Block: block}}}}}
		r := Analyze(c)
		if r.Assessment.Observed.Slow != 1 || r.Assessment.Observed.Critical != critical || r.Signals[0].Count != 0 {
			t.Fatal("device evidence hidden or family totals overwritten", r.Assessment, r.Signals)
		}
		want := "warning"
		if critical > 0 {
			want = "critical"
		}
		if r.Assessment.Severity != want {
			t.Fatal(r.Assessment)
		}
		var out bytes.Buffer
		if err := Render(&out, r); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "No completed I/O requests measured") {
			t.Fatal("device evidence contradicted by family card", out.String())
		}
	}
}

func TestReportHighlightsDiskAndSampledStackBeforeTables(t *testing.T) {
	disk := model.DeviceID{Major: 259, DiskSeq: 10}
	partition := model.DeviceID{Major: 259, Minor: 1}
	md := model.DeviceID{Major: 9, DiskSeq: 20}
	mapper := model.DeviceID{Major: 253, DiskSeq: 30}
	meta := model.BlockDevice{Device: disk, Name: "nvme0n1"}
	r := Report{
		Host: model.Host{Storage: &model.StorageTopology{Devices: []model.BlockDevice{
			{Device: mapper, Name: "dm-0", Kind: "device_mapper", MapperName: "database", Members: []model.DeviceID{md}},
			{Device: md, Name: "md0", Kind: "raid", RAIDLevel: "raid1", Members: []model.DeviceID{partition}},
			{Device: partition, Name: "nvme0n1p1", Kind: "partition", Parent: &disk},
			meta,
			{Device: model.DeviceID{Major: 9, Minor: 1}, Name: "unrelated", Kind: "raid", Members: []model.DeviceID{{Major: 259, DiskSeq: 11}}},
		}}},
		Devices: []model.DeviceMetric{
			{Device: model.DeviceID{Major: 8, DiskSeq: 9}, Anomalies: 200},
			{Device: disk, Metadata: &meta, Operation: "read", Anomalies: 4, Critical: 2},
			{Device: disk, Metadata: &meta, Operation: "write", Anomalies: 5, Critical: 1},
		},
	}
	var out bytes.Buffer
	if err := RenderWithOptions(&out, r, RenderOptions{EventLimit: 1}); err != nil {
		t.Fatal(err)
	}
	beforeTables, _, _ := strings.Cut(out.String(), "BLOCK DEVICES")
	highlight := strings.Join(strings.Fields(beforeTables), " ")
	for _, want := range []string{"nvme0n1", "9 slow", "3 critical", "md0 (raid1)", "database"} {
		if !strings.Contains(highlight, want) {
			t.Fatalf("missing %q before device tables:\n%s", want, highlight)
		}
	}
	if strings.Contains(highlight, "unrelated") {
		t.Fatal("a different disk generation appeared in the highlight")
	}
}
