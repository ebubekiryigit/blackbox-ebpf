package model

import (
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func TestDeviceHistogramRejectsChangedLayout(t *testing.T) {
	for _, raw := range []string{`[]`, `[1,2]`, `null`} {
		var h DeviceHistogram
		if err := json.Unmarshal([]byte(raw), &h); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	var h DeviceHistogram
	if err := json.Unmarshal([]byte(`[1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2]`), &h); err != nil {
		t.Fatal(err)
	}
	if h[0] != 1 || h[19] != 2 {
		t.Fatal(h)
	}
}

func TestDeviceHistogramRejectsExcessBucketsBeforeMaterializingThem(t *testing.T) {
	raw := []byte("[" + strings.Repeat("0,", 200000) + "0]")
	var h DeviceHistogram
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := h.UnmarshalJSON(raw)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("oversized histogram accepted")
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 256<<10 {
		t.Fatalf("fixed-width histogram allocated %d bytes", used)
	}
}

func TestBlockMetricsValidateLayoutAndOperation(t *testing.T) {
	m := BlockMetrics{HistogramMinNS: 10000, Devices: []DeviceMetric{{Operation: "read"}}}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	m.HistogramMinNS = 1000000
	if err := m.Validate(); err == nil {
		t.Fatal("accepted changed histogram bounds")
	}
	m.HistogramMinNS = 10000
	m.Devices[0].Operation = "arbitrary"
	if err := m.Validate(); err == nil {
		t.Fatal("accepted unbounded operation")
	}
}
