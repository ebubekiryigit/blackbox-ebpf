package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

const (
	DeviceHistogramBuckets        = 20
	DeviceHistogramMinNS   uint64 = 10000
)

// DiskSeq identifies one gendisk lifetime. Zero means only the reusable Linux
// device address is known, not the identity of a physical drive.
type DeviceID struct {
	Major   uint32 `json:"major"`
	Minor   uint32 `json:"minor"`
	DiskSeq uint64 `json:"disk_sequence,omitempty"`
}

func (d DeviceID) String() string {
	address := fmt.Sprintf("%d:%d", d.Major, d.Minor)
	if d.DiskSeq != 0 {
		return fmt.Sprintf("%s#%d", address, d.DiskSeq)
	}
	return address
}

type BlockDevice struct {
	Device         DeviceID   `json:"device"`
	Name           string     `json:"name"`
	Kind           string     `json:"kind"`
	ObservedMonoNS uint64     `json:"observed_mono_ns"`
	Parent         *DeviceID  `json:"parent,omitempty"`
	Members        []DeviceID `json:"members,omitempty"`
	RAIDLevel      string     `json:"raid_level,omitempty"`
	MapperName     string     `json:"mapper_name,omitempty"`
	Controller     string     `json:"controller,omitempty"`
	Limited        bool       `json:"identity_or_topology_limited,omitempty"`
}

type StorageTopology struct {
	ObservedMonoNS uint64        `json:"observed_mono_ns"`
	Devices        []BlockDevice `json:"devices"`
	Incomplete     bool          `json:"incomplete,omitempty"`
	Reason         string        `json:"reason,omitempty"`
}

type DeviceHistogram [DeviceHistogramBuckets]uint64

func (h *DeviceHistogram) UnmarshalJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	if token != json.Delim('[') {
		return fmt.Errorf("device histogram requires %d buckets", DeviceHistogramBuckets)
	}
	var out DeviceHistogram
	for i := range out {
		if !decoder.More() {
			return fmt.Errorf("device histogram requires %d buckets", DeviceHistogramBuckets)
		}
		if err := decoder.Decode(&out[i]); err != nil {
			return err
		}
	}
	if decoder.More() {
		return fmt.Errorf("device histogram requires %d buckets", DeviceHistogramBuckets)
	}
	if _, err := decoder.Token(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("device histogram contains trailing data")
	}
	*h = out
	return nil
}

type DeviceMetric struct {
	CoveredNS uint64          `json:"covered_ns"`
	Device    DeviceID        `json:"device"`
	Operation string          `json:"operation"`
	Histogram DeviceHistogram `json:"histogram"`
	Count     uint64          `json:"count"`
	Bytes     uint64          `json:"bytes"`
	Anomalies uint64          `json:"anomalies"`
	Critical  uint64          `json:"critical_latency"`
	// Metadata is sampled independently. It is attached only when disk sequence
	// agrees; address-only observations never inherit a physical identity.
	Metadata *BlockDevice `json:"metadata,omitempty"`
}

type BlockMetrics struct {
	HistogramMinNS    uint64         `json:"histogram_min_ns"`
	AttributionMisses uint64         `json:"attribution_misses,omitempty"`
	Devices           []DeviceMetric `json:"devices,omitempty"`
}

func (b *BlockMetrics) Validate() error {
	if b == nil {
		return nil
	}
	if b.HistogramMinNS != DeviceHistogramMinNS {
		return fmt.Errorf("unsupported device histogram bounds %d", b.HistogramMinNS)
	}
	for _, d := range b.Devices {
		switch d.Operation {
		case "read", "write", "flush", "other":
		default:
			return fmt.Errorf("unsupported device operation %q", d.Operation)
		}
		if d.Metadata != nil && (d.Device.DiskSeq == 0 || d.Metadata.Device != d.Device) {
			return fmt.Errorf("device metadata identity mismatch")
		}
	}
	return nil
}

// Clone owns mutable aggregate storage. Metadata snapshots are immutable.
func (b *BlockMetrics) Clone() *BlockMetrics {
	if b == nil {
		return nil
	}
	out := *b
	out.Devices = append([]DeviceMetric(nil), b.Devices...)
	return &out
}

func (b *BlockMetrics) Merge(next *BlockMetrics) {
	if next == nil {
		return
	}
	b.AttributionMisses += next.AttributionMisses
	type key struct {
		id DeviceID
		op string
	}
	indexes := make(map[key]int, len(b.Devices))
	for i, d := range b.Devices {
		indexes[key{d.Device, d.Operation}] = i
	}
	for _, d := range next.Devices {
		k := key{d.Device, d.Operation}
		i, ok := indexes[k]
		if !ok {
			indexes[k] = len(b.Devices)
			b.Devices = append(b.Devices, d)
			continue
		}
		prev := &b.Devices[i]
		prev.CoveredNS += d.CoveredNS
		prev.Count += d.Count
		prev.Bytes += d.Bytes
		prev.Anomalies += d.Anomalies
		prev.Critical += d.Critical
		for j, n := range d.Histogram {
			prev.Histogram[j] += n
		}
		if d.Metadata != nil {
			prev.Metadata = d.Metadata
		}
	}
}
