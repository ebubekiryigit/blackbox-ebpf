package analyzer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/terminal"
)

// Independent map reads can include a device observation not yet present in
// the saved family sample. Use it as evidence without changing family totals.
func blockDeviceSignals(r Report) (slow, critical uint64) {
	for _, d := range r.Devices {
		slow += d.Anomalies
		critical += d.Critical
	}
	return
}

func blockDeviceEvidence(r Report) []EvidenceRef {
	var refs []EvidenceRef
	for i, d := range r.Devices {
		if d.Anomalies == 0 && d.Critical == 0 {
			continue
		}
		refs = append(refs, EvidenceRef{Kind: "block_device", Index: i, Value: fmt.Sprintf("%s %s: slow=%d critical=%d", d.Device.String(), d.Operation, d.Anomalies, d.Critical)})
		if len(refs) == 5 {
			break
		}
	}
	return refs
}

func deviceSummaries(c model.Capture) ([]model.DeviceMetric, uint64) {
	type key struct {
		id model.DeviceID
		op string
	}
	indexes := map[key]int{}
	var out []model.DeviceMetric
	var misses uint64
	for _, seg := range c.Segments {
		for _, m := range seg.Metrics {
			if m.Block == nil {
				continue
			}
			misses += m.Block.AttributionMisses
			for _, d := range m.Block.Devices {
				k := key{d.Device, d.Operation}
				i, ok := indexes[k]
				if !ok {
					i = len(out)
					indexes[k] = i
					out = append(out, d)
				} else {
					p := &out[i]
					p.CoveredNS += d.CoveredNS
					p.Count += d.Count
					p.Bytes += d.Bytes
					p.Anomalies += d.Anomalies
					p.Critical += d.Critical
					for j, n := range d.Histogram {
						p.Histogram[j] += n
					}
					if d.Metadata != nil {
						p.Metadata = d.Metadata
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		if a.Anomalies != b.Anomalies {
			return a.Anomalies > b.Anomalies
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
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
	return out, misses
}

// Rank disks by critical observations first, then slow observations, across
// their operation rows. Counts belong to one disk lifetime and one layer.
func storageHighlight(r Report) []string {
	type counts struct{ slow, critical uint64 }
	totals := make(map[model.DeviceID]counts)
	for _, m := range r.Devices {
		if m.Anomalies == 0 && m.Critical == 0 {
			continue
		}
		c := totals[m.Device]
		c.slow += m.Anomalies
		c.critical += m.Critical
		totals[m.Device] = c
	}
	var best model.DeviceID
	var highest counts
	for _, m := range r.Devices {
		c := totals[m.Device]
		if c.critical > highest.critical || (c.critical == highest.critical && c.slow > highest.slow) {
			best, highest = m.Device, c
		}
	}
	if highest == (counts{}) {
		return nil
	}
	label := best.String()
	if best.DiskSeq != 0 {
		for _, m := range r.Devices {
			if m.Device == best && m.Metadata != nil && m.Metadata.Name != "" {
				label = terminal.Clean(m.Metadata.Name) + " (" + label + ")"
				break
			}
		}
	} else {
		label += " (address only)"
	}
	lines := []string{fmt.Sprintf("Block device to review: %s · %s slow · %s critical.", label, terminal.Count(highest.slow), terminal.Count(highest.critical))}
	if layers := sampledStorageLayers(r.Host.Storage, best); len(layers) != 0 {
		const layerLimit = 4
		detail := strings.Join(layers[:min(layerLimit, len(layers))], ", ")
		if len(layers) > layerLimit {
			detail += fmt.Sprintf(" and %d more", len(layers)-layerLimit)
		}
		lines = append(lines, "Sampled upper layers: "+detail+".")
	}
	return lines
}

func sampledStorageLayers(topology *model.StorageTopology, disk model.DeviceID) []string {
	if topology == nil || disk.DiskSeq == 0 {
		return nil
	}
	upper := make(map[model.DeviceID][]model.BlockDevice)
	for _, node := range topology.Devices {
		if node.Parent != nil {
			upper[*node.Parent] = append(upper[*node.Parent], node)
		}
		for _, member := range node.Members {
			upper[member] = append(upper[member], node)
		}
	}
	var layers []string
	queue := []model.DeviceID{disk}
	seen := map[model.DeviceID]bool{disk: true}
	for len(queue) != 0 {
		id := queue[0]
		queue = queue[1:]
		for _, node := range upper[id] {
			if seen[node.Device] {
				continue
			}
			seen[node.Device] = true
			queue = append(queue, node.Device)
			switch node.Kind {
			case "raid":
				label := terminal.Clean(node.Name)
				if node.RAIDLevel != "" {
					label += " (" + terminal.Clean(node.RAIDLevel) + ")"
				}
				layers = append(layers, label)
			case "device_mapper":
				label := terminal.Clean(node.Name)
				if node.MapperName != "" {
					label = terminal.Clean(node.MapperName) + " (" + label + ")"
				}
				layers = append(layers, label)
			}
		}
	}
	return layers
}

func renderStorage(b *strings.Builder, r Report, options RenderOptions) {
	t := options.Theme
	if len(r.Devices) == 0 && r.Host.Storage == nil {
		return
	}
	limit := options.EventLimit
	if limit <= 0 {
		limit = config.Default().Report.Events
		if options.Verbose {
			limit = config.Default().Report.VerboseEvents
		}
	}
	t.Section(b, "BLOCK DEVICES")
	if len(r.Devices) == 0 {
		t.Line(b, terminal.Muted, "  ", "No device-level request intervals retained.")
	}
	rows := []string{}
	tones := []terminal.Tone{}
	for _, m := range r.Devices[:min(len(r.Devices), limit)] {
		label := m.Device.String()
		if m.Metadata != nil {
			label = terminal.Clean(m.Metadata.Name) + " (" + label + ")"
		}
		if m.Device.DiskSeq == 0 {
			label += " · address only"
		}
		seconds := float64(m.CoveredNS) / 1e9
		rate, bytes := "—", "—"
		if seconds > 0 {
			rate = fmt.Sprintf("%.1f", float64(m.Count)/seconds)
			bytes = fmt.Sprintf("%.2f", float64(m.Bytes)/seconds/(1<<20))
		}
		tone := terminal.Good
		if m.Count == 0 {
			tone = terminal.Info
		}
		if m.Anomalies > 0 {
			tone = terminal.Warning
		}
		if m.Critical > 0 {
			tone = terminal.Critical
		}
		rows = append(rows, fmt.Sprintf("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d / %d", label, m.Operation, terminal.Count(m.Count), rate, bytes, histogramPercentile(m.Histogram[:], model.DeviceHistogramMinNS, 50), histogramPercentile(m.Histogram[:], model.DeviceHistogramMinNS, 95), histogramPercentile(m.Histogram[:], model.DeviceHistogramMinNS, 99), m.Anomalies, m.Critical))
		tones = append(tones, tone)
	}
	if len(rows) > 0 {
		t.Table(b, "Device\tOp\tRequests\tIOPS\tMiB/s\tp50\tp95\tp99\tSlow / Critical", rows, tones)
	}
	if len(r.Devices) > limit {
		t.Line(b, terminal.Muted, "  ", fmt.Sprintf("%d more device/operation rows; use --verbose or --json.", len(r.Devices)-limit))
	}
	t.Line(b, terminal.Muted, "  ", "Device rows subdivide measured requests. Do not sum stacked layers as application I/O. Latency is dispatch to final completion, excluding pre-dispatch queue time.")
	t.Line(b, terminal.Muted, "  ", "Rates use retained complete intervals for each device/operation. Metadata names require a matching disk sequence; otherwise numeric identity is retained.")
	if topology := r.Host.Storage; topology != nil {
		t.Section(b, "STORAGE TOPOLOGY · SAMPLED")
		t.Line(b, terminal.Muted, "  ", "Observed "+reportTime(r.Host.Wall(topology.ObservedMonoNS))+" UTC; relationships describe this sample, not historical membership.")
		names := map[model.DeviceID]string{}
		measured := map[model.DeviceID]bool{}
		for _, d := range topology.Devices {
			names[d.Device] = d.Name
		}
		for _, d := range r.Devices {
			measured[d.Device] = true
		}
		rows = nil
		for _, d := range topology.Devices[:min(len(topology.Devices), limit)] {
			detail := d.Kind
			if d.RAIDLevel != "" {
				detail += " " + d.RAIDLevel
			}
			if d.MapperName != "" {
				detail += " · " + d.MapperName
			}
			if d.Controller != "" {
				detail += " · controller " + d.Controller
			}
			relation := []string{}
			describe := func(id model.DeviceID) string {
				if name := names[id]; name != "" {
					return name + " (" + id.String() + ")"
				}
				return id.String()
			}
			if d.Parent != nil {
				relation = append(relation, "partition of "+describe(*d.Parent))
			}
			for _, id := range d.Members {
				relation = append(relation, "member "+describe(id))
			}
			state := "unmeasured"
			if measured[d.Device] && d.Device.DiskSeq != 0 {
				state = "request metrics"
			}
			if d.Limited {
				detail += " · limited identity/topology"
			}
			rows = append(rows, terminal.Clean(d.Name)+"\t"+d.Device.String()+"\t"+terminal.Clean(detail)+"\t"+state+"\t"+terminal.Clean(strings.Join(relation, ", ")))
		}
		t.Table(b, "Device\tAddress\tLayer\tEvidence\tRelationships", rows, nil)
		if len(topology.Devices) > limit {
			t.Line(b, terminal.Muted, "  ", fmt.Sprintf("%d more topology nodes; use --verbose or --json.", len(topology.Devices)-limit))
		}
		if topology.Incomplete {
			t.Notice(b, terminal.Info, "Topology incomplete", topology.Reason)
		}
		t.Line(b, terminal.Muted, "  ", "Unmeasured means no matching request-level intervals, not healthy or zero latency. RAID members do not establish logical-array latency. SMART and hardware health are not collected.")
	}
}
