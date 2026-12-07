// Package storage samples visible Linux block topology. It performs no device
// commands and has no dependency on BPF or the recorder's single-writer loop.
package storage

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
)

// Scan returns an immutable, bounded snapshot. Relationships describe this
// sample, not historical membership or end-to-end logical-device latency.
func Scan(root string, now uint64) *model.StorageTopology {
	out := &model.StorageTopology{ObservedMonoNS: now}
	limited := func() {
		out.Incomplete = true
		out.Reason = "Some block topology was unavailable or exceeded the bounded sysfs scan; numeric measurements remain valid."
	}
	names, err := entries(filepath.Join(root, "class/block"), config.StorageTopologyNodes)
	if err != nil {
		limited()
	}
	paths := make(map[string]string, len(names))
	indexes := make(map[string]int, len(names))
	text := func(path string) string {
		value, err := boundedText(path)
		if err != nil {
			if !os.IsNotExist(err) {
				limited()
			}
			return ""
		}
		return value
	}
	for _, name := range names {
		if len(name) > config.StorageStringBytes {
			limited()
			continue
		}
		p := filepath.Join(root, "class/block", name)
		id, ok := address(text(filepath.Join(p, "dev")))
		if !ok {
			limited()
			continue
		}
		id.DiskSeq, _ = strconv.ParseUint(text(filepath.Join(p, "diskseq")), 10, 64)
		d := model.BlockDevice{Device: id, Name: name, Kind: "disk", ObservedMonoNS: now, Limited: id.DiskSeq == 0}
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			limited()
			continue
		}
		paths[name] = resolved
		switch {
		case text(filepath.Join(p, "partition")) != "":
			d.Kind = "partition"
		case text(filepath.Join(p, "md/level")) != "":
			d.Kind = "raid"
			d.RAIDLevel = text(filepath.Join(p, "md/level"))
		case text(filepath.Join(p, "dm/name")) != "":
			d.Kind = "device_mapper"
			d.MapperName = text(filepath.Join(p, "dm/name"))
		case strings.HasPrefix(name, "nvme"):
			d.Kind = "nvme_namespace"
			controller := filepath.Base(filepath.Dir(resolved))
			if nvmeController(controller) {
				d.Controller = controller
			}
			transport := text(filepath.Join(filepath.Dir(resolved), "transport"))
			if strings.Contains(resolved, "nvme-subsystem") || strings.Contains(name, "c") || (transport != "" && transport != "pcie") {
				d.Limited = true
			}
		case strings.HasPrefix(name, "vd"):
			d.Kind = "virtio"
		case strings.HasPrefix(name, "loop"):
			d.Kind = "loop"
		}
		// A hot-unplug/replacement during the scan must not mix generations.
		last, valid := address(text(filepath.Join(p, "dev")))
		last.DiskSeq, _ = strconv.ParseUint(text(filepath.Join(p, "diskseq")), 10, 64)
		if !valid || last != id {
			limited()
			continue
		}
		indexes[name] = len(out.Devices)
		out.Devices = append(out.Devices, d)
	}
	edges := 0
	identities := make(map[string]model.DeviceID, len(out.Devices))
	for _, d := range out.Devices {
		identities[d.Name] = d.Device
	}
	for i := range out.Devices {
		d := &out.Devices[i]
		name := d.Name
		if d.Kind == "partition" {
			parent := filepath.Base(filepath.Dir(paths[name]))
			if j, ok := indexes[parent]; ok {
				id := out.Devices[j].Device
				if current, err := readIdentity(filepath.Dir(paths[name])); err == nil && current == id {
					d.Parent = &id
				} else {
					d.Limited = true
					limited()
				}
			} else {
				d.Limited = true
				limited()
			}
		}
		members, inspected, err := scanMembers(filepath.Join(root, "class/block", name), d.Device, identities, config.StorageTopologyEdges-edges)
		edges += inspected
		d.Members = members
		if err != nil {
			d.Limited = true
			limited()
		}
		if current, err := readIdentity(filepath.Join(root, "class/block", name)); err != nil || current != d.Device {
			d.Parent = nil
			d.Members = nil
			d.Limited = true
			limited()
		}
	}
	return out
}

func boundedText(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, config.StorageStringBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > config.StorageStringBytes {
		return "", io.ErrShortBuffer
	}
	return strings.TrimSpace(string(b)), nil
}

func readIdentity(path string) (model.DeviceID, error) {
	raw, err := boundedText(filepath.Join(path, "dev"))
	if err != nil {
		return model.DeviceID{}, err
	}
	id, ok := address(raw)
	if !ok {
		return id, fmt.Errorf("invalid device address")
	}
	seq, err := boundedText(filepath.Join(path, "diskseq"))
	if os.IsNotExist(err) {
		return id, nil
	}
	if err != nil {
		return id, err
	}
	id.DiskSeq, err = strconv.ParseUint(seq, 10, 64)
	return id, err
}

// Bracket relationship reads with identity checks. Matching cached basenames
// alone could attach a replacement device's membership to an earlier lifetime.
func scanMembers(path string, owner model.DeviceID, known map[string]model.DeviceID, limit int) ([]model.DeviceID, int, error) {
	changed := fmt.Errorf("device identity changed while sampling topology")
	if current, err := readIdentity(path); err != nil || current != owner {
		return nil, 0, changed
	}
	names, err := entries(filepath.Join(path, "slaves"), limit)
	if os.IsNotExist(err) {
		err = nil
	}
	var members []model.DeviceID
	for _, name := range names {
		id, ok := known[name]
		current, e := readIdentity(filepath.Join(path, "slaves", name))
		if !ok || e != nil || current != id {
			err = changed
			continue
		}
		members = append(members, id)
	}
	if current, e := readIdentity(path); e != nil || current != owner {
		return nil, len(names), changed
	}
	return members, len(names), err
}

func entries(path string, limit int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(limit + 1)
	if err == io.EOF {
		err = nil
	}
	if len(names) > limit {
		names = names[:limit]
		err = io.ErrShortBuffer
	}
	sort.Strings(names)
	return names, err
}

func address(raw string) (model.DeviceID, bool) {
	a, b, ok := strings.Cut(raw, ":")
	if !ok {
		return model.DeviceID{}, false
	}
	major, e1 := strconv.ParseUint(a, 10, 32)
	minor, e2 := strconv.ParseUint(b, 10, 32)
	return model.DeviceID{Major: uint32(major), Minor: uint32(minor)}, e1 == nil && e2 == nil
}
func nvmeController(name string) bool {
	if !strings.HasPrefix(name, "nvme") {
		return false
	}
	_, err := strconv.ParseUint(strings.TrimPrefix(name, "nvme"), 10, 32)
	return err == nil
}

// Metadata never resolves reusable addresses to a physical identity. A matching
// disk sequence permits a sampled name; membership still has its own sample time.
func Metadata(topology *model.StorageTopology, id model.DeviceID, end uint64) *model.BlockDevice {
	if topology == nil || id.DiskSeq == 0 || topology.ObservedMonoNS > end {
		return nil
	}
	for i := range topology.Devices {
		if topology.Devices[i].Device == id {
			// A retained device must not keep the complete topology backing array.
			out := topology.Devices[i]
			return &out
		}
	}
	return nil
}
