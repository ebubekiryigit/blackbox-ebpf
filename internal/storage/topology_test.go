package storage

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
)

func fixtureDevice(t *testing.T, root, name, address, seq string) string {
	t.Helper()
	p := filepath.Join(root, "class/block", name)
	if err := os.MkdirAll(p, 0755); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"dev": address, "diskseq": seq} {
		if err := os.WriteFile(filepath.Join(p, k), []byte(v), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return p
}
func fixtureFile(t *testing.T, p, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(value), 0644); err != nil {
		t.Fatal(err)
	}
}

func fixtureMember(t *testing.T, owner, member string) {
	t.Helper()
	path := filepath.Join(owner, "slaves", filepath.Base(member))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(member, path); err != nil {
		t.Fatal(err)
	}
}

func TestTopologyCapturesRAIDAndMapperWithoutInventingLatency(t *testing.T) {
	root := t.TempDir()
	fixtureDevice(t, root, "nvme0n1", "259:0", "101")
	fixtureDevice(t, root, "nvme0n2", "259:1", "102")
	md := fixtureDevice(t, root, "md0", "9:0", "103")
	fixtureFile(t, filepath.Join(md, "md/level"), "raid1\n")
	for _, member := range []string{"nvme0n1", "nvme0n2"} {
		fixtureMember(t, md, filepath.Join(root, "class/block", member))
	}
	dm := fixtureDevice(t, root, "dm-0", "253:0", "104")
	fixtureFile(t, filepath.Join(dm, "dm/name"), "database")
	fixtureMember(t, dm, md)
	got := Scan(root, 500)
	if got.Incomplete || len(got.Devices) != 4 {
		t.Fatalf("%+v", got)
	}
	for _, d := range got.Devices {
		switch d.Name {
		case "md0":
			if d.Kind != "raid" || d.RAIDLevel != "raid1" || len(d.Members) != 2 {
				t.Fatal(d)
			}
		case "dm-0":
			if d.Kind != "device_mapper" || d.MapperName != "database" || len(d.Members) != 1 {
				t.Fatal(d)
			}
		}
	}
	if Metadata(got, model.DeviceID{Major: 259, DiskSeq: 999}, 600) != nil {
		t.Fatal("reused address received wrong metadata")
	}
	if Metadata(got, model.DeviceID{Major: 259}, 600) != nil {
		t.Fatal("address-only evidence received a physical identity")
	}
	if Metadata(got, model.DeviceID{Major: 259, DiskSeq: 101}, 400) != nil {
		t.Fatal("future metadata attached")
	}
	if Metadata(got, model.DeviceID{Major: 259, DiskSeq: 101}, 600) == nil {
		t.Fatal("matching metadata missing")
	}
}

func TestTopologyDoesNotBindReplacedOwnerOrMember(t *testing.T) {
	for _, replaceOwner := range []bool{false, true} {
		root := t.TempDir()
		member := fixtureDevice(t, root, "vda", "8:0", "10")
		owner := fixtureDevice(t, root, "md0", "9:0", "20")
		fixtureMember(t, owner, member)
		known := map[string]model.DeviceID{"vda": {Major: 8, DiskSeq: 10}}
		if replaceOwner {
			fixtureFile(t, filepath.Join(owner, "diskseq"), "21")
		} else {
			fixtureFile(t, filepath.Join(member, "diskseq"), "11")
		}
		members, _, err := scanMembers(owner, model.DeviceID{Major: 9, DiskSeq: 20}, known, 512)
		if err == nil || len(members) != 0 {
			t.Fatalf("replacement fabricated membership: %+v %v", members, err)
		}
	}
}

func TestTopologyBoundsAndMissingSysfs(t *testing.T) {
	if got := Scan(t.TempDir(), 1); !got.Incomplete {
		t.Fatal("missing sysfs silently accepted")
	}
	root := t.TempDir()
	for i := 0; i < config.StorageTopologyNodes+1; i++ {
		fixtureDevice(t, root, model.DeviceID{Major: uint32(i)}.String(), "8:0", "1")
	}
	got := Scan(root, 1)
	if !got.Incomplete || len(got.Devices) > config.StorageTopologyNodes {
		t.Fatal("unbounded scan", len(got.Devices))
	}
}
