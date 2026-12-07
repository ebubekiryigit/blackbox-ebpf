package storage

import (
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPartitionAndMultipleNVMeNamespaces(t *testing.T) {
	root := t.TempDir()
	class := filepath.Join(root, "class/block")
	for i, name := range []string{"nvme0n1", "nvme0n2"} {
		target := filepath.Join(root, "devices/pci0000/nvme/nvme0", name)
		fixtureFile(t, filepath.Join(target, "dev"), model.DeviceID{Major: 259, Minor: uint32(i)}.String())
		fixtureFile(t, filepath.Join(target, "diskseq"), "10")
		if err := os.MkdirAll(class, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(class, name)); err != nil {
			t.Fatal(err)
		}
	}
	partition := filepath.Join(root, "devices/pci0000/nvme/nvme0/nvme0n1/nvme0n1p1")
	fixtureFile(t, filepath.Join(partition, "dev"), "259:2")
	fixtureFile(t, filepath.Join(partition, "partition"), "1")
	if err := os.Symlink(partition, filepath.Join(class, "nvme0n1p1")); err != nil {
		t.Fatal(err)
	}
	got := Scan(root, 100)
	if got.Incomplete || len(got.Devices) != 3 {
		t.Fatal(got)
	}
	for _, d := range got.Devices {
		if d.Kind == "partition" {
			if d.Parent == nil || d.Parent.Major != 259 || d.Parent.Minor != 0 {
				t.Fatal(d)
			}
		} else if d.Controller != "nvme0" {
			t.Fatal(d)
		}
	}
}

func TestTopologyCyclesMissingMembersAndMultipathStayBounded(t *testing.T) {
	root := t.TempDir()
	a := fixtureDevice(t, root, "dm-0", "253:0", "20")
	b := fixtureDevice(t, root, "dm-1", "253:1", "21")
	fixtureFile(t, filepath.Join(a, "dm/name"), "a")
	fixtureFile(t, filepath.Join(b, "dm/name"), "b")
	fixtureMember(t, a, b)
	fixtureMember(t, b, a)
	fixtureFile(t, filepath.Join(b, "slaves/disappeared/dev"), "")
	fixtureDevice(t, root, "nvme0c1n1", "259:0", "22")
	got := Scan(root, 100)
	if !got.Incomplete || len(got.Devices) != 3 {
		t.Fatal(got)
	}
	if !reflect.DeepEqual(got, Scan(root, 100)) {
		t.Fatal("scan is nondeterministic")
	}
	for _, d := range got.Devices {
		if d.Name == "nvme0c1n1" && !d.Limited {
			t.Fatal("multipath attribution overstated")
		}
	}
}
