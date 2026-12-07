package sensor

import "testing"

func TestDeviceCapacityBoundsValuePayload(t *testing.T) {
	for _, tc := range []struct {
		cpus, size int
		want       uint32
	}{{4, 768, 128}, {256, 768, 128}, {1024, 768, 42}, {0, 768, 0}, {100000, 768, 0}} {
		got, err := deviceCapacity(tc.cpus, tc.size)
		if got != tc.want || (err != nil) != (tc.want == 0) {
			t.Fatalf("%+v: %d %v", tc, got, err)
		}
	}
}
