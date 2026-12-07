# Block devices and storage topology

Blackbox records request counts, bytes, slow/critical counts and latency
histograms for each admitted device and operation: read, write, flush and other.
Normal requests contribute even when no event details are retained. `analyze`
shows device rows, rates and histogram bounds; `--json` preserves every row.
The report header highlights the disk lifetime with the most critical requests,
then slow requests. Where the sampled graph matches that identity, it lists the
MD and device-mapper layers above the disk, including through partitions.
Family-wide Block I/O totals remain authoritative. Device rows subdivide those
observations and do not cause additional automatic-capture triggers.
Family and device maps are sampled separately. Retained device anomalies still
affect the assessment when they extend the family sample; they are lower-bound
evidence and are never added to family totals.

## What latency means

Latency runs from the first observed dispatch through final completion,
including observed requeues. It excludes queue time before dispatch and suspended
time. A request's identity is the whole Linux disk (`gendisk`), not necessarily
the partition or logical volume that originated it. This does not measure fsync,
filesystem latency or NAND service time.

Device histograms have 20 logarithmic buckets: `<10us`, `<20us`, through
`<2.62144s`, then `>=2.62144s`. Their layout is stored separately from the
existing family histogram's eleven buckets starting at 1ms. Percentiles are
bucket bounds, not exact quantiles. Rates use each row's retained complete
aggregate intervals, rather than retained slow-event details. Each row keeps its
own covered duration through compaction, including devices first admitted late
in a rollup interval.

## Visible topology

A bounded sysfs scan runs at startup and every 30 seconds outside the recorder
loop. Captures retain the latest immutable graph and its BOOTTIME sample time.
It includes block names, NVMe namespace/controller relationships, partition
parents, Linux MD members/RAID level, and device-mapper dependencies/names.
Generic SATA/SAS, virtio and unknown devices keep their numeric measurements.
Membership describes the sample, not historical RAID state or a causal chain.

MD's bio-based logical array may have no directly observed request latency.
Such a node is **unmeasured**, not healthy with zero latency. Do not add member
p99 values to estimate array p99, or sum stacked-layer bytes as application I/O.
The collector does not reconstruct LVM extents, hidden hardware-RAID members,
NVMe-oF/multipath paths, or ZFS/Btrfs internals. Generic measurements remain
available when topology is incomplete. Multipath/fabrics nodes carry a limitation
note. SMART, temperature, endurance and controller error logs are not collected.

## Identity and bounds

Where supported, disk sequence distinguishes reused device addresses. Labels
use `major:minor#disk-sequence`, so different lifetimes remain distinct. A metric
receives saved names/metadata only when its sequence matches the sampled device.
Older kernels keep address-scoped aggregates with an explicit lifetime-identity
limitation. Analysis never reads the analyzing machine's sysfs.

The per-CPU device map admits up to 128 disk lifetimes. Four operations use a
768-byte value per possible CPU. The loader reduces capacity when needed to keep
value payload capacity within 32 MiB. At 4/64/256 possible CPUs, full 128-device
payload capacity is 384 KiB / 6 MiB / 24 MiB. Keys, allocator and program memory
are additional; lazy allocation does not guarantee admission under memory pressure.
`status` reports effective capacity and attribution failures.

Admitted keys are not evicted or reset. Retired disk generations consume slots
until daemon restart; this preserves final deltas without a delete/update race.
If admission fails, recording continues: family totals and detail collection stay
valid, and status/captures/reports expose missing device attribution. Requests
without a readable disk identity also increment this counter; they are never
grouped under a synthetic `0:0` device.

Topology scans stop at 256 nodes and 512 dependency edges; strings are bounded
to 128 bytes. Truncation and unavailable topology are reported. Nested metrics
and metadata are charged against the existing 64 MiB retained-history budget,
and rollups keep device identity and operation separate. The decoded capture
limit remains 512 MiB. None of these figures is a process RSS cap.
