# Operations

## Host requirements and Docker mounts

Recording targets Linux 5.8+ with `/sys/kernel/btf/vmlinux`, the required hooks and
permission to load BPF programs. Hook or policy restrictions can make a sensor
unavailable even on a newer kernel. Root and a privileged container are the current
supported privilege model; narrower capability configurations are not validated.
A built binary needs no runtime compiler or kernel headers.

A nonstructural detail-quota map cleanup failure is retried at the next
aggregate poll; aggregate recording continues and `status` counts failed cleanup attempts. The count is
also saved in capture health and shown in verbose analysis. It is distinct from
kernel `detail_budget_failures`, which count event details actually lost. A
missing quota map remains a permanent sensor failure, including in strict mode;
other cleanup errors are counted and retried at the next poll.

Compose runs with host PID, cgroup and network namespaces:

| Path / setting | Use |
| --- | --- |
| `/sys/kernel/btf` read-only | Kernel type information for CO-RE relocation and tracepoint layout |
| `/sys` visibility | The collector only reads optional block names, partitions, MD/DM dependencies and NVMe controller relationships; missing paths leave numeric metrics intact |
| `/etc/blackbox/config.yml` read-only bind | Explicit operator configuration |
| `/var/lib/blackbox/captures` writable bind | Manual snapshots and rotated automatic captures under `auto/` |
| `pid: host` | Host process metadata from `/proc` |
| `cgroup: host` | Host cgroup paths for observed processes |
| `network_mode: host` | Host namespace for operation and local workload testing |

The current sensors do **not require** an additional `/sys/fs/bpf` mount: program
and map lifetime is managed through file descriptors, with no object pinning.
They also do not require `/sys/kernel/debug` or tracefs mounts: raw tracepoint
attachment uses a BPF syscall rather than tracefs discovery. A separate host
`/proc` bind is unnecessary with the host PID namespace. Revisit mount requirements
if attachment methods, pinning or namespace isolation change.

The private control socket stays inside the container. Use `docker compose exec`
for status and snapshots. No socket volume or host socket access is required.

Docker Desktop observes the Linux VM kernel and its processes. A normal Linux
server deployment observes the server kernel. Neither configuration requires an
external service or listening TCP port.

The runtime image entrypoint is `/app/blackbox`, its image working directory is
`/app`, and it has no default command. Compose supplies `daemon` explicitly and
uses `/var/lib/blackbox/captures` as the working directory so generated snapshots reach the bind
mount.

## Recording and failure policy

For a native install, create `/var/lib/blackbox/captures` with `0700` permissions
before using this destination; the systemd installation steps below do so.

```sh
sudo blackbox daemon --config /etc/blackbox/config.yml
sudo blackbox status
sudo blackbox snapshot -o /var/lib/blackbox/captures/incident.bbx
```

Snapshots request preceding history. Use standalone `capture --duration 30s` when
no daemon is running; it refuses to start a second recorder when the default daemon
socket is active. Restarting
loses unsaved history. Captures have `0600` permissions and never overwrite.
Without `-o`, snapshot and capture generate sortable unique names in the current
directory and write only their absolute paths to stdout. Explicit destinations are
still never overwritten. The daemon owns recording configuration after startup. Status and
snapshot clients use the control socket and do not reload the daemon's YAML. Use
`--socket` and `--timeout` directly for non-default client settings.
The socket path is CLI-only and is not accepted in YAML.

Default best-effort mode continues with remaining sensors when a subsystem cannot
initialize or fails permanently. Status, saved health and analysis expose the
missing coverage and its reason. With no usable sensors, startup fails.
When a reader fails permanently, Blackbox attempts one final aggregate read
before closing the sensor. Readable counts and automatic triggers are retained;
the sensor still reports failed coverage. An unreadable map cannot be recovered.
On kernels with the older TCP sent-reset tracepoint signature,
sent resets without a full socket are outside sensor coverage, including
connection refusals, TIME_WAIT and request sockets. Blackbox checks the BTF
signature and reports `tcp_reset_coverage: limited` in status and saved health;
`limited` is a known capability note on the TCP line and does not by itself
raise a collection warning. `unknown` means the capability could not be
established and remains a coverage warning. Analysis does not interpret zero
observed resets as full reset coverage in either case.
On kernels with the newer retransmit tracepoint error argument, failed send
attempts are excluded from the retransmit count.

```sh
sudo blackbox daemon --strict
sudo blackbox daemon --strict --sensors block_io,scheduler
```

Strict mode requires each enabled sensor to initialize and remain operational.
Failure returns a non-zero exit code. Sensors explicitly disabled by configuration
are not required. A strict failure does not flush a pending automatic incident or create a final snapshot.

SIGINT and SIGTERM stop the foreground daemon with exit code 0. Shutdown cancels
automatic writes and closes active snapshot connections; incomplete files are
removed, while already published captures remain. Strict sensor failures, losing
all active sensors, or an unrecoverable control server failure exit non-zero.
Temporary control accept errors, including socket memory exhaustion, are retried
with cancellable backoff while recording continues.
Filesystem calls already blocked in the kernel may
delay process exit until the call returns. A sensor reader blocked in a `/proc`
metadata read can also delay shutdown: closing the sensor waits for its reader
to exit. During normal ingestion, aggregate recording and control requests do
not wait for metadata reads. Permanent sensor failure cleanup also waits for
the reader, but runs once per failed sensor outside the recorder loop. Remaining
sensors, aggregate polling and control queries continue; daemon shutdown joins
cleanup without closing a collection still owned by its reader.

`status` returns a non-zero exit code when no sensor remains active, after rendering
the available diagnostics. The Compose healthcheck therefore marks a running but
non-recording daemon unhealthy. Partial best-effort coverage remains healthy while
at least one enabled sensor is recording.

## Automatic incident captures

Automatic capture is enabled by default. The daemon uses selected sensors'
aggregate counters:
`block_io` and `scheduler` trigger on critical latency, and `oom` on victim count.
TCP is not a supported trigger. Disabled or unavailable recording sensors do not
participate; no active trigger source is shown as `inactive` in status.

Detection runs when aggregates are collected, normally every `poll_interval`.
It does not depend on retained detail events. The saved detection time is the poll
observation time, not the exact time of a kernel event. The manifest preserves each
trigger family's count, threshold, and aggregate interval bounds, with at most
three reasons. Details and aggregates never trigger the same observation twice.

For a first detection at `t1`, defaults select `[t1 - 60s, t1 + 10s]`. A trigger at
`t1 + 5s` joins that incident without moving its end. A trigger after `t1 + 10s`
starts another incident immediately. Detection uses aggregate
poll times, so intervals spanning a window boundary are assigned by their poll time.
After a file is saved, the next incident's requested start is clipped to the
previous file's end. An aggregate interval crossing that boundary is included in
the new file so its trigger evidence is not dropped; this can overlap one interval.
Selection includes the first complete aggregate poll at or after the post-window
deadline, so the final interval is not omitted. During uninterrupted collection
the saved end is normally no more than one `poll_interval` past the deadline.
A Linux suspend or stalled event loop can delay that poll further; the actual
end and post-window duration are saved in the capture. Recording is not reset.
A failed publication does not advance the saved boundary, so the next incident
can still include the failed interval if history remains retained. There is no
cooldown and no trigger is suppressed.

Waiting for the post-window does not hold a snapshot lease or pin history. Manual
snapshots remain available. One capture may be selected/encoded at a time across
both paths. A manual request during an active write gets the existing busy error.
The automatic lease remains held through validation, filesystem sync, publication
and rotation. A blocked filesystem call can therefore keep manual snapshots busy
beyond `write_timeout`; the timeout does not forcibly release the lease.
Status shows how long the writer has held the snapshot and warns when that age
reaches `write_timeout`; the daemon logs the warning once per write on its existing
poll/query paths. It does not create another writer or release still-pinned history.
If the automatic window closes while the writer is busy, only its metadata waits.
One further waiting window groups subsequent triggers, extending its end only while
the writer is backed up. Its trigger counts remain in the manifest. Selection keeps
each recorded window even if writing starts later. Memory pressure, startup, or
eviction during the delay can shorten coverage; the file reports missing history.
A compacted aggregate crossing the requested start is included in full. The
actual start moves to its interval start while the requested start remains in the
manifest; manual snapshots use the same rule. Individual event details still
respect the requested start, including after suspend. This can repeat boundary counts
across files, which must not be summed without accounting for overlap. An interval
ending after the selected end remains excluded; historical end times are not
moved merely because a writer was busy.

Native and Compose storage default to `/var/lib/blackbox/captures/auto`, inside
the existing Compose bind mount. Set `auto_capture.directory` in YAML only when a
different path is needed. The directory must be owned by the daemon user with
`0700` permissions. Files use `0600`, random sortable
names, validation, and atomic non-overwriting publication.
`armed` describes trigger monitoring, not a successful storage probe. Directory
permissions, available space, hard links and filesystem sync are checked during
each actual publication. Failures appear in logs and automatic capture status;
they do not stop aggregate recording and the failed incident is not retried.
For storage incidents, prefer an automatic capture directory on a separate
filesystem backed by a different device from the workload being observed. A
different directory on the same device does not isolate a device stall.

The directory is dedicated to automatic output. Blackbox rotates only names matching
its `blackbox-auto-<UTC timestamp>-<random>.bbx` convention, oldest modification time
first. Do not rename manual evidence to this reserved pattern. Both `max_files`
and `max_storage` limit published automatic files. Blackbox writes and validates
the replacement first, then publishes it and rotates old files. A failed write or
validation normally leaves existing captures intact. When an earlier failure has
already left the quota exceeded, the next attempt rotates old files before staging
new evidence. During staging, disk usage can exceed
`max_storage` by up to one encoded capture; if the free-space reserve cannot be
maintained, the write fails without deleting old files. A crash between publication
and rotation can leave the published quota temporarily exceeded. If rotation
fails after publication, the new file remains and status reports its path in the
error. The next automatic write first attempts to restore the quota; if that
fails, it publishes nothing further. Preserve important files outside the automatic
directory because successful rotation removes old files by design.

Each write rescans a bounded number of directory entries under an exclusive
cross-process lock. Restart includes existing files in accounting and removes
recognized abandoned partial files. New limits are enforced on the next write.
Files removed by an external shipper during scanning or rotation are ignored;
replaced files, symlinks and other filesystem errors remain failures.
A single file cannot exceed the smaller of the storage budget and the internal
512 MiB encoded capture limit. A 64 MiB filesystem free-space reserve is checked
before output chunks; other processes can still consume that space concurrently.
Storage exhaustion, directory conflicts, timeouts, and publication failures remain
visible in logs/status and do not stop sensor collection, even with `--strict`.
The failed incident is not retried; a later trigger starts another capture
immediately. `auto_capture.write_timeout` defaults to 2 minutes and is independent
of the 30-second local control timeout. Filesystem syscalls already blocked in the
kernel are not forcibly interrupted by the userspace timeout.

The default budget is 1000 files or 1 GiB, equivalent to 1.024 MiB per file if
both limits are reached together. Actual sizes vary with detail volume, window
length and compression, so the byte limit may rotate files sooner. `max_storage`
has no arbitrary 1 TiB ceiling; it must be at least 1 MiB and fit a signed
64-bit byte count. Larger values may be operationally inert: the file-count
ceiling and per-file encoded limit also apply.
The 10,000-file ceiling remains because each publication scans directory entries,
stores matching file metadata, and sorts those files. The scan stops after
20,000 entries, including unmanaged files, to bound that work. Keep
`max_storage` proportional to `max_files` when changing either limit, and monitor
actual file sizes on the target host. While a manual writer holds the
snapshot lease, automatic selection retries every 100 ms without rereading sensors
or scanning the disk. The 64 MiB free-space reserve applies to staging as well as
publication and does not protect against concurrent external writes.

`status` reports pending/writing/armed state, participating sources,
detected count, any waiting window's remaining time, last saved path/time,
and lifetime saved/coalesced/failure counters. A write in progress takes
precedence over a waiting window in the state label.
`analyze` and JSON preserve the automatic reasons independently of retained-window
counts. Trigger counts are not added to aggregate totals. Trigger metadata that
outlives evicted source intervals produces a critical verdict with limited
evidence rather than a green report. Captures exclude transient automatic
writer state from daemon health; the trigger reasons remain in the manifest.

Stopping or restarting the daemon discards a pending post-window and logs a
warning identifying its BOOTTIME deadline. In-flight output is cancelled where
possible; the worker's final publication or failure result is logged even when
the recorder loop has already stopped. Files already published when cancellation is observed
remain. Automatic writes do not resume pending incidents across restarts;
previously published files remain available. Standalone `capture` creates only its
requested output and never enables automatic publication.

## Systemd

On a Linux host, install the matching binary and a validated configuration:

```sh
sudo install -d -m 0755 /etc/blackbox
sudo install -d -m 0700 /var/lib/blackbox/captures
# Fresh install only: preserve existing customized config on upgrade.
sudo install -m 0600 config.example.yml /etc/blackbox/config.yml
sudo blackbox config check --config /etc/blackbox/config.yml
sudo install -m 0644 deploy/blackbox.service /etc/systemd/system/blackbox.service
sudo systemctl daemon-reload
sudo systemctl enable --now blackbox
sudo journalctl -u blackbox
```

The unit expects `/usr/local/bin/blackbox` and `/etc/blackbox/config.yml`. systemd
owns the private runtime directory and restarts on failure. Edit and validate config
before `systemctl restart blackbox`; unsaved history is lost. See [upgrades](compatibility.md).

## Resources

Normal observations remain in per-CPU histograms and counters, polled at the public
`poll_interval`. Details cover slow block I/O, scheduler waits, TCP
retransmissions/resets, and OOM victims. Each sensor has a bounded, shared detail
quota across CPUs; OOM is exempt. Block I/O and scheduler warning details stop
at 75% of the total quota (rounded down), leaving the rest for critical latency.
Critical details can use the full quota. This does not increase the total limit
or guarantee every critical detail; concurrent CPUs retain the existing small
near-limit allowance. TCP retains its full quota. Aggregate counters still include
observations whose details were suppressed.

The fixed 64 MiB recorder budget covers retained observation accounting,
including backing buffer capacity; it is **not an RSS limit**. BPF maps/rings,
ingress, per-sensor metadata caches, Go runtime, capture encoding and readback
validation add memory. One in-flight snapshot may keep otherwise evicted segments alive
until writing finishes. The 512 MiB decoded `.bbx` limit bounds archive bytes,
not the RSS of `analyze`. Status exposes BPF memory estimates when the kernel
supplies them. Status shows how old the oldest retained segment is, not a
guarantee of continuous sensor coverage. When the budget fills, the oldest
detailed segments become one-minute aggregate-only rollups. Detail retention
has no fixed time window; status shows the actual detailed and aggregate spans.
If summaries themselves exceed the budget, the oldest are evicted. Captures
identify aggregate-only periods so analysis does not imply those event details
were retained; inspect sensor coverage alongside the report.

For deployment sizing, measure daemon peak RSS from `/proc/<pid>/status`
(`VmHWM`) during representative recording and snapshot load. Measure offline
`analyze` separately with `/usr/bin/time -v`; capture size on disk alone does
not predict decoded memory. Measure `--json` separately if used: complete report
serialization and indentation can require much more memory than text rendering.
Leave headroom for one snapshot and the kernel BPF
allocation shown by `status --verbose`. See the
[budget table](configuration.md#internal-resource-budgets) for exactly what each
fixed limit covers.

All operator settings and CLI parameters are in the generated [CLI reference](cli.md)
and [example config](../config.example.yml). See [configuration](configuration.md)
for fixed internal budgets, public settings, and precedence. An unset `snapshot --last` requests the
daemon's configured history. An explicit `--last` cannot exceed that history;
shorter retained coverage is reported.

`--last` and retention use Linux BOOTTIME rather than UTC. A one-hour Linux
suspend advances BOOTTIME, so pre-suspend events fall outside `--last 10m`.
A virtual-machine pause may also stop the guest's BOOTTIME clock; elapsed host
time during such a pause cannot be inferred from guest timestamps. `status`
shows the latest detected change in the local realtime-to-boottime offset.
Captures and reports retain that diagnostic and use a capture-time clock
sample for UTC presentation. Earlier event UTC times may be shifted after a
clock step; the daemon continues recording without clearing history.

## Reading a report

```sh
blackbox analyze incident.bbx
blackbox analyze incident.bbx --json
```

The terminal report starts with a verdict and a short per-subsystem assessment.
Workload observations and evidence quality are shown separately:

| Verdict | Meaning |
| --- | --- |
| Green: **No anomalies observed** | No recorded latency threshold exceedances, TCP retransmits/resets or OOM victims in measured evidence |
| Amber: **Signals to review** | Slow latency or TCP events were observed; resets can be expected and are not themselves proof of a fault |
| Red: **Critical latency observed** | I/O or scheduler latency crossed its captured critical threshold; this classifies severity without identifying a root cause |
| Red: **OOM victims observed** | The kernel selected processes as out-of-memory victims |
| Red: **Critical trigger detected · evidence limited** | Automatic trigger metadata confirms critical latency or OOM, but the triggering observations are absent from retained aggregates and details; captured-window counts remain separate |
| Amber: **Evidence limited / insufficient** | Missing sensors, metric intervals or observations limit the conclusion |
| Cyan: **No activity to assess** | Monitoring yielded no measured activity; I/O/scheduler latency cannot be assessed |

A green workload result never certifies the entire system as healthy. If I/O
starts are missing, the report can show no anomalies in measured requests while
also highlighting incomplete I/O evidence. Explicitly disabled sensors are
excluded from the assessment. Zero observations are described by subsystem.

Colors are automatic on a terminal. Redirected output is plain; `NO_COLOR` (when
nonempty) or `TERM=dumb` disables automatic color. An explicit flag overrides
automatic selection. Symbols and explanatory labels remain in plain output.

```sh
blackbox analyze incident.bbx --color=always
blackbox analyze incident.bbx --color=never > report.txt
blackbox analyze incident.bbx --verbose
blackbox status --verbose
```

`--verbose` adds lifetime diagnostics and expands the bounded text presentation.
Normal output omits empty tables. `--json` retains all evidence and never
contains presentation colors, regardless of `--color`.
An OOM finding summarizes the observed victim count with a few representative
references; the JSON timeline retains every recorded OOM detail.
Wide tables become labeled rows when endpoints or terminal width would cause
columns to overflow. The largest retained latency is highlighted even when its
event falls beyond the displayed timeline limit.

Latency p50/p95/p99 values are logarithmic histogram bucket bounds, not exact
quantiles. Counts and histograms include complete aggregate intervals only;
partial boundary intervals are excluded rather than estimated.
The latency cards show measured and untimed completions together. Percentiles
cover measured observations only; a low p99 can coexist with a severe individual
outlier, which is shown separately when its detail was retained.

TCP resets are **kernel observations**, not a count of unique connections or wire
packets. A loopback reset may appear once as sent and once as received. These
tracepoints do not establish successful delivery or capture every possible reset
path. A reset can be expected, for example after connecting to a closed port or
closing an established connection with `SO_LINGER=0`.
New details distinguish sent/received direction and preserve peer addresses even
when the sending hook has no socket. Only IP addresses and TCP ports are read
from packet headers; payloads are not collected. `--verbose` identifies this source.
Process/PID ownership is not collected for TCP; a missing owner does not mean the
process no longer exists. Kernel interrupt context is not a reliable socket owner.

Legacy reset details did not distinguish direction; the report shows their saved
endpoint pair with `↔`. Missing addresses are shown as **Endpoints unavailable**
and limit the evidence even when loss counters are zero. They cannot be recovered
from an existing capture; record a new window with the updated sensor.

Collection notes explain the consequence of each nonzero counter:

| Counter | Meaning and effect |
| --- | --- |
| **Unmatched / start missing** | A completion had no trustworthy first-dispatch record. Starts may be missing, or a requeued request's allocation identity could not be verified. Its latency is excluded from the histogram; this is not proof of a workload fault. |
| **Tracking failures / start unsaved** | Tracking state could not be retained. Some latency measurements may be missing. |
| **Ring reserve failures / buffer rejected** | The kernel detail buffer could not accept an event. Aggregate counts remain available; individual detail is missing. |
| **Detail suppressed / rate limited** | The bounded detail quota intentionally omitted events. Counts and histograms still include them. |
| **Detail budget failures / quota failed** | The kernel could not access quota state. The detail was lost, not rate limited; aggregate counts and histograms remain available. |
| **Detail decode failures / detail invalid** | Userspace rejected a malformed or unknown detail record. Aggregate counts and histograms remain available; individual detail is missing. |

Current-window collection notes sum sensor deltas in complete captured metric
intervals. Lifetime totals cover the entire daemon run; they are not additional
window losses. Historical-only sensor counters appear in verbose diagnostics and
do not turn an otherwise clear current window into a workload warning. Ingress
and recorder drops are lifetime-only: the report explicitly states that their
occurrence in this window is unknown. Segment compactions, aggregate evictions,
unresolved metadata and snapshot write failures are lifetime diagnostics.

JSON preserves exact nanosecond timestamps, process start identities and evidence
references. The `assessment` object is the same verdict shown in the terminal:
`code`, `severity`, `signal_state` and `evidence_state` describe the result;
`coverage_reasons` identify sensor, scope, counter, count and evidence references.
`lifetime_diagnostics` remain separate from current-window gaps.
`latency_highlights` reference exact retained events, not histogram estimates.
`status` describes recorder health and collection notes; analyze a
snapshot to assess workload signals.

Block I/O measures first observed device dispatch to final data completion,
including observed requeue/redispatch intervals. Allocation identity prevents a
reused request address from retaining an old timer. Without a requeue observation,
a later dispatch replaces the start; intervals missed by the kernel probe cannot
be reconstructed. Requeued requests without allocation timestamps are excluded
and counted as unmatched rather than assigned an ambiguous latency. Dispatched cache
flushes are timed independently. This does not measure the application's entire
`fsync` duration. Linux flush sequencing can complete the original WRITE again
after its data was consumed, or finish a data-less logical WRITE without its own
device dispatch. These zero-byte WRITE notifications are counted separately as
`bookkeeping_completions`, outside I/O counts/histograms and loss counters. They
appear in JSON and verbose diagnostics and do not degrade coverage. Actual
zero-byte device FLUSH operations remain latency measurements.

Old captures cannot distinguish those notifications from genuinely missing
starts, so their recorded `unmatched` warnings are preserved. Start a recorder
with the updated binary to collect the corrected counters. No capture format
version change is required for these optional JSON fields.

Requested-history warnings quantify the missing duration. New captures also
record when recording began, allowing a request that predates startup to be
explained directly; older captures do not infer that reason from lifetime counters.

Block I/O records issue context, which may be a kernel worker.
TCP ownership is unavailable. OOM identifies the victim when the kernel exposes
its task; older kernels may provide only a PID, marked as such in reports and JSON.
Coincident signals describe timing, not causation.

No packet payloads, application queries, argv or process environments are
collected. Captures do contain hostnames, process names, cgroup paths and endpoints;
handle that infrastructure metadata appropriately when sharing captures.
