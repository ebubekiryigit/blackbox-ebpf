# Changelog

## Unreleased

## 0.3.0 - 2026-12-07

### Highlights

- Record bounded device/operation I/O aggregates with sub-millisecond histogram
  bounds, request/byte rates and existing slow/critical thresholds. Preserve
  family totals and automatic-trigger semantics independently of device admission.
- Save sampled NVMe controller, partition, MD RAID and device-mapper topology for
  offline analysis. Disk sequence guards address reuse where supported; missing
  identity/topology and device attribution failures remain visible. Logical layers
  without request observations are unmeasured, not inferred healthy.
- Highlight the device with the most critical observations, then slow
  observations, alongside its sampled MD and device-mapper layers.
- Retain older aggregate summaries after the 64 MiB recorder accounting budget
  fills. Status and analysis show how much history still has individual details.
- Use Linux BOOTTIME for observation windows so elapsed suspend time counts
  toward retention and `--last`. A fresh clock sample anchors UTC presentation.

### Upgrade from v0.2.0

- Remove `max_memory` from YAML and `--max-memory` from launch commands before
  restarting. Recorder accounting rises from 32 MiB by default to a fixed
  64 MiB. The decoded archive limit rises from 256 to 512 MiB. Recorder
  accounting and archive size limits do not cap process RSS.
- Keep the v0.2 analyzer alongside existing v0.2 captures. Released v0.2 files
  lack the required clock metadata and the v0.3 reader rejects them even
  though both releases use capture format 1. Use the v0.3 analyzer for new captures.
- Automatic capture remains enabled by default. The automatic write deadline is
  independently configurable and now defaults to two minutes. Set
  `auto_capture.write_timeout: 30s` to retain the previous default deadline,
  or `auto_capture.enabled: false` to record manually.
- Save unsaved history and preserve the old configuration before restarting.
  See [compatibility and rollback](docs/compatibility.md#upgrade-from-v020-to-v030).

### Other changes

- Start standalone capture duration after sensor readiness. Decode archive
  segments incrementally, preserving the bounded archive size and entry count.
- Correlate nearby signals in either event order and summarize OOM findings
  while preserving individual events in the timeline.
- Preserve first-dispatch block latency and process context across observed
  requeues, with allocation identity checks against request-address reuse.
  Exclude ambiguous requeued timing as unmatched coverage.
- Reserve the final 25% of the existing block/scheduler detail quota for
  critical latency without increasing total detail traffic or changing aggregate
  counts. TCP and OOM admission remain unchanged.
- Clean up permanently failed sensor readers outside the recorder loop, once
  per sensor, and discard details arriving after reader cancellation. Shutdown
  joins cleanup while preserving reader resource ownership.
- Show automatic writer age and timeout in status, and warn once when the
  writer remains held past its timeout. Preserve the single snapshot lease
  while a blocked filesystem call still owns captured history.
- Retry transient control socket memory errors, retain readable final sensor
  aggregates, report discarded pending incidents and final writer results at
  shutdown, and tolerate files removed concurrently during automatic rotation.
- Discard stale scheduler wakeups when a task blocks, avoiding false long
  runnable-wait latencies. Decode OOM victim identity for both supported kernel
  tracepoint signatures, with PID-only evidence where the older signature lacks
  a task pointer.
- Treat the root cgroup as an unknown shared identity for correlation. Use the
  host cgroup namespace in Compose so process cgroup paths match the host.
- Share each sensor's detail quota across CPUs. Keep active-second quota state
  in a non-evicting map, reclaim old seconds during aggregate polling, and
  report quota-state failures separately from missing latency start records.
- Avoid repeating the full lookback in consecutive successful automatic
  captures while retaining trigger intervals that cross a file boundary. Include
  the first complete aggregate poll after the post-window deadline and retain
  the published boundary even when later file rotation fails.
- Move process metadata resolution to each sensor's existing reader goroutine so
  slow `/proc` reads cannot block aggregate polling or local control requests.
- Report limited or unknown socketless TCP sent-reset coverage from the kernel
  BTF signature in status, captures and analysis. Known capability limitations
  remain separate from collection-gap warnings; unknown capability stays a
  warning. Preserve packet peer tuples for resets sent by listening sockets.
  Retry nonstructural detail-budget
  cleanup failures without disabling valid aggregate sensors.
- On kernels whose retransmit tracepoint includes an error argument, exclude
  failed send attempts from TCP retransmit counts.
- Assess automatic trigger evidence per sensor family, so a critical signal in
  another subsystem cannot hide missing trigger evidence. Give removed
  `max_memory` settings a direct migration error.
- Under the fixed recorder budget, keep event details as long as `history` and
  memory permit, then fold the oldest segments into aggregate-only summaries.
  Status reports actual detailed and aggregate spans; captures and reports mark
  the portion whose individual details were compacted. Preserve complete rollups
  crossing a requested start, with requested and actual windows shown separately.
  Individual details keep the requested BOOTTIME boundary; delayed details in
  newer receipt-time segments remain selectable for their observation window.
- Run kernel integration in disposable x86_64 QEMU guests: 5.10, 6.1 and 6.12
  on PR/main, with 5.15, 6.6 and current stable added for manual/tag runs.
- Record the scheduler tracking-map capacity in new capture manifests.
- Accept automatic storage quotas above 1 TiB while retaining file-count and
  scan bounds. The default quota remains 1 GiB.
- Detect significant local realtime-to-boottime offset changes without stopping
  recording. Show the latest change in status, captures, and reports; use a
  current clock sample for UTC presentation without historical clock repair.
- Keep capture format and socket protocol at 1. The encoded transport and
  archive entry limits remain unchanged.

## 0.2.0 - 2026-09-25

- Automatic incident capture with selected critical latency/OOM aggregate triggers,
  fixed pre/post windows, consecutive incident grouping, and bounded private file rotation.
- Shared manual/automatic snapshot concurrency, visible publication failures, and
  offline trigger provenance without changing capture or protocol versions.
- Automatic capture is enabled by default. Existing v0.1 configs remain valid but
  now publish files under `/var/lib/blackbox/captures/auto`; set
  `auto_capture.enabled: false` to keep manual-only recording. Published files can
  use 1 GiB by default, with up to one additional file staged temporarily.
- Captures omit transient automatic writer state. Reports retain a critical verdict
  when verified trigger metadata outlives its source aggregates, while keeping
  captured-window observation counts separate.
- The v0.1 reader can parse format-1 automatic captures but ignores their trigger
  metadata; use the v0.2 analyzer when retained source aggregates are missing.
- Automatic encoding uses CPU, memory and disk I/O when triggered. A concurrent
  manual snapshot can return busy; pending incidents do not survive a restart.

## 0.1.0 - 2026-09-22

- Local Linux flight recorder with block I/O, scheduler, TCP and OOM sensors.
- Bounded in-kernel aggregation, selected event details and immutable history snapshots.
- Private atomic `.bbx` publication and offline JSON/terminal analysis.
- Best-effort sensor failure handling and opt-in strict startup/runtime policy.
- Explainable evidence gaps, scoped counters and retained latency highlights.
- Correct block flush bookkeeping and TCP reset endpoints/direction/provenance.
- Typed YAML configuration with strict validation and explicit CLI precedence.
- Small initial config surface with warn/critical thresholds and one control timeout.
- Collision-resistant capture filenames in the current directory when `-o` is omitted.
- Bounded zstd encoding windows that remain readable within fixed capture budgets.
- Internal bounded collection, transport, capture and report limits.
- Single-file Docker Compose setup, systemd configuration and generated CLI docs.
- Idempotent sensor shutdown and visible userspace overload warnings/counters.
- Explicit control-server overload errors, transient accept retry and meaningful
  healthcheck failure when no sensor remains active.
- Regression fixtures, capture fuzzing, Linux integration tests and contributor CI.
- Apache-2.0 project/userspace/docs licensing; BPF sources dual-licensed under
  Apache-2.0 OR GPL-2.0-only with GPL kernel ELF declarations.
- Contribution/security documentation and component license texts in runtime and release artifacts.

[Compatibility and upgrade policy](docs/compatibility.md)
