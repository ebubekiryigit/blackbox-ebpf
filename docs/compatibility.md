# Compatibility and upgrades

Blackbox is a public preview. Application releases, YAML configuration, `.bbx`
captures, and the control socket have separate version contracts. Preserve
captures needed as evidence and analyze them with the version that wrote them.

| Contract | v0.3.0 | Policy |
| --- | --- | --- |
| Application release | `0.3.0` | Follow SemVer for releases |
| YAML configuration | Unversioned | Unknown keys fail; document any changed meaning |
| `.bbx` capture | Format `1`, BOOTTIME event and window timestamps | Use the analyzer shipped with the recorder |
| Control socket | Protocol `1` | Client and daemon reject mismatched protocols |

## Upgrade from v0.2.0 to v0.3.0

Save any required in-memory history with the running daemon before restarting.
Keep the v0.2.0 binary, original config and captures for rollback and offline
analysis. Released v0.2.0 captures lack the required BOOTTIME clock metadata and
v0.3.0 rejects them even though both releases use container format `1`. Use the
v0.3.0 analyzer for new captures. Run `blackbox config check --config PATH`
against a copy of the migrated config before replacing the running daemon.

Remove `max_memory` from YAML and `--max-memory` from launch commands before
restarting. The strict config loader rejects the removed key. The fixed 64 MiB
recorder accounting budget replaces the old configurable budget, which defaulted
to 32 MiB. Hosts that previously set a larger budget may retain fewer details.
Restarting loads the new BPF programs and BOOTTIME timestamp source.

For rollback, restore the saved v0.2.0 binary and config, then restart. If you
reuse a v0.3.0 config, remove `auto_capture.write_timeout` and set
`auto_capture.max_storage` to at most 1 TiB. Keep the v0.3.0 analyzer for any
captures recorded since the upgrade.

### Storage evidence and overhead

Device I/O aggregates, disk sequence identities and sampled storage topology
are additive format-1 fields. Older analyzers can omit these fields. Existing
block thresholds, family totals and automatic triggers retain their meanings.

The block sensor now maintains a lazily allocated per-CPU device map and samples
read-only sysfs metadata every 30 seconds. This increases kernel/userspace work
and can shorten detailed retention within the same 64 MiB accounting budget.
Decoded captures remain bounded at 512 MiB; neither value caps RSS. Capacity and
failure semantics, identity limitations and unsupported topology are documented
in [storage](storage.md). Restart is required to load the new embedded programs;
save unsaved evidence first. No additional automatic files are triggered solely
by device subdivisions, topology or hardware-health observations.

### Automatic captures and detail retention

Automatic capture remains enabled by default. Set `auto_capture.enabled: false`
to write only manual captures.

The YAML schema has no `version` key. `auto_capture.write_timeout` is additive
and defaults to 2 minutes independently of the control timeout. Earlier v0.2
builds used the control timeout for automatic writes, which was 30 seconds by
default. Set `auto_capture.write_timeout: 30s` if preserving that deadline
matters during an upgrade; a longer write can hold the snapshot writer lease
longer.
Block latency now preserves the first observed dispatch across an observed
requeue when the request's allocation identity can be verified. Existing
threshold values do not change, but measured latency and automatic critical
trigger counts may increase because earlier attempts are no longer discarded.
Ambiguous requeued timing is excluded and counted as unmatched coverage.
Block/scheduler warning details stop at 75% of the existing shared quota;
critical details can use the remainder. Histogram and critical counts do not
depend on detail admission. TCP and OOM admission are unchanged.
Automatic status adds optional `writing_for_ns`, `write_timeout_ns` and
`write_overdue` fields without changing socket protocol `1`. Older clients ignore
them; new clients warn when the writer has held its lease past the configured
timeout. Timeout does not interrupt a blocked filesystem call or release pinned
history. No additional snapshot worker, startup storage probe, retry or OOM-kill
priority is enabled by these changes.

Consecutive automatic captures no longer repeat the full pre-trigger window
after a successful publication. Trigger detection and post-window timing are
unchanged; selection includes the first complete poll at or after the post-window
deadline, and windows may overlap by one aggregate interval to preserve trigger
evidence. A published file advances the next window boundary even if its
subsequent storage rotation fails; the path and rotation error remain visible.
Under memory pressure, a compacted aggregate crossing a requested start is also
preserved in full. The actual capture start can precede `requested_start_mono_ns`,
by normally up to one rollup interval. Reports explain this extension; readers
with the old `requested start <= actual start` check reject such windows. Use the
reader accompanying the new daemon. A suspend or delayed poll may also extend
the actual post-window beyond one polling interval.

When the recorder budget fills, the oldest detailed segments become one-minute
aggregate-only rollups. Status reports actual detailed and aggregate spans.
Captures record an `aggregate_only_until_ns` boundary, and the analyzer reports
where details were compacted. `auto_capture.max_storage` accepts quotas above
1 TiB. The default stays 1 GiB and `max_files` bounds per-write directory work.

The decoded `.bbx` archive limit rises from 256 to 512 MiB.
The encoded transport limit stays 512 MiB and the entry limit stays 100,000.
The larger recorder budget is filled on demand; recording, snapshots and
offline analysis may use more memory. These limits do not cap process RSS,
and full `--json` report serialization can add substantial temporary memory.
Use the accompanying analyzer: new captures above 256 MiB decoded size are
rejected by earlier readers even though the capture format number is unchanged.

### Status and timestamp metadata

The control health response adds `retained_span_ns` without changing protocol
version `1`; older clients ignore it, and a newer client hides the age line
when talking to an older daemon that omits the field.
It also adds optional `detailed_from_ns`, `detailed_span_ns` and
`aggregate_evictions` fields. The existing `memory_evicted_segments` counter
counts removed detailed segments:
current recordings compact their aggregates before removing details, while older
BOOTTIME development recordings evicted whole segments. Text diagnostics use the
neutral label "Detailed segments removed"; aggregate losses now have their own
counter.
Sensor health also adds the optional `detail_budget_prune_failures` lifetime
counter. It records nonstructural userspace quota cleanup failures without
claiming event detail loss; older clients ignore it.
TCP sensor health adds optional `tcp_reset_coverage`. Older sent-reset
tracepoint signatures lack sent resets without a full socket (socketless,
TIME_WAIT and request sockets). Status and analysis show this as a capability
note from the kernel's BTF signature, without changing the overall evidence
verdict solely for this known limitation. An undetermined signature is reported
as unknown rather than full coverage. Existing capture and socket formats stay
unchanged.

The `.bbx` container is a checksummed zstd-compressed tar with a manifest, host
metadata, ordered JSON segments, and a completion marker. Readers bound decoded
bytes, archive entries, zstd memory, and observation timestamps before accepting
a file. Large segments are decoded one observation at a time, but the decoded
byte limit is not an RSS cap. Independent archive fixtures test decoder behavior;
they are not a migration commitment for earlier development recordings.

Current kernel observations and recorder windows use BOOTTIME. A capture saves a
recent paired REALTIME/BOOTTIME anchor for UTC presentation plus the daemon's
latest detected offset discontinuity. It does not store separate recording
epochs or repair historical UTC timestamps. A realtime step does not reset
history. A one-hour Linux suspend advances BOOTTIME and excludes pre-suspend
events from `--last 10m`. A VM pause that also stops the guest BOOTTIME clock
cannot be inferred from guest timestamps alone.

## Upgrade from v0.1.0 to v0.2.0

v0.2.0 kept the v0.1 YAML, capture and socket protocols. Automatic incident
publication became the default when `auto_capture` was omitted.

Before upgrading, review the writable
`/var/lib/blackbox/captures/auto` directory and rotation policy, or set
`auto_capture.enabled: false` to keep manual-only recording. Defaults allow up to
1000 published files or 1 GiB; staging one replacement can briefly require up to
another 512 MiB and maintains a 64 MiB filesystem free-space reserve. Manual
captures are not rotated. Automatic encoding uses CPU, memory, and disk I/O when
triggered, and a concurrent manual snapshot can return busy. Short retained
histories can produce partial automatic windows; the capture reports missing
coverage. Pending incidents do not survive daemon restart.

The v0.1.0 binary rejects the new `auto_capture` YAML keys and CLI flags, so
remove them before rolling back. Preserve the previous config and existing
captures. The v0.1.0 analyzer ignores automatic trigger metadata and may miss
the critical reason if the source aggregates were evicted. Analyze released
v0.2 captures with the v0.2 reader.

Automatic trigger metadata and status fields are additive within v0.2. Older
readers may ignore trigger metadata; current readers show it without adding it
to retained metric counts.

## Upgrade an installation

1. Save any history you need. In-memory history is lost when recording stops.
2. Preserve the current config and captures.
3. Check the new binary with `blackbox version` and
   `blackbox config check --config PATH` before replacement.
4. Analyze representative captures with the new binary. Use the previous binary
   for captures without a clock source.
5. Replace the binary or image and restart with the validated config.
6. Inspect `status`, sensor availability, and lifetime counters, then save and
   analyze a short new capture. In strict mode, verify every enabled sensor.

For systemd, replace `/usr/local/bin/blackbox` and restart the unit. For Compose,
keep `config.yml` and `captures/` outside the image and rebuild from the tagged
source checkout. Do not overwrite a customized config during an upgrade.

Release preparation updates `internal/version/VERSION` and `CHANGELOG.md`, runs
`make docs`, `make check`, and `make dist`, and runs privileged kernel integration
when sensor behavior changed. Local tests do not establish production support.
