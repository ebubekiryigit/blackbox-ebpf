//go:build linux

package sensor

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/storage"
	"golang.org/x/sys/unix"
)

type wireStats struct {
	DeviceAttributionMisses                                uint64
	Histogram                                              model.Histogram
	Count, Anomalies, Critical, Bytes, Retransmits, Resets uint64
	RingFailures, Suppressed, DetailFailures               uint64
	TrackingFailures, Unmatched                            uint64
	BookkeepingCompletions                                 uint64
}
type wireEvent struct {
	DiskSeq                                            uint64
	MonoNS, LatencyNS, CgroupID, ProcessStartNS, Bytes uint64
	PID, TGID, CPU, Major, Minor, Kind, State          uint32
	SourcePort, DestinationPort, Family, Operation     uint16
	Comm                                               [16]byte
	SourceIP, DestinationIP                            [16]byte
	Padding                                            [4]byte
}
type kernelSensor struct {
	name               string
	collection         *ebpf.Collection
	links              []link.Link
	reader             *ringbuf.Reader
	previous           wireStats
	perCPU             []wireStats
	mu                 sync.Mutex
	health             model.SensorHealth
	done               sync.WaitGroup
	closeOnce          sync.Once
	closeErr           error
	decodeFailures     atomic.Uint64
	previousDecode     uint64
	lastBudgetSweepSec uint64
	staleBudgetKeys    []uint64
	devicePrevious     map[blockDeviceKey]blockDeviceStats
	devicePerCPU       []blockDeviceStats
	topology           atomic.Pointer[model.StorageTopology]
	metadataStop       chan struct{}
}

func (s *kernelSensor) Name() string { return s.name }

type definition struct {
	name      string
	load      func() (*ebpf.CollectionSpec, error)
	threshold uint64
	critical  uint64
	hooks     map[string]string
}

func definitions(c config.Config) []definition {
	return []definition{
		{"block_io", loadBlock, uint64(c.BlockThreshold), uint64(c.BlockCritical), map[string]string{"issue": "block_rq_issue", "requeue": "block_rq_requeue", "complete": "block_rq_complete"}},
		{"scheduler", loadSched, uint64(c.SchedulerThreshold), uint64(c.SchedulerCritical), map[string]string{"wakeup": "sched_wakeup", "wakeup_new": "sched_wakeup_new", "switch_task": "sched_switch", "exit_task": "sched_process_exit"}},
		{"tcp", loadTcp, 0, 0, map[string]string{"retransmit": "tcp_retransmit_skb", "send_reset": "tcp_send_reset", "receive_reset": "tcp_receive_reset"}},
		{"oom", loadOom, 0, 0, map[string]string{"victim": "mark_victim"}},
	}
}
func open(c config.Config) ([]Sensor, []model.SensorHealth, error) {
	return openDefinitions(c, definitions(c))
}
func openDefinitions(c config.Config, defs []definition) ([]Sensor, []model.SensorHealth, error) {
	if os.Geteuid() != 0 {
		return nil, nil, fmt.Errorf("recording initially requires root")
	}
	if _, e := os.Stat("/sys/kernel/btf/vmlinux"); e != nil {
		return nil, nil, fmt.Errorf("kernel BTF is required: %w", e)
	}
	if e := rlimit.RemoveMemlock(); e != nil {
		return nil, nil, fmt.Errorf("raise BPF memlock: %w", e)
	}
	cpus, e := ebpf.PossibleCPU()
	if e != nil {
		return nil, nil, e
	}
	var sensors []Sensor
	var unavailable []model.SensorHealth
	enabled := map[string]bool{}
	for _, n := range c.Enabled {
		enabled[n] = true
	}
	for _, d := range defs {
		if !enabled[d.name] {
			unavailable = append(unavailable, model.SensorHealth{Name: d.name, State: "disabled", Reason: "disabled by configuration"})
			continue
		}
		spec, err := d.load()
		if err == nil {
			constants := map[string]interface{}{"detail_rate": c.DetailRate}
			// Unused constants are optimized away by Clang.
			for k := range constants {
				if spec.Variables[k] == nil {
					delete(constants, k)
				}
			}
			if spec.Variables["threshold_ns"] != nil {
				constants["threshold_ns"] = d.threshold
			}
			if spec.Variables["critical_threshold_ns"] != nil {
				constants["critical_threshold_ns"] = d.critical
			}
			if d.name == "block_io" {
				var index uint32
				index, err = blockRequestIndex("block_rq_issue")
				if err == nil {
					constants["rq_arg_index"] = index
					index, err = blockRequestIndex("block_rq_requeue")
					constants["requeue_arg_index"] = index
				}
			}
			if d.name == "oom" {
				var taskArg uint32
				taskArg, err = oomVictimTaskArg()
				if err == nil {
					constants["victim_task_arg"] = taskArg
				}
			}
			if d.name == "tcp" {
				var hasError uint32
				hasError, err = tcpRetransmitHasErrorArg()
				if err == nil {
					constants["retransmit_has_error"] = hasError
				}
			}
			if err == nil {
				for name, value := range constants {
					if err = spec.Variables[name].Set(value); err != nil {
						break
					}
				}
			}
		}
		var col *ebpf.Collection
		if err == nil {
			configureMaps(spec, c.Resources)
			if m := spec.Maps["devices"]; m != nil {
				m.MaxEntries, err = deviceCapacity(cpus, int(m.ValueSize))
			}
		}
		if err == nil {
			col, err = ebpf.NewCollection(spec)
		}
		s := &kernelSensor{name: d.name, collection: col, perCPU: make([]wireStats, cpus), health: model.SensorHealth{Name: d.name, State: "healthy"}}
		if d.name == "block_io" && err == nil {
			s.devicePrevious = make(map[blockDeviceKey]blockDeviceStats)
			s.devicePerCPU = make([]blockDeviceStats, cpus)
			m := spec.Maps["devices"]
			s.health.DeviceCapacity = m.MaxEntries
			s.health.DeviceValueBudget = uint64(m.MaxEntries) * uint64(m.ValueSize) * uint64(cpus)
			if types, er := btf.LoadKernelSpec(); er == nil {
				var disk *btf.Struct
				if types.TypeByName("gendisk", &disk) == nil {
					for _, member := range disk.Members {
						if member.Name == "diskseq" {
							s.health.DiskSequenceSupported = true
						}
					}
				}
			}
		}
		if d.name == "tcp" && err == nil {
			s.health.TCPResetCoverage = tcpResetCoverage()
		}
		if err == nil {
			// All hooks of a family are required; partial coverage isn't labeled healthy.
			for program, hook := range d.hooks {
				var l link.Link
				l, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: hook, Program: col.Programs[program]})
				if err != nil {
					break
				}
				s.links = append(s.links, l)
			}
		}
		if err == nil {
			s.reader, err = ringbuf.NewReader(col.Maps["details"])
		}
		if err != nil {
			_ = s.Close()
			unavailable = append(unavailable, model.SensorHealth{Name: d.name, State: "unavailable", Reason: err.Error()})
			continue
		}
		s.health.KernelBytesKnown = true
		for _, m := range col.Maps {
			info, er := m.Info()
			if er != nil {
				s.health.KernelBytesKnown = false
				continue
			}
			if n, ok := info.Memlock(); ok {
				s.health.KernelBytes += n
			} else {
				s.health.KernelBytesKnown = false
			}
		}
		for _, p := range col.Programs {
			info, er := p.Info()
			if er != nil {
				s.health.KernelBytesKnown = false
				continue
			}
			if n, ok := info.Memlock(); ok {
				s.health.KernelBytes += n
			} else {
				s.health.KernelBytesKnown = false
			}
		}
		sensors = append(sensors, s)
	}
	if c.Strict {
		for _, h := range unavailable {
			if h.State == "unavailable" {
				for _, s := range sensors {
					_ = s.Close()
				}
				return nil, unavailable, fmt.Errorf("strict mode: %s could not initialize: %s", h.Name, h.Reason)
			}
		}
	}
	if len(sensors) == 0 {
		return nil, unavailable, fmt.Errorf("no kernel sensor could attach; check kernel hooks and BPF permissions: %v", unavailable)
	}
	return sensors, unavailable, nil
}
func blockRequestIndex(tracepoint string) (uint32, error) {
	spec, e := btf.LoadKernelSpec()
	if e != nil {
		return 0, e
	}
	var t *btf.Typedef
	if e = spec.TypeByName("btf_trace_"+tracepoint, &t); e != nil {
		return 0, fmt.Errorf("cannot establish block tracepoint argument layout: %w", e)
	}
	ptr, ok := btf.UnderlyingType(t.Type).(*btf.Pointer)
	if !ok {
		return 0, fmt.Errorf("unexpected block tracepoint BTF")
	}
	proto, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok {
		return 0, fmt.Errorf("unexpected block tracepoint prototype")
	}
	return blockRequestIndexFromProto(proto)
}

func blockRequestIndexFromProto(proto *btf.FuncProto) (uint32, error) {
	for i, p := range proto.Params {
		pt, ok := btf.UnderlyingType(p.Type).(*btf.Pointer)
		if !ok {
			continue
		}
		st, ok := btf.UnderlyingType(pt.Target).(*btf.Struct)
		if ok && st.Name == "request" && (i == 1 || i == 2) {
			return uint32(i - 1), nil
		}
	}
	return 0, fmt.Errorf("unsupported block request tracepoint arguments")
}

func oomVictimTaskArg() (uint32, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return 0, err
	}
	var trace *btf.Typedef
	if err := spec.TypeByName("btf_trace_mark_victim", &trace); err != nil {
		return 0, fmt.Errorf("cannot establish OOM tracepoint argument layout: %w", err)
	}
	ptr, ok := btf.UnderlyingType(trace.Type).(*btf.Pointer)
	if !ok {
		return 0, fmt.Errorf("unexpected OOM tracepoint BTF")
	}
	proto, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok {
		return 0, fmt.Errorf("unexpected OOM tracepoint prototype")
	}
	return oomVictimTaskArgFromProto(proto)
}

func oomVictimTaskArgFromProto(proto *btf.FuncProto) (uint32, error) {
	if len(proto.Params) < 2 {
		return 0, fmt.Errorf("unsupported OOM tracepoint arguments")
	}
	switch arg := btf.UnderlyingType(proto.Params[1].Type).(type) {
	case *btf.Int:
		if arg.Size == 4 {
			return 0, nil
		}
	case *btf.Pointer:
		if task, ok := btf.UnderlyingType(arg.Target).(*btf.Struct); ok && task.Name == "task_struct" {
			return 1, nil
		}
	}
	return 0, fmt.Errorf("unsupported OOM victim argument type")
}

// The reset tracepoint gained a reason argument when socketless response
// resets became visible. Vendor backports may differ, so this is a capability
// hint rather than an exact kernel-version test.
func tcpResetCoverage() string {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return model.TCPResetCoverageUnknown
	}
	var trace *btf.Typedef
	if err := spec.TypeByName("btf_trace_tcp_send_reset", &trace); err != nil {
		return model.TCPResetCoverageUnknown
	}
	ptr, ok := btf.UnderlyingType(trace.Type).(*btf.Pointer)
	if !ok {
		return model.TCPResetCoverageUnknown
	}
	proto, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok {
		return model.TCPResetCoverageUnknown
	}
	return tcpResetCoverageFromProto(proto)
}

func tcpResetCoverageFromProto(proto *btf.FuncProto) string {
	// Raw tracepoint BTF has one implicit context parameter. Older kernels
	// expose (ctx, sk, skb); newer kernels add the reset reason.
	if len(proto.Params) == 3 {
		return model.TCPResetCoverageLimited
	}
	if len(proto.Params) == 4 {
		switch btf.UnderlyingType(proto.Params[3].Type).(type) {
		case *btf.Enum, *btf.Int:
			return model.TCPResetCoverageSupported
		}
	}
	return model.TCPResetCoverageUnknown
}

func tcpRetransmitHasErrorArg() (uint32, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return 0, err
	}
	var trace *btf.Typedef
	if err := spec.TypeByName("btf_trace_tcp_retransmit_skb", &trace); err != nil {
		return 0, fmt.Errorf("cannot establish TCP retransmit tracepoint arguments: %w", err)
	}
	ptr, ok := btf.UnderlyingType(trace.Type).(*btf.Pointer)
	if !ok {
		return 0, fmt.Errorf("unexpected TCP retransmit tracepoint BTF")
	}
	proto, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok {
		return 0, fmt.Errorf("unexpected TCP retransmit tracepoint prototype")
	}
	return tcpRetransmitHasErrorArgFromProto(proto)
}

func tcpRetransmitHasErrorArgFromProto(proto *btf.FuncProto) (uint32, error) {
	// Raw tracepoint BTF includes an implicit context parameter.
	if len(proto.Params) == 3 {
		return 0, nil
	}
	if len(proto.Params) == 4 {
		if arg, ok := btf.UnderlyingType(proto.Params[3].Type).(*btf.Int); ok && arg.Size == 4 {
			return 1, nil
		}
	}
	return 0, fmt.Errorf("unsupported TCP retransmit tracepoint arguments")
}
func (s *kernelSensor) fail(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.health.State = "error"
	s.health.Reason = err.Error()
}
func (s *kernelSensor) Start(ctx context.Context, sink Sink) error {
	if s.name == "block_io" {
		s.metadataStop = make(chan struct{})
		s.done.Add(1)
		go func() {
			defer s.done.Done()
			ticker := time.NewTicker(config.StorageRefreshInterval)
			defer ticker.Stop()
			for {
				var ts unix.Timespec
				if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) == nil {
					s.topology.Store(storage.Scan("/sys", uint64(ts.Nano())))
				}
				select {
				case <-ctx.Done():
					return
				case <-s.metadataStop:
					return
				case <-ticker.C:
				}
			}
		}()
	}
	s.done.Add(1)
	go func() {
		defer s.done.Done()
		var rec ringbuf.Record
		for {
			e := s.reader.ReadInto(&rec)
			if e != nil {
				if !errors.Is(e, ringbuf.ErrClosed) && ctx.Err() == nil {
					s.fail(e)
				}
				return
			}
			event, decodeErr := decodeWireEvent(rec.RawSample)
			if decodeErr != nil {
				s.decodeFailures.Add(1)
				continue
			}
			sink(event)
		}
	}()
	return nil
}
func decodeWireEvent(raw []byte) (model.Event, error) {
	want := binary.Size(wireEvent{})
	if len(raw) != want {
		return model.Event{}, fmt.Errorf("detail record size %d, want %d", len(raw), want)
	}
	var w wireEvent
	if _, err := binary.Decode(raw, binary.LittleEndian, &w); err != nil {
		return model.Event{}, err
	}
	event := normalize(w)
	if event.Type == "" {
		return model.Event{}, fmt.Errorf("unknown detail event kind %d", w.Kind)
	}
	return event, nil
}
func normalize(w wireEvent) model.Event {
	var kind string
	switch w.Kind {
	case 1:
		kind = "block_io"
	case 2:
		kind = "scheduler"
	case 3:
		kind = "tcp_retransmit"
	case 4, 6:
		kind = "tcp_reset"
	case 5:
		kind = "oom"
	}
	e := model.Event{MonoNS: w.MonoNS, Type: kind, PID: w.PID, TGID: w.TGID, Comm: strings.TrimRight(string(w.Comm[:]), "\x00"), ProcessStartNS: w.ProcessStartNS, CgroupID: w.CgroupID, CPU: w.CPU, LatencyNS: w.LatencyNS, Major: w.Major, Minor: w.Minor, Bytes: w.Bytes, SourcePort: w.SourcePort, DestinationPort: w.DestinationPort, State: w.State}
	if w.Kind == 5 && w.Operation == 1 {
		e.PIDOnly = true
	}
	if w.Kind == 1 {
		e.DiskSeq = w.DiskSeq
		switch w.Operation {
		case 0:
			e.Operation = "read"
		case 1:
			e.Operation = "write"
		case 2:
			e.Operation = "flush"
		default:
			e.Operation = fmt.Sprintf("op:%d", w.Operation)
		}
	}
	if w.Family == 2 {
		e.SourceIP = netip.AddrFrom4([4]byte(w.SourceIP[:4])).String()
		e.DestinationIP = netip.AddrFrom4([4]byte(w.DestinationIP[:4])).String()
	} else if w.Family == 10 {
		e.SourceIP = netip.AddrFrom16(w.SourceIP).String()
		e.DestinationIP = netip.AddrFrom16(w.DestinationIP).String()
	}
	if (w.Kind == 3 || w.Kind == 4 || w.Kind == 6) && w.Operation&8 != 0 {
		// TCP provenance uses the block-only operation wire slot. The marker
		// distinguishes new records from legacy resets of unknown direction.
		e.TCPDirection = "sent"
		if w.Kind == 6 {
			e.TCPDirection = "received"
		}
		e.SocketContext = "none"
		if w.Operation&4 != 0 {
			e.SocketContext = "socket"
		}
		switch w.Operation & 3 {
		case 1:
			e.EndpointSource = "socket"
		case 2:
			e.EndpointSource = "packet_header"
		default:
			e.EndpointSource = "unavailable"
		}
		if w.Kind == 6 {
			// Socket fields are local/remote. A received reset flows remote→local.
			e.SourceIP, e.DestinationIP = e.DestinationIP, e.SourceIP
			e.SourcePort, e.DestinationPort = e.DestinationPort, e.SourcePort
		}
	}
	return e
}
func (s *kernelSensor) Snapshot(start, end uint64) (model.Metric, error) {
	key := uint32(0)
	if e := s.collection.Maps["aggregates"].Lookup(key, s.perCPU); e != nil {
		s.fail(e)
		return model.Metric{}, e
	}
	if err := s.pruneDetailBudgets(end); err != nil {
		if err = s.handleBudgetPruneError(err); err != nil {
			return model.Metric{}, err
		}
	}
	var sum wireStats
	for _, v := range s.perCPU {
		sum.DeviceAttributionMisses += v.DeviceAttributionMisses
		for i, n := range v.Histogram {
			sum.Histogram[i] += n
		}
		sum.Count += v.Count
		sum.Anomalies += v.Anomalies
		sum.Critical += v.Critical
		sum.Bytes += v.Bytes
		sum.Retransmits += v.Retransmits
		sum.Resets += v.Resets
		sum.RingFailures += v.RingFailures
		sum.Suppressed += v.Suppressed
		sum.DetailFailures += v.DetailFailures
		sum.TrackingFailures += v.TrackingFailures
		sum.Unmatched += v.Unmatched
		sum.BookkeepingCompletions += v.BookkeepingCompletions
	}
	p := s.previous
	s.previous = sum
	decodeFailures := s.decodeFailures.Load()
	m := model.Metric{Family: s.name, StartMonoNS: start, EndMonoNS: end, Count: delta(sum.Count, p.Count), Anomalies: delta(sum.Anomalies, p.Anomalies), Bytes: delta(sum.Bytes, p.Bytes), Retransmits: delta(sum.Retransmits, p.Retransmits), Resets: delta(sum.Resets, p.Resets), Loss: model.Counters{RingFailures: delta(sum.RingFailures, p.RingFailures), Suppressed: delta(sum.Suppressed, p.Suppressed), DetailFailures: delta(sum.DetailFailures, p.DetailFailures), TrackingFailures: delta(sum.TrackingFailures, p.TrackingFailures), Unmatched: delta(sum.Unmatched, p.Unmatched), DecodeFailures: delta(decodeFailures, s.previousDecode)}}
	s.previousDecode = decodeFailures
	m.BookkeepingCompletions = delta(sum.BookkeepingCompletions, p.BookkeepingCompletions)
	m.Critical = delta(sum.Critical, p.Critical)
	if s.name == "block_io" {
		var err error
		m.Block, err = s.deviceSnapshot(start, end)
		if err != nil {
			s.fail(err)
			return model.Metric{}, err
		}
		m.Block.AttributionMisses = delta(sum.DeviceAttributionMisses, p.DeviceAttributionMisses)
	}
	for i, n := range sum.Histogram {
		m.Histogram[i] = delta(n, p.Histogram[i])
	}
	s.mu.Lock()
	s.health.Loss = model.Counters{RingFailures: sum.RingFailures, Suppressed: sum.Suppressed, DetailFailures: sum.DetailFailures, TrackingFailures: sum.TrackingFailures, Unmatched: sum.Unmatched, DecodeFailures: decodeFailures}
	s.health.BookkeepingCompletions = sum.BookkeepingCompletions
	s.health.DeviceAttributionMisses = sum.DeviceAttributionMisses
	s.mu.Unlock()
	return m, nil
}
func (s *kernelSensor) handleBudgetPruneError(err error) error {
	if errors.Is(err, errDetailBudgetMapMissing) {
		s.fail(err)
		return err
	}
	// No aggregate read failed. The sweep is retried at the next poll because
	// lastBudgetSweepSec advances only after successful cleanup.
	s.mu.Lock()
	s.health.BudgetPruneFailures++
	s.mu.Unlock()
	return nil
}

var errDetailBudgetMapMissing = errors.New("detail budget map is missing")

func (s *kernelSensor) pruneDetailBudgets(end uint64) error {
	sec := end / uint64(time.Second)
	if sec == s.lastBudgetSweepSec {
		return nil
	}
	m := s.collection.Maps["detail_budgets"]
	if m == nil {
		return errDetailBudgetMapMissing
	}
	s.staleBudgetKeys = s.staleBudgetKeys[:0]
	var cursor, next uint64
	for i := uint32(0); i <= m.MaxEntries(); i++ {
		var err error
		if i == 0 {
			err = m.NextKey(nil, &next)
		} else {
			err = m.NextKey(cursor, &next)
		}
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			break
		}
		if err != nil {
			return fmt.Errorf("iterate detail budgets: %w", err)
		}
		if i == m.MaxEntries() {
			// A concurrent insertion can perturb iteration. Retry on the next poll
			// instead of failing an otherwise healthy aggregate sensor.
			return nil
		}
		if sec > 2 && next < sec-2 {
			s.staleBudgetKeys = append(s.staleBudgetKeys, next)
		}
		cursor = next
	}
	for _, key := range s.staleBudgetKeys {
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return fmt.Errorf("remove expired detail budget: %w", err)
		}
	}
	s.lastBudgetSweepSec = sec
	return nil
}
func delta(n, p uint64) uint64 {
	if n < p {
		return 0
	}
	return n - p
}
func (s *kernelSensor) Health() model.SensorHealth {
	s.mu.Lock()
	h := s.health
	s.mu.Unlock()
	if s.name == "block_io" {
		h.StorageTopologyState = "pending"
		if topology := s.topology.Load(); topology != nil {
			h.StorageTopologyState = "available"
			h.StorageTopologyObservedNS = topology.ObservedMonoNS
			if topology.Incomplete {
				h.StorageTopologyState = "partial"
			}
		}
	}
	return h
}
func (s *kernelSensor) Close() error {
	s.closeOnce.Do(func() {
		if s.metadataStop != nil {
			close(s.metadataStop)
		}
		for _, l := range s.links {
			if err := l.Close(); err != nil && s.closeErr == nil {
				s.closeErr = err
			}
		}
		if s.reader != nil {
			if err := s.reader.Close(); err != nil && s.closeErr == nil {
				s.closeErr = err
			}
		}
		s.done.Wait()
		if s.collection != nil {
			s.collection.Close()
		}
	})
	return s.closeErr
}

// Size every operational map before creation; C sizes are loader placeholders.
func configureMaps(spec *ebpf.CollectionSpec, r config.Resources) {
	if m := spec.Maps["details"]; m != nil {
		m.MaxEntries = r.RingBytes
	}
	if m := spec.Maps["starts"]; m != nil {
		m.MaxEntries = r.BlockTrackingEntries
	}
	if m := spec.Maps["runnable"]; m != nil {
		m.MaxEntries = r.SchedulerTrackingEntries
	}
}
