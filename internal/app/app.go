package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ebubekiryigit/blackbox-ebpf/internal/config"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/logging"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/model"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/process"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/recorder"
	"github.com/ebubekiryigit/blackbox-ebpf/internal/sensor"
)

type Query struct {
	ctx   context.Context
	Last  time.Duration
	Reply chan Result
}
type Result struct {
	// ReleaseSnapshot must be called after the returned capture is no longer used.
	ReleaseSnapshot func()
	Health          model.Health
	Capture         model.Capture
	Err             error
}
type Engine struct {
	Config           config.Config
	logger           *slog.Logger
	sensors          []sensor.Sensor
	unavailable      []model.SensorHealth
	host             model.Host
	ingress          chan model.Event
	Queries          chan Query
	ingressDrops     atomic.Uint64
	SnapshotFailures atomic.Uint64
	snapshotBusy     atomic.Bool
	closeMu          sync.Mutex
	closedSensors    map[string]chan struct{}
	clock            func() (uint64, error)
	sampleClock      func() (clockSample, error)
	metadataRoot     string
	stopped          chan struct{}
}

func New(c config.Config) (*Engine, error) {
	return NewWithLogger(c, logging.New(c.LogLevel, os.Stderr))
}

func NewWithLogger(c config.Config, logger *slog.Logger) (*Engine, error) {
	if logger == nil {
		logger = logging.New(c.LogLevel, os.Stderr)
	}
	if e := c.Validate(); e != nil {
		return nil, e
	}
	h, e := hostInfo()
	if e != nil {
		return nil, e
	}
	ss, missing, e := sensor.Open(c)
	if e != nil {
		return nil, e
	}
	for _, s := range missing {
		logger.Warn("sensor coverage", "sensor", s.Name, "state", s.State, "reason", s.Reason)
	}
	return &Engine{Config: c, logger: logger, sensors: ss, unavailable: missing, host: h, ingress: make(chan model.Event, c.Resources.IngressEvents), Queries: make(chan Query, c.Resources.QueryQueue), clock: Boot, sampleClock: sampleClocks, stopped: make(chan struct{})}, nil
}
func (e *Engine) Close() {
	for _, s := range e.sensors {
		e.closeSensor(s)
	}
	e.closeMu.Lock()
	var closing []chan struct{}
	for _, done := range e.closedSensors {
		closing = append(closing, done)
	}
	e.closeMu.Unlock()
	for _, done := range closing {
		<-done
	}
}

func (e *Engine) RecordSnapshotFailure(err error) {
	total := e.SnapshotFailures.Add(1)
	if e.logger != nil {
		e.logger.Error("snapshot stream failed", "error", err, "total", total)
	}
}

func (e *Engine) closeSensor(s sensor.Sensor) {
	e.closeMu.Lock()
	if e.closedSensors == nil {
		e.closedSensors = make(map[string]chan struct{})
	}
	if e.closedSensors[s.Name()] != nil {
		e.closeMu.Unlock()
		return
	}
	done := make(chan struct{})
	e.closedSensors[s.Name()] = done
	e.closeMu.Unlock()
	// At most one cleanup per sensor. A blocked metadata read must not hold
	// the recorder loop; Close owns its resources until the reader exits.
	go func() {
		defer close(done)
		if err := s.Close(); err != nil && e.logger != nil {
			e.logger.Error("sensor close failed", "sensor", s.Name(), "error", err)
		}
	}()
}
func (e *Engine) Ask(ctx context.Context, last time.Duration) (Result, error) {
	q := Query{ctx: ctx, Last: last, Reply: make(chan Result)}
	select {
	case e.Queries <- q:
	case <-ctx.Done():
		return Result{}, ctx.Err()
	case <-e.stopped:
		return Result{}, fmt.Errorf("recorder stopped")
	}
	select {
	case r := <-q.Reply:
		return r, r.Err
	case <-ctx.Done():
		return Result{}, ctx.Err()
	case <-e.stopped:
		return Result{}, fmt.Errorf("recorder stopped")
	}
}
func (e *Engine) Run(ctx context.Context) error {
	return e.RunWithReady(ctx, nil)
}

// RunWithReady signals when sensor startup is complete and recording can serve
// a capture. Startup errors return without signaling readiness.
func (e *Engine) RunWithReady(ctx context.Context, readySignal chan<- struct{}) error {
	logger := e.logger
	if logger == nil {
		logger = logging.New(e.Config.LogLevel, os.Stderr)
	}
	if e.stopped != nil {
		defer close(e.stopped)
	}
	clock := e.clock
	if clock == nil {
		clock = Boot
	}
	tracker := newClockTracker(e.host)
	sampleClock := e.sampleClock
	if sampleClock == nil {
		sampleClock = sampleClocks
	}
	observeClock := func() (uint64, error) {
		if e.host.ClockSource != "boottime" {
			return clock() // Synthetic tests do not use a live kernel clock.
		}
		sample, err := sampleClock()
		if err != nil {
			return 0, err
		}
		step, err := tracker.observe(sample)
		if err != nil {
			return 0, err
		}
		if step != nil {
			logger.Warn("wall clock discontinuity; recording continues", "at", step.DetectedAt, "offset_change", time.Duration(step.OffsetChangeNS), "detected_boot_ns", step.DetectedBootNS)
		}
		return sample.bootNS, nil
	}
	now, err := observeClock()
	if err != nil {
		return err
	}
	var metadataFailures atomic.Uint64
	metadataRoot := e.metadataRoot
	if metadataRoot == "" {
		metadataRoot = "/proc"
	}
	r := recorder.NewWithSegmentInterval(e.Config.History, e.Config.RecorderBudgetBytes, e.Config.Resources.SegmentInterval, now)
	var ingressOverloadLogged atomic.Bool
	recorderOverloadLogged := false
	sink := func(v model.Event) {
		select {
		case e.ingress <- v:
		default:
			total := e.ingressDrops.Add(1)
			if ingressOverloadLogged.CompareAndSwap(false, true) {
				logger.Warn("event ingress overloaded; details are being dropped", "total", total, "counter", "ingress_drops")
			}
		}
	}
	var ready []sensor.Sensor
	sensorCancels := make(map[string]context.CancelFunc)
	defer func() {
		for _, cancel := range sensorCancels {
			cancel()
		}
	}()
	for _, s := range e.sensors {
		sensorCtx, cancel := context.WithCancel(ctx)
		sensorCancels[s.Name()] = cancel
		_, err = s.Snapshot(now, now) // Exclude attachment/startup activity from interval counts.
		if err == nil {
			// The sensor owns its ring-reader goroutine. A slow /proc read may
			// delay that sensor's details, but cannot stall the recorder loop.
			resolver := process.NewWithPathLimit(metadataRoot, e.Config.Resources.MetadataEntries, e.Config.Resources.MetadataPathBytes)
			err = s.Start(sensorCtx, func(v model.Event) {
				if sensorCtx.Err() != nil {
					return
				}
				failures := resolver.Failures
				v = resolver.Enrich(v)
				if resolver.Failures != failures {
					metadataFailures.Add(resolver.Failures - failures)
				}
				if sensorCtx.Err() == nil {
					sink(v)
				}
			})
		}
		if err != nil {
			cancel()
			e.closeSensor(s)
			if e.Config.Strict {
				return fmt.Errorf("strict mode: %s failed initialization: %w", s.Name(), err)
			}
			e.unavailable = append(e.unavailable, model.SensorHealth{Name: s.Name(), State: "unavailable", Reason: err.Error()})
			logger.Error("sensor initialization failed", "sensor", s.Name(), "error", err)
			continue
		}
		ready = append(ready, s)
	}
	e.sensors = ready
	if len(ready) == 0 {
		return fmt.Errorf("no sensor initialized successfully")
	}
	timer := time.NewTicker(e.Config.Resources.PollInterval)
	defer timer.Stop()
	available := make([]string, 0, len(ready))
	for _, s := range ready {
		available = append(available, s.Name())
	}
	auto := newAutomatic(ctx, e, available)
	defer auto.close()
	previous := now
	disabled := map[string]bool{}
	budgetPruneLogged := map[string]bool{}
	health := func() model.Health {
		h := r.Health()
		if now >= h.RetainedFromNS {
			h.RetainedSpanNS = now - h.RetainedFromNS
		}
		if now >= h.DetailedFromNS {
			h.DetailedSpanNS = now - h.DetailedFromNS
		}
		if e.host.ClockSource == "boottime" {
			at := tracker.last.wall
			h.ObservedAt = &at
			h.ClockChanges = tracker.changes
			h.LastClockChange = tracker.latest
		}
		if auto != nil {
			h.AutoCapture = auto.health(now)
			if until := h.AutoCapture.PendingUntilNS; until > now {
				h.AutoCapture.PendingForNS = until - now
			}
		}
		h.MetadataFailures = metadataFailures.Load()
		h.IngressDrops = e.ingressDrops.Load()
		h.SnapshotFailures = e.SnapshotFailures.Load()
		h.Sensors = append(h.Sensors, e.unavailable...)
		for _, s := range e.sensors {
			h.Sensors = append(h.Sensors, s.Health())
		}
		sort.Slice(h.Sensors, func(i, j int) bool { return h.Sensors[i].Name < h.Sensors[j].Name })
		return h
	}
	collect := func(end uint64) error {
		for _, s := range e.sensors {
			if disabled[s.Name()] {
				continue
			}
			h := s.Health()
			// A failed reader can leave readable aggregate maps. Preserve the
			// last interval and its triggers before closing those maps.
			m, er := s.Snapshot(previous, end)
			if er == nil {
				if auto != nil {
					auto.controller.Observe(m, end)
				}
				if !r.Metric(m, end) && !recorderOverloadLogged {
					recorderOverloadLogged = true
					logger.Warn("recorder memory budget exhausted; observations are being dropped", "counter", "recorder_drops")
				}
			}
			if h.State != "healthy" {
				disabled[s.Name()] = true
				sensorCancels[s.Name()]()
				if auto != nil {
					auto.controller.Unavailable(s.Name())
				}
				e.closeSensor(s)
				if e.Config.Strict {
					return fmt.Errorf("strict mode: %s failed permanently: %s", h.Name, h.Reason)
				}
				logger.Error("sensor failed permanently", "sensor", h.Name, "reason", h.Reason)
				continue
			}
			if er != nil {
				disabled[s.Name()] = true
				sensorCancels[s.Name()]()
				if auto != nil {
					auto.controller.Unavailable(s.Name())
				}
				e.closeSensor(s)
				if e.Config.Strict {
					return fmt.Errorf("strict mode: %s failed permanently: %w", s.Name(), er)
				}
				logger.Error("sensor aggregation failed", "sensor", s.Name(), "error", er)
				continue
			}
			if h := s.Health(); h.BudgetPruneFailures > 0 && !budgetPruneLogged[s.Name()] {
				logger.Warn("detail budget cleanup failed; retrying on the next poll", "sensor", s.Name(), "failures", h.BudgetPruneFailures)
				budgetPruneLogged[s.Name()] = true
			}
		}
		if len(disabled) == len(e.sensors) {
			return fmt.Errorf("no active sensors remain after permanent failure")
		}
		previous = end
		return nil
	}
	drain := func() error {
		// Drain only entries already queued so selection cannot starve recording.
		n := len(e.ingress)
		for range n {
			v := <-e.ingress
			now, err = clock()
			if err != nil {
				return err
			}
			if !r.Event(v, now) && !recorderOverloadLogged {
				recorderOverloadLogged = true
				logger.Warn("recorder memory budget exhausted; observations are being dropped", "counter", "recorder_drops")
			}
		}
		now, err = clock()
		return err
	}
	if readySignal != nil {
		close(readySignal)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case result := <-auto.completed():
			now, err = observeClock()
			if err != nil {
				return err
			}
			auto.finish(result)
		case <-auto.tick():
			now, err = observeClock()
			if err != nil {
				return err
			}
			if auto.retryTick() {
				// The retry timer only waits for the snapshot writer lease.
			} else {
				err = drain()
				if err == nil {
					r.Advance(now)
					err = collect(now)
				}
			}
			if err != nil {
				return err
			}
		case v := <-e.ingress:
			now, err = clock()
			if err != nil {
				return err
			}
			if !r.Event(v, now) && !recorderOverloadLogged {
				recorderOverloadLogged = true
				logger.Warn("recorder memory budget exhausted; observations are being dropped", "counter", "recorder_drops")
			}
			continue // Detail hot path does not poll automatic state or allocate health.
		case <-timer.C:
			now, err = observeClock()
			if err != nil {
				return err
			}
			r.Advance(now)
			if err = collect(now); err != nil {
				return err
			}
		case q := <-e.Queries:
			if q.ctx.Err() != nil {
				continue
			}
			now, err = observeClock()
			if err != nil {
				return err
			}
			r.Advance(now)
			if q.Last < 0 || q.Last > e.Config.History {
				reply(q, Result{Err: fmt.Errorf("snapshot window must be positive and at most configured history %s", e.Config.History)})
				continue
			}
			if err = drain(); err != nil {
				reply(q, Result{Err: err})
				return err
			}
			if q.Last > 0 {
				if err = collect(now); err != nil {
					reply(q, Result{Err: err})
					return err
				}
			}
			h := health()
			result := Result{Health: h}
			if q.Last > 0 {
				release, ok := e.beginSnapshot()
				if !ok {
					reply(q, Result{Err: fmt.Errorf("a snapshot is already being written")})
					break // Run automatic scheduling even when this manual request is busy.
				}
				result.ReleaseSnapshot = release
				captureHealth := h
				captureHealth.AutoCapture = nil
				result.Capture = r.Snapshot(q.Last, now, e.captureHost(tracker.host), captureHealth, "ebpf")
				result.Capture.Manifest.Settings = e.Settings()
			}
			reply(q, result)
		}
		auto.progress(now, previous, r, health, e.captureHost(tracker.host))
	}
}

// Settings is the durable subset needed to interpret this recording. Client
// transport limits and presentation choices are not workload evidence.
func (e *Engine) Settings() model.RecordingSettings {
	return model.RecordingSettings{
		HistoryNS:                uint64(e.Config.History),
		MaxMemory:                e.Config.RecorderBudgetBytes,
		BlockThresholdNS:         uint64(e.Config.BlockThreshold),
		SchedulerThresholdNS:     uint64(e.Config.SchedulerThreshold),
		BlockCriticalNS:          uint64(e.Config.BlockCritical),
		SchedulerCriticalNS:      uint64(e.Config.SchedulerCritical),
		DetailRate:               e.Config.DetailRate,
		Enabled:                  append([]string(nil), e.Config.Enabled...),
		Strict:                   e.Config.Strict,
		PollIntervalNS:           uint64(e.Config.Resources.PollInterval),
		SegmentIntervalNS:        uint64(e.Config.Resources.SegmentInterval),
		IngressEvents:            e.Config.Resources.IngressEvents,
		MetadataEntries:          e.Config.Resources.MetadataEntries,
		BlockTrackingEntries:     e.Config.Resources.BlockTrackingEntries,
		SchedulerTrackingEntries: e.Config.Resources.SchedulerTrackingEntries,
		RingBytes:                e.Config.Resources.RingBytes,
	}
}
