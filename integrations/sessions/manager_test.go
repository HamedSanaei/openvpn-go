package sessions

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"reflect"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type trackedDevice struct {
	tunnel.PacketConn
	count *atomic.Int32
}

func TestExplicitResourceBudgetBeyondLegacyLimit(t *testing.T) {
	const leases = 65
	limits := Limits{Sessions: leases + 1, PacketBytes: (leases + 1) * transport.DefaultPacketSize}
	if _, err := New(limits); !errors.Is(err, ErrConfig) {
		t.Fatalf("unexpected legacy constructor result: %v", err)
	}
	m, err := NewWithResources(limits, ResourceLimits{BufferBytes: 128 << 20, FileDescriptors: 2 * leases})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	pki := testkit.NewPKI(t)
	cfg := client.Config{Endpoints: []client.Endpoint{{Host: "127.0.0.1"}}, ReceiveQueueSize: 4,
		TLS: &client.TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey}}
	device := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	adapter := AdapterReservation{BufferBytes: 2048, FileDescriptors: 1}
	var first *Lease
	for index := range leases {
		lease, err := m.StartWithResources(t.Context(), strconv.Itoa(index), cfg, adapter, device)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			first = lease
		}
	}
	if _, err := m.Start(t.Context(), "overflow", cfg, device); !errors.Is(err, ErrCapacity) {
		t.Fatalf("descriptor admission: %v", err)
	}
	if u := m.Usage(); u.Sessions != leases || u.FileDescriptors != 2*leases || u.BufferBytes <= int64(u.PacketBytes) {
		t.Fatalf("reserved usage: %+v", u)
	}
	first.Stop()
	if _, err := first.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StartWithResources(t.Context(), "overflow-bytes", cfg, AdapterReservation{BufferBytes: math.MaxInt64}, device); !errors.Is(err, ErrConfig) {
		t.Fatalf("invalid estimate: %v", err)
	}
	if _, err := m.StartWithResources(t.Context(), "overflow", cfg, adapter, device); err != nil {
		t.Fatal(err)
	}
	m.Close()
	if u := m.Usage(); u != (Usage{}) {
		t.Fatalf("reservations remained after close: %+v", u)
	}
}

func (d trackedDevice) Close() error { d.count.Add(1); return d.PacketConn.Close() }

type cleanupDevice struct {
	trackedDevice
	err error
}

func (d cleanupDevice) Close() error {
	d.trackedDevice.Close()
	return d.err
}

func TestLeaseReportsDeviceCleanupIndependently(t *testing.T) {
	for _, tc := range []struct {
		name        string
		factoryFail bool
		closeErr    error
		code        client.ErrorCode
		failed      bool
	}{
		{"cancel", false, errors.New("private cleanup failure"), client.CodeCanceled, true},
		{"partial_factory", true, errors.New("private cleanup failure"), client.CodeTunnel, true},
		{"already_closed", false, net.ErrClosed, client.CodeCanceled, false},
		{"joined_cleanup", false, errors.Join(net.ErrClosed, errors.New("private cleanup failure")), client.CodeCanceled, true},
		{"success", false, nil, client.CodeCanceled, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager, err := New(Limits{Sessions: 1, PacketBytes: transport.DefaultPacketSize})
			if err != nil {
				t.Fatal(err)
			}
			defer manager.Close()
			pki := testkit.NewPKI(t)
			entered := make(chan struct{}, 1)
			cfg := client.Config{
				Endpoints: []client.Endpoint{{Host: "127.0.0.1"}},
				TLS:       &client.TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey},
				Dialer: testkit.DialerFunc(func(ctx context.Context, _, _ string) (transport.PacketConn, error) {
					entered <- struct{}{}
					<-ctx.Done()
					return nil, ctx.Err()
				}),
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			var closes atomic.Int32
			lease, err := manager.Start(ctx, "reusable", cfg, func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
				raw, _ := testkit.PacketPipe(1, 64)
				device := cleanupDevice{trackedDevice{raw, &closes}, tc.closeErr}
				if tc.factoryFail {
					return device, nil, errors.New("private factory failure")
				}
				return device, nil, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !tc.factoryFail {
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				lease.Stop()
			}
			status, err := lease.Wait(ctx)
			if err != nil || status.Code != tc.code || status.Cleanup != (CleanupStatus{DeviceFailed: tc.failed}) ||
				closes.Load() != 1 || manager.Usage() != (Usage{}) {
				t.Fatalf("unexpected completed lease: %+v, %v", status, err)
			}
			again, err := manager.Start(ctx, "reusable", cfg, func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
				return nil, nil, errors.New("test stop")
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := again.Wait(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestQuotasIsolationAndCleanup(t *testing.T) {
	m, err := New(Limits{Sessions: 3, PacketBytes: 2 * transport.DefaultPacketSize})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	pki := testkit.NewPKI(t)
	cfg := client.Config{Endpoints: []client.Endpoint{{Host: "127.0.0.1"}},
		TLS: &client.TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey}}
	entered := make(chan struct{}, 1)
	cfg.Dialer = testkit.DialerFunc(func(ctx context.Context, _ string, _ string) (transport.PacketConn, error) {
		entered <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	var closed atomic.Int32
	factory := func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		device, _ := testkit.PacketPipe(1, 256)
		return trackedDevice{device, &closed}, nil, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	running, err := m.Start(ctx, "active", cfg, factory)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if lease, ok := m.Lookup("active"); !ok || lease != running {
		t.Fatal("active lease absent")
	}
	if _, err := m.Start(ctx, "active", cfg, factory); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	secondReady := make(chan struct{})
	failNow := make(chan struct{})
	failing, err := m.Start(ctx, "failed", cfg, func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		dev, _, _ := factory(ctx)
		close(secondReady)
		select {
		case <-failNow:
		case <-ctx.Done():
		}
		return dev, nil, errors.New("private route failure")
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-secondReady:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err := m.Start(ctx, "third", cfg, factory); !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity: %v", err)
	}
	close(failNow)
	if status, err := failing.Wait(ctx); err != nil || !status.Done || status.Code != client.CodeTunnel ||
		running.Status().Done || closed.Load() != 1 {
		t.Fatalf("failed lease teardown or isolation: %+v %v", status, err)
	}
	running.Stop()
	if status, err := running.Wait(ctx); err != nil || status.Code != client.CodeCanceled || closed.Load() != 2 {
		t.Fatalf("canceled lease teardown: %+v %v", status, err)
	}
	m.Close()
	if _, err := m.Start(t.Context(), "active", cfg, factory); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed: %v", err)
	}
}

var errManagerTestStop = errors.New("manager test stop")

func managerTestConfig(t *testing.T) client.Config {
	t.Helper()
	pki := testkit.NewPKI(t)
	return client.Config{
		Endpoints:        []client.Endpoint{{Host: "127.0.0.1"}},
		ReceiveQueueSize: 4,
		TLS:              &client.TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey},
	}
}

func TestConcurrentAdmissionAtCapacity(t *testing.T) {
	const capacity, attempts = 2, 8
	m, err := New(Limits{Sessions: capacity, PacketBytes: capacity * transport.DefaultPacketSize})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg := managerTestConfig(t)
	release := make(chan struct{})
	factory := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil, errManagerTestStop
	}
	type result struct {
		lease *Lease
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, attempts)
	for index := range attempts {
		go func() {
			<-start
			lease, err := m.Start(t.Context(), fmt.Sprintf("lease-%d", index), cfg, factory)
			results <- result{lease, err}
		}()
	}
	close(start)
	var accepted []*Lease
	capacityErrors := 0
	for range attempts {
		got := <-results
		switch {
		case got.err == nil:
			accepted = append(accepted, got.lease)
		case errors.Is(got.err, ErrCapacity):
			capacityErrors++
		default:
			t.Fatalf("unexpected admission result: %v", got.err)
		}
	}
	if len(accepted) != capacity || capacityErrors != attempts-capacity {
		t.Fatalf("admissions = (%d accepted, %d capacity), want (%d, %d)",
			len(accepted), capacityErrors, capacity, attempts-capacity)
	}
	if usage := m.Usage(); usage.Sessions != capacity || usage.PacketBytes != capacity*transport.DefaultPacketSize {
		t.Fatalf("usage while capacity is reserved: %+v", usage)
	}
	close(release)
	for _, lease := range accepted {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if _, err := lease.Wait(ctx); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("reservations remained after admission cleanup: %+v", usage)
	}
}

func TestConcurrentDuplicateIdentifierReservesOnce(t *testing.T) {
	m, err := New(Limits{Sessions: 4, PacketBytes: 4 * transport.DefaultPacketSize})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg := managerTestConfig(t)
	release := make(chan struct{})
	factory := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil, errManagerTestStop
	}
	const attempts = 8
	type result struct {
		lease *Lease
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, attempts)
	for range attempts {
		go func() {
			<-start
			lease, err := m.Start(t.Context(), "shared", cfg, factory)
			results <- result{lease, err}
		}()
	}
	close(start)
	var accepted *Lease
	duplicates := 0
	for range attempts {
		got := <-results
		switch {
		case got.err == nil:
			if accepted != nil {
				t.Fatal("duplicate identifier was admitted twice")
			}
			accepted = got.lease
		case errors.Is(got.err, ErrDuplicate):
			duplicates++
		default:
			t.Fatalf("unexpected duplicate admission result: %v", got.err)
		}
	}
	if accepted == nil || duplicates != attempts-1 {
		t.Fatalf("duplicate admissions = (accepted=%t, %d duplicate), want (true, %d)",
			accepted != nil, duplicates, attempts-1)
	}
	if usage := m.Usage(); usage.Sessions != 1 || usage.PacketBytes != transport.DefaultPacketSize {
		t.Fatalf("duplicate identifier bypassed reservations: %+v", usage)
	}
	close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := accepted.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("duplicate test retained reservations: %+v", usage)
	}
}

func TestFragmentReservationAcrossEndpoints(t *testing.T) {
	const size = transport.DefaultPacketSize
	cfg := managerTestConfig(t)
	base, err := leaseUsage(cfg, size, AdapterReservation{})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Endpoints = append(cfg.Endpoints, client.Endpoint{FragmentSize: 600})
	for _, extra := range []client.Endpoint{{}, {ExpressVPNFragmentSize: 1300}} {
		cfg.Endpoints = append(cfg.Endpoints, extra)
		got, err := leaseUsage(cfg, size, AdapterReservation{})
		if err != nil || got.BufferBytes-base.BufferBytes != 32*(size+1) {
			t.Fatalf("unexpected fragment reservation %d, error %v", got.BufferBytes-base.BufferBytes, err)
		}
	}
}

func TestReservationBudgetExhaustionAndReuse(t *testing.T) {
	cfg := managerTestConfig(t)
	adapter := AdapterReservation{BufferBytes: 4096, FileDescriptors: 1}
	reserved, err := leaseUsage(cfg, transport.DefaultPacketSize, adapter)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name      string
		limits    Limits
		resources ResourceLimits
	}{
		{"packet bytes", Limits{Sessions: 2, PacketBytes: transport.DefaultPacketSize},
			ResourceLimits{BufferBytes: 2 * reserved.BufferBytes, FileDescriptors: 2 * reserved.FileDescriptors}},
		{"buffer bytes", Limits{Sessions: 2, PacketBytes: 2 * transport.DefaultPacketSize},
			ResourceLimits{BufferBytes: reserved.BufferBytes, FileDescriptors: 2 * reserved.FileDescriptors}},
		{"descriptors", Limits{Sessions: 2, PacketBytes: 2 * transport.DefaultPacketSize},
			ResourceLimits{BufferBytes: 2 * reserved.BufferBytes, FileDescriptors: reserved.FileDescriptors}},
	} {
		t.Run(test.name, func(t *testing.T) {
			m, err := NewWithResources(test.limits, test.resources)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			release := make(chan struct{})
			factory := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
				select {
				case <-release:
				case <-ctx.Done():
				}
				return nil, nil, errManagerTestStop
			}
			lease, err := m.StartWithResources(t.Context(), "first", cfg, adapter, factory)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := m.StartWithResources(t.Context(), "second", cfg, adapter, factory); !errors.Is(err, ErrCapacity) {
				t.Fatalf("second admission = %v, want capacity", err)
			}
			lease.Stop()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if status, err := lease.Wait(ctx); err != nil || status.Code != client.CodeCanceled {
				t.Fatalf("first lease cleanup = (%+v, %v)", status, err)
			}
			second, err := m.StartWithResources(ctx, "second", cfg, adapter, factory)
			if err != nil {
				t.Fatalf("admission after cleanup: %v", err)
			}
			close(release)
			if _, err := second.Wait(ctx); err != nil {
				t.Fatal(err)
			}
			if usage := m.Usage(); usage != (Usage{}) {
				t.Fatalf("reservation budget test retained usage: %+v", usage)
			}
		})
	}
}

func TestCancellationDuringInitializationReleasesReservation(t *testing.T) {
	m, err := New(Limits{Sessions: 1, PacketBytes: transport.DefaultPacketSize})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg := managerTestConfig(t)
	ctx, cancel := context.WithCancel(t.Context())
	entered := make(chan struct{})
	factory := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		close(entered)
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	lease, err := m.Start(ctx, "cancel-init", cfg, factory)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("device factory did not start")
	}
	cancel()
	waitCtx, waitCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer waitCancel()
	if status, err := lease.Wait(waitCtx); err != nil || status.Code != client.CodeCanceled {
		t.Fatalf("canceled initialization = (%+v, %v)", status, err)
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("cancellation retained reservations: %+v", usage)
	}
	closedCtx, closedCancel := context.WithCancel(t.Context())
	closedCancel()
	if _, err := m.Start(closedCtx, "already-canceled", cfg, factory); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled start = %v", err)
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("pre-canceled start retained reservations: %+v", usage)
	}
}

func TestConcurrentStopWaitAndManagerClose(t *testing.T) {
	const leases = 8
	m, err := New(Limits{Sessions: leases, PacketBytes: leases * transport.DefaultPacketSize})
	if err != nil {
		t.Fatal(err)
	}
	cfg := managerTestConfig(t)
	entered := make(chan struct{}, leases)
	factory := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		entered <- struct{}{}
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	handles := make([]*Lease, leases)
	for index := range handles {
		handles[index], err = m.Start(t.Context(), fmt.Sprintf("stop-%d", index), cfg, factory)
		if err != nil {
			t.Fatal(err)
		}
	}
	for range handles {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("device factory did not start")
		}
	}
	waitCtx, waitCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer waitCancel()
	var workers sync.WaitGroup
	results := make(chan error, len(handles)*2+2)
	for _, lease := range handles {
		workers.Go(func() {
			lease.Stop()
			lease.Stop()
			_, err := lease.Wait(waitCtx)
			results <- err
		})
		workers.Go(func() {
			lease.Stop()
			results <- nil
		})
	}
	for range 2 {
		workers.Go(func() {
			m.Close()
			results <- nil
		})
	}
	workers.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("concurrent shutdown retained reservations: %+v", usage)
	}
	for _, lease := range handles {
		status := lease.Status()
		if !status.Done || status.Code != client.CodeCanceled {
			t.Fatalf("lease status after concurrent shutdown: %+v", status)
		}
	}
}

func TestReservationReleaseExactlyOnceAcrossCycles(t *testing.T) {
	m, err := New(Limits{Sessions: 1, PacketBytes: transport.DefaultPacketSize})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	cfg := managerTestConfig(t)
	var closes atomic.Int32
	factory := func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		device, _ := testkit.PacketPipe(1, 64)
		return trackedDevice{device, &closes}, nil, errManagerTestStop
	}
	const cycles = 32
	var last *Lease
	for range cycles {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		lease, err := m.Start(ctx, "reuse", cfg, factory)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		status, err := lease.Wait(ctx)
		cancel()
		if err != nil || status.Code != client.CodeTunnel {
			t.Fatalf("cycle lease cleanup = (%+v, %v)", status, err)
		}
		if usage := m.Usage(); usage != (Usage{}) {
			t.Fatalf("cycle retained reservations: %+v", usage)
		}
		last = lease
	}
	if closes.Load() != cycles {
		t.Fatalf("device closes = %d, want %d", closes.Load(), cycles)
	}
	// A duplicate completion must not release a shared reservation twice or
	// overwrite the completed status.
	before := last.Status()
	m.finish(last, nil, client.CodeCanceled, CleanupStatus{DeviceFailed: true})
	m.finish(last, nil, client.CodeCanceled, CleanupStatus{DeviceFailed: true})
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("duplicate completion changed usage: %+v", usage)
	}
	if after := last.Status(); !reflect.DeepEqual(after, before) {
		t.Fatalf("duplicate completion changed status: before=%+v after=%+v", before, after)
	}

	release := make(chan struct{})
	active, err := m.Start(t.Context(), "reuse", cfg, func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		<-release
		return nil, nil, errManagerTestStop
	})
	if err != nil {
		t.Fatal(err)
	}
	usage := m.Usage()
	if current, ok := m.Lookup("reuse"); !ok || current != active || usage.Sessions != 1 {
		t.Fatalf("reused identifier not registered: lease=%p active=%p usage=%+v", current, active, usage)
	}
	m.finish(last, nil, client.CodeCanceled, CleanupStatus{DeviceFailed: true})
	if current, ok := m.Lookup("reuse"); !ok || current != active || m.Usage() != usage {
		t.Fatalf("stale completion changed reused lease or quota: current=%p active=%p usage=%+v", current, active, m.Usage())
	}
	if after := last.Status(); !reflect.DeepEqual(after, before) {
		t.Fatalf("stale completion changed old status: before=%+v after=%+v", before, after)
	}
	close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if status, err := active.Wait(ctx); err != nil || status.Code != client.CodeTunnel {
		t.Fatalf("reused lease cleanup = (%+v, %v)", status, err)
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("reused lease retained reservations: %+v", usage)
	}
}

// TestHighLogicalConcurrencyAdmissionAndCleanup exercises simulated high
// logical session concurrency (256 simultaneous leases without real encrypted
// network sessions) to verify admission bounds, capacity rejection, concurrent
// teardown, zero leaked reservations and lease reuse.
func TestHighLogicalConcurrencyAdmissionAndCleanup(t *testing.T) {
	const capacity = 256
	const extra = 32
	cfg := managerTestConfig(t)
	adapter := AdapterReservation{BufferBytes: 4096, FileDescriptors: 1}
	perLease, err := leaseUsage(cfg, transport.DefaultPacketSize, adapter)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewWithResources(
		Limits{Sessions: capacity, PacketBytes: capacity * transport.DefaultPacketSize},
		ResourceLimits{
			BufferBytes:     capacity * perLease.BufferBytes,
			FileDescriptors: capacity * perLease.FileDescriptors,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	entered := make(chan struct{}, capacity)
	release := make(chan struct{})
	factory := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		entered <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, nil, errManagerTestStop
	}

	type attempt struct {
		lease *Lease
		err   error
	}
	start := make(chan struct{})
	results := make(chan attempt, capacity+extra)
	for i := range capacity + extra {
		id := fmt.Sprintf("tenant-%03d", i)
		go func() {
			<-start
			lease, err := m.StartWithResources(t.Context(), id, cfg, adapter, factory)
			results <- attempt{lease, err}
		}()
	}
	close(start)

	admitted := make([]*Lease, 0, capacity)
	rejected := 0
	for range capacity + extra {
		got := <-results
		switch {
		case got.err == nil:
			admitted = append(admitted, got.lease)
		case errors.Is(got.err, ErrCapacity):
			rejected++
		default:
			t.Fatalf("unexpected admission error: %v", got.err)
		}
	}
	if len(admitted) != capacity || rejected != extra {
		t.Fatalf("admission = (admitted=%d, rejected=%d), want (%d, %d)", len(admitted), rejected, capacity, extra)
	}
	for range capacity {
		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			t.Fatal("simulated leases did not enter device factory")
		}
	}
	usage := m.Usage()
	if usage.Sessions != capacity ||
		usage.PacketBytes != capacity*transport.DefaultPacketSize ||
		usage.BufferBytes != capacity*perLease.BufferBytes ||
		usage.FileDescriptors != capacity*perLease.FileDescriptors {
		t.Fatalf("saturated usage = %+v", usage)
	}

	// Concurrently stop half the leases and release the other half.
	var wg sync.WaitGroup
	waitCtx, waitCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer waitCancel()
	for i, lease := range admitted {
		if i%2 == 0 {
			wg.Go(func() { lease.Stop() })
		}
	}
	close(release)
	wg.Wait()
	for _, lease := range admitted {
		if _, err := lease.Wait(waitCtx); err != nil {
			t.Fatalf("lease wait failed: %v", err)
		}
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("high-concurrency cleanup retained reservations: %+v", usage)
	}

	// Verify identifiers and full capacity are reusable after cleanup.
	reused, err := m.StartWithResources(waitCtx, "tenant-000", cfg, adapter, func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		return nil, nil, errManagerTestStop
	})
	if err != nil {
		t.Fatalf("re-admission after high-concurrency cleanup: %v", err)
	}
	if _, err := reused.Wait(waitCtx); err != nil {
		t.Fatal(err)
	}
	if usage := m.Usage(); usage != (Usage{}) {
		t.Fatalf("post-reuse usage = %+v", usage)
	}
}
