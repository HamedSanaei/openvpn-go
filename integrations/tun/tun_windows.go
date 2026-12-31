//go:build windows

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/hamedsanaei/openvpn-go/tunnel"
	"golang.org/x/sys/windows"
)

// ErrAdapterBusy reports that another process or handle already owns the
// requested Wintun adapter name, or an unowned adapter with that name exists.
var ErrAdapterBusy = errors.New("Wintun adapter name is already in use")

var (
	wintunLocksMu sync.Mutex
	wintunInUse   = map[string]struct{}{}
)

type adapterLock struct {
	key    string
	handle windows.Handle
}

func acquireWintunAdapterLock(name string) (*adapterLock, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return nil, ErrAdapterBusy
	}
	wintunLocksMu.Lock()
	if _, busy := wintunInUse[key]; busy {
		wintunLocksMu.Unlock()
		return nil, fmt.Errorf("%w: %q", ErrAdapterBusy, name)
	}
	wintunInUse[key] = struct{}{}
	wintunLocksMu.Unlock()

	releaseLocal := func() {
		wintunLocksMu.Lock()
		delete(wintunInUse, key)
		wintunLocksMu.Unlock()
	}

	prefix := `Local\`
	if windows.GetCurrentProcessToken().IsElevated() {
		prefix = `Global\`
	}
	mutexName, err := windows.UTF16PtrFromString(prefix + "openvpn-go-wintun-" + key)
	if err != nil {
		releaseLocal()
		return nil, err
	}
	h, err := windows.CreateMutex(nil, false, mutexName)
	if err != nil || h == 0 {
		releaseLocal()
		return nil, fmt.Errorf("create Wintun adapter lock %q: %w", name, err)
	}
	waitRes, waitErr := windows.WaitForSingleObject(h, 0)
	switch waitRes {
	case windows.WAIT_OBJECT_0, uint32(windows.WAIT_ABANDONED):
		return &adapterLock{key: key, handle: h}, nil
	case uint32(windows.WAIT_TIMEOUT):
		_ = windows.CloseHandle(h)
		releaseLocal()
		return nil, fmt.Errorf("%w: %q", ErrAdapterBusy, name)
	default:
		_ = windows.CloseHandle(h)
		releaseLocal()
		return nil, fmt.Errorf("acquire Wintun adapter lock %q: %w", name, waitErr)
	}
}

func (l *adapterLock) Close() error {
	if l == nil {
		return nil
	}
	var errs []error
	if l.handle != 0 {
		if err := windows.ReleaseMutex(l.handle); err != nil {
			errs = append(errs, err)
		}
		if err := windows.CloseHandle(l.handle); err != nil {
			errs = append(errs, err)
		}
		l.handle = 0
	}
	if l.key != "" {
		wintunLocksMu.Lock()
		delete(wintunInUse, l.key)
		wintunLocksMu.Unlock()
		l.key = ""
	}
	return errors.Join(errs...)
}

const (
	wintunTunnelType   = "OpenVPN-Go"
	wintunRingCapacity = 0x400000 // 4 MiB bounded power-of-two ring buffer
	wintunMaxBackoff   = 10 * time.Millisecond
)

// wintunSession abstracts the Wintun ring session for deterministic testing
// without requiring Administrator privileges.
type wintunSession interface {
	ReceivePacket() ([]byte, error)
	ReleaseReceivePacket(packet []byte)
	AllocateSendPacket(size int) ([]byte, error)
	SendPacket(packet []byte)
	WaitReadable(ctx context.Context, closeCh <-chan struct{}) error
	Close() error
}

// Device is an exclusively owned, nonpersistent Layer 3 Windows Wintun adapter.
// It implements tunnel.PacketConn. Obtain one through Open and Close it after
// all borrowed operations have finished.
type Device struct {
	name    string
	luid    uint64
	mtu     int
	session wintunSession
	life    context.Context
	cancel  context.CancelFunc
	closeCh chan struct{}

	mu        sync.Mutex
	cond      *sync.Cond
	closing   bool
	ops       int
	closeOnce sync.Once
	closeErr  error
}

var _ tunnel.PacketConn = (*Device)(nil)

func newDevice(name string, luid uint64, mtu int, session wintunSession) *Device {
	life, cancel := context.WithCancel(context.Background())
	d := &Device{
		name:    name,
		luid:    luid,
		mtu:     mtu,
		session: session,
		life:    life,
		cancel:  cancel,
		closeCh: make(chan struct{}),
	}
	d.cond = sync.NewCond(&d.mu)
	return d
}

// Open verifies the pinned official wintun.dll, acquires an exclusive
// per-adapter-name lock, confirms no pre-existing unowned adapter with the
// same name exists, creates a fresh Layer 3 Wintun adapter, and starts a
// bounded ring session. On Wintun 0.14.1, WintunCloseAdapter removes any
// adapter created by WintunCreateAdapter (WintunDeleteAdapter was removed in
// Wintun 0.14). Creating a Wintun adapter requires Administrator privileges.
func Open(cfg Config) (*Device, error) {
	cfg, err := cfg.normalize()
	if err != nil {
		return nil, err
	}
	dllPath, err := ResolveWintunDLL(cfg.WintunDLL)
	if err != nil {
		return nil, err
	}
	if _, err := VerifyWintunDLL(dllPath); err != nil {
		return nil, err
	}
	lock, err := acquireWintunAdapterLock(cfg.Name)
	if err != nil {
		return nil, err
	}
	lib, err := loadVerifiedWintun(dllPath)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	session, luid, err := lib.openSession(cfg.Name, lock)
	if err != nil {
		_ = lib.close()
		_ = lock.Close()
		return nil, err
	}
	return newDevice(cfg.Name, luid, cfg.MTU, session), nil
}

// Name reports the created interface alias.
func (d *Device) Name() string { return d.name }

// LUID reports the Windows interface Locally Unique Identifier.
func (d *Device) LUID() uint64 { return d.luid }

func (d *Device) begin(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing || d.session == nil {
		return net.ErrClosed
	}
	d.ops++
	return nil
}

func (d *Device) end() {
	d.mu.Lock()
	d.ops--
	if d.closing && d.ops == 0 {
		d.cond.Broadcast()
	}
	d.mu.Unlock()
}

func (d *Device) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-d.life.Done():
		return net.ErrClosed
	default:
		return nil
	}
}

// ReadPacket reads one complete Layer 3 packet. A packet larger than dst or
// the configured MTU is consumed and discarded, returning io.ErrShortBuffer;
// the next valid packet can be read normally.
func (d *Device) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if err := d.begin(ctx); err != nil {
		return 0, err
	}
	defer d.end()
	for {
		if err := d.ready(ctx); err != nil {
			return 0, err
		}
		pkt, err := d.session.ReceivePacket()
		if err != nil {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				if waitErr := d.session.WaitReadable(ctx, d.closeCh); waitErr != nil {
					if d.ready(ctx) != nil && ctx.Err() == nil {
						return 0, net.ErrClosed
					}
					return 0, waitErr
				}
				continue
			}
			if errors.Is(err, windows.ERROR_HANDLE_EOF) {
				return 0, net.ErrClosed
			}
			return 0, err
		}
		n := len(pkt)
		if n == 0 {
			d.session.ReleaseReceivePacket(pkt)
			return 0, io.ErrNoProgress
		}
		if n > d.mtu || n > len(dst) {
			d.session.ReleaseReceivePacket(pkt)
			return 0, io.ErrShortBuffer
		}
		copy(dst, pkt)
		d.session.ReleaseReceivePacket(pkt)
		return n, nil
	}
}

// WritePacket writes one complete Layer 3 packet. Empty, malformed and
// oversized packets are rejected before any adapter I/O.
func (d *Device) WritePacket(ctx context.Context, packet []byte) error {
	if err := d.begin(ctx); err != nil {
		return err
	}
	defer d.end()
	if len(packet) == 0 {
		return tunnel.ErrInvalidPacket
	}
	if len(packet) > d.mtu {
		return tunnel.ErrMTUExceeded
	}
	if !validIPPacket(packet) {
		return tunnel.ErrInvalidPacket
	}
	backoff := time.Millisecond
	for {
		if err := d.ready(ctx); err != nil {
			return err
		}
		buf, err := d.session.AllocateSendPacket(len(packet))
		if err != nil {
			if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-d.closeCh:
					timer.Stop()
					return net.ErrClosed
				case <-timer.C:
				}
				if backoff < wintunMaxBackoff {
					backoff *= 2
				}
				continue
			}
			if errors.Is(err, windows.ERROR_HANDLE_EOF) {
				return net.ErrClosed
			}
			return err
		}
		copy(buf, packet)
		d.session.SendPacket(buf)
		return nil
	}
}

// Close stops new operations, cancels device lifetime, waits for active
// operations and closes the Wintun session, adapter and DLL handle once.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closing = true
		d.cancel()
		close(d.closeCh)
		for d.ops > 0 {
			d.cond.Wait()
		}
		sess := d.session
		d.session = nil
		d.mu.Unlock()
		if sess != nil {
			d.closeErr = sess.Close()
		}
	})
	return d.closeErr
}

// wintunDLL wraps an explicitly loaded, verified official wintun.dll (0.14.1).
// Per wintun.h 0.14.1, WintunCloseAdapter releases resources and removes any
// adapter created by WintunCreateAdapter; WintunDeleteAdapter is not exported
// in Wintun 0.14+.
type wintunDLL struct {
	handle                  windows.Handle
	createAdapter           uintptr
	openAdapter             uintptr
	closeAdapter            uintptr
	getAdapterLUID          uintptr
	startSession            uintptr
	endSession              uintptr
	getReadWaitEvent        uintptr
	receivePacket           uintptr
	releaseReceivePacket    uintptr
	allocateSendPacket      uintptr
	sendPacket              uintptr
	getRunningDriverVersion uintptr
}

func loadVerifiedWintun(absPath string) (*wintunDLL, error) {
	handle, err := windows.LoadLibraryEx(absPath, 0, windows.LOAD_WITH_ALTERED_SEARCH_PATH)
	if err != nil {
		return nil, fmt.Errorf("%w: load wintun.dll: %v", ErrDriver, err)
	}
	w := &wintunDLL{handle: handle}
	procs := []struct {
		name string
		dst  *uintptr
	}{
		{"WintunCreateAdapter", &w.createAdapter},
		{"WintunOpenAdapter", &w.openAdapter},
		{"WintunCloseAdapter", &w.closeAdapter},
		{"WintunGetAdapterLUID", &w.getAdapterLUID},
		{"WintunStartSession", &w.startSession},
		{"WintunEndSession", &w.endSession},
		{"WintunGetReadWaitEvent", &w.getReadWaitEvent},
		{"WintunReceivePacket", &w.receivePacket},
		{"WintunReleaseReceivePacket", &w.releaseReceivePacket},
		{"WintunAllocateSendPacket", &w.allocateSendPacket},
		{"WintunSendPacket", &w.sendPacket},
		{"WintunGetRunningDriverVersion", &w.getRunningDriverVersion},
	}
	for _, p := range procs {
		addr, procErr := windows.GetProcAddress(handle, p.name)
		if procErr != nil {
			_ = windows.FreeLibrary(handle)
			return nil, fmt.Errorf("%w: resolve %s: %v", ErrDriver, p.name, procErr)
		}
		*p.dst = addr
	}
	return w, nil
}

func (w *wintunDLL) close() error {
	if w.handle == 0 {
		return nil
	}
	h := w.handle
	w.handle = 0
	return windows.FreeLibrary(h)
}

func ensureFreshAdapter(name string, openFn func() uintptr, closeFn func(uintptr)) error {
	if existing := openFn(); existing != 0 {
		// Closing a handle obtained from WintunOpenAdapter releases only our
		// probe handle without touching or force-closing another owner's session.
		closeFn(existing)
		return fmt.Errorf("%w: pre-existing adapter %q is not owned by this session", ErrAdapterBusy, name)
	}
	return nil
}

func (w *wintunDLL) openSession(name string, lock *adapterLock) (*nativeWintunSession, uint64, error) {
	nameUTF16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, 0, err
	}
	typeUTF16, err := windows.UTF16PtrFromString(wintunTunnelType)
	if err != nil {
		return nil, 0, err
	}
	if err := ensureFreshAdapter(
		name,
		func() uintptr {
			h, _, _ := syscall.SyscallN(w.openAdapter, uintptr(unsafe.Pointer(nameUTF16)))
			return h
		},
		func(h uintptr) {
			_, _, _ = syscall.SyscallN(w.closeAdapter, h)
		},
	); err != nil {
		return nil, 0, err
	}
	adapter, _, callErr := syscall.SyscallN(
		w.createAdapter,
		uintptr(unsafe.Pointer(nameUTF16)),
		uintptr(unsafe.Pointer(typeUTF16)),
		0,
	)
	if adapter == 0 {
		return nil, 0, fmt.Errorf("create Wintun adapter %q: %w", name, callErr)
	}
	var luid uint64
	_, _, _ = syscall.SyscallN(w.getAdapterLUID, adapter, uintptr(unsafe.Pointer(&luid)))

	sessHandle, _, sessErr := syscall.SyscallN(w.startSession, adapter, uintptr(wintunRingCapacity))
	if sessHandle == 0 {
		_, _, _ = syscall.SyscallN(w.closeAdapter, adapter)
		return nil, 0, fmt.Errorf("start Wintun session %q: %w", name, sessErr)
	}
	readEvent, _, _ := syscall.SyscallN(w.getReadWaitEvent, sessHandle)
	closeEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_, _, _ = syscall.SyscallN(w.endSession, sessHandle)
		_, _, _ = syscall.SyscallN(w.closeAdapter, adapter)
		return nil, 0, fmt.Errorf("create Wintun close event: %w", err)
	}
	return &nativeWintunSession{
		dll:        w,
		lock:       lock,
		adapter:    adapter,
		session:    sessHandle,
		readEvent:  windows.Handle(readEvent),
		closeEvent: closeEvent,
	}, luid, nil
}

type nativeWintunSession struct {
	dll        *wintunDLL
	lock       *adapterLock
	adapter    uintptr
	session    uintptr
	readEvent  windows.Handle
	closeEvent windows.Handle
}

// nativeBytes converts a non-Go ring-buffer pointer returned by Wintun into a
// Go byte slice. The memory is owned by the Wintun driver outside the Go heap
// and stays valid until ReleaseReceivePacket or SendPacket returns.
func nativeBytes(ptr uintptr, size uint32) []byte {
	return unsafe.Slice(*(**byte)(unsafe.Pointer(&ptr)), size)
}

func (s *nativeWintunSession) ReceivePacket() ([]byte, error) {
	var size uint32
	ptr, _, err := syscall.SyscallN(s.dll.receivePacket, s.session, uintptr(unsafe.Pointer(&size)))
	if ptr == 0 {
		return nil, err
	}
	return nativeBytes(ptr, size), nil
}

func (s *nativeWintunSession) ReleaseReceivePacket(packet []byte) {
	if len(packet) == 0 {
		return
	}
	_, _, _ = syscall.SyscallN(s.dll.releaseReceivePacket, s.session, uintptr(unsafe.Pointer(&packet[0])))
}

func (s *nativeWintunSession) AllocateSendPacket(size int) ([]byte, error) {
	ptr, _, err := syscall.SyscallN(s.dll.allocateSendPacket, s.session, uintptr(uint32(size)))
	if ptr == 0 {
		return nil, err
	}
	return nativeBytes(ptr, uint32(size)), nil
}

func (s *nativeWintunSession) SendPacket(packet []byte) {
	if len(packet) == 0 {
		return
	}
	_, _, _ = syscall.SyscallN(s.dll.sendPacket, s.session, uintptr(unsafe.Pointer(&packet[0])))
}

func (s *nativeWintunSession) WaitReadable(ctx context.Context, closeCh <-chan struct{}) error {
	cancelEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(cancelEvent)

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			_ = windows.SetEvent(cancelEvent)
		case <-closeCh:
			_ = windows.SetEvent(s.closeEvent)
		case <-done:
		}
	}()
	defer func() {
		close(done)
		wg.Wait()
	}()

	handles := []windows.Handle{s.readEvent, s.closeEvent, cancelEvent}
	timeout := uint32(windows.INFINITE)
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		ms := remaining.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		if ms < int64(windows.INFINITE) {
			timeout = uint32(ms)
		}
	}
	res, err := windows.WaitForMultipleObjects(handles, false, timeout)
	switch {
	case res == windows.WAIT_OBJECT_0:
		return nil
	case res == windows.WAIT_OBJECT_0+1:
		return net.ErrClosed
	case res == windows.WAIT_OBJECT_0+2:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return context.Canceled
	case res == uint32(windows.WAIT_TIMEOUT):
		return context.DeadlineExceeded
	default:
		if err != nil {
			return err
		}
		return fmt.Errorf("WaitForMultipleObjects returned %d", res)
	}
}

func (s *nativeWintunSession) Close() error {
	_ = windows.SetEvent(s.closeEvent)
	if s.session != 0 {
		_, _, _ = syscall.SyscallN(s.dll.endSession, s.session)
		s.session = 0
	}
	if s.adapter != 0 {
		// In Wintun 0.14.1, WintunCloseAdapter releases the handle AND removes
		// the adapter created by WintunCreateAdapter.
		_, _, _ = syscall.SyscallN(s.dll.closeAdapter, s.adapter)
		s.adapter = 0
	}
	var errs []error
	if s.closeEvent != 0 {
		if err := windows.CloseHandle(s.closeEvent); err != nil {
			errs = append(errs, err)
		}
		s.closeEvent = 0
	}
	if s.dll != nil {
		if err := s.dll.close(); err != nil {
			errs = append(errs, err)
		}
		s.dll = nil
	}
	if s.lock != nil {
		if err := s.lock.Close(); err != nil {
			errs = append(errs, err)
		}
		s.lock = nil
	}
	return errors.Join(errs...)
}
