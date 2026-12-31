//go:build linux

package hostnet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const journalLimit = 32 << 10

// FileJournal holds a process-exclusive lock on a dedicated private directory.
// Keep it open until the controller and its tunnel lifetime have finished.
type FileJournal struct {
	root *os.Root
	lock *os.File
}

type journalRecord struct {
	Version int
	Plan    Plan
}

// EnsureJournalDir creates missing directory components of path with 0700
// permissions without following symlinks and without modifying permissions on
// any pre-existing directory. Callers must still open the directory with
// OpenJournal, which independently verifies ownership, mode and symlink safety.
func EnsureJournalDir(path string) error {
	abs, err := cleanJournalPath(path)
	if err != nil {
		return ErrJournal
	}
	if err := rejectLinuxSymlinks(abs); err != nil {
		return ErrJournal
	}
	// Walk from root and create only missing directory components with 0700.
	// Never chmod an already-existing directory.
	parts := strings.Split(strings.TrimPrefix(abs, string(os.PathSeparator)), string(os.PathSeparator))
	cur := string(os.PathSeparator)
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, lerr := os.Lstat(cur)
		if lerr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return ErrJournal
			}
			continue
		}
		if !errors.Is(lerr, os.ErrNotExist) {
			return ErrJournal
		}
		if err := os.Mkdir(cur, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return ErrJournal
		}
	}
	return nil
}

func cleanJournalPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, '\x00') {
		return "", ErrJournal
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrJournal
	}
	return filepath.Clean(abs), nil
}

func rejectLinuxSymlinks(abs string) error {
	parts := strings.Split(strings.TrimPrefix(abs, string(os.PathSeparator)), string(os.PathSeparator))
	cur := string(os.PathSeparator)
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return ErrJournal
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return ErrJournal
		}
	}
	return nil
}

func validLinuxJournalStat(uid, euid uint32, mode uint32) bool {
	return (mode&unix.S_IFMT) == unix.S_IFDIR && (mode&0o7777) == 0o700 && uid == euid
}

func OpenJournal(path string) (*FileJournal, error) {
	abs, err := cleanJournalPath(path)
	if err != nil {
		return nil, ErrJournal
	}
	if err := rejectLinuxSymlinks(abs); err != nil {
		return nil, ErrJournal
	}
	fd, err := unix.Open(abs, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrJournal
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || !validLinuxJournalStat(st.Uid, uint32(os.Geteuid()), st.Mode) {
		return nil, ErrJournal
	}

	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, ErrJournal
	}
	info, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, ErrJournal
	}
	rst, ok := info.Sys().(*syscall.Stat_t)
	if !ok || rst.Dev != st.Dev || rst.Ino != st.Ino || !validLinuxJournalStat(rst.Uid, uint32(os.Geteuid()), rst.Mode) {
		root.Close()
		return nil, ErrJournal
	}
	lock, err := root.OpenFile("lease.lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		root.Close()
		return nil, ErrJournal
	}
	if linfo, err := lock.Stat(); err != nil || !linfo.Mode().IsRegular() {
		lock.Close()
		root.Close()
		return nil, ErrJournal
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		root.Close()
		return nil, ErrJournal
	}
	return &FileJournal{root: root, lock: lock}, nil
}

func (j *FileJournal) Close() error { return errors.Join(j.lock.Close(), j.root.Close()) }

// ScopeLock holds process-exclusive atomic reservations on a dedicated routing
// table ID and optional RPDB rule priority for the full lease lifetime. The OS
// kernel automatically releases flock locks on process exit or crash.
type ScopeLock struct {
	root      *os.Root
	tableLock *os.File
	prioLock  *os.File
}

// ReserveScope atomically reserves table (and priority when nonzero) inside a
// verified private directory. Returns ErrScopeConflict if another active
// instance already holds the same table or rule priority.
func ReserveScope(dir string, table, priority uint32) (*ScopeLock, error) {
	if table < 1000 || table > 2147483647 || (priority != 0 && !validRulePriority(priority)) {
		return nil, ErrPolicy
	}
	if err := EnsureJournalDir(dir); err != nil {
		return nil, ErrJournal
	}
	abs, err := cleanJournalPath(dir)
	if err != nil {
		return nil, ErrJournal
	}
	if err := rejectLinuxSymlinks(abs); err != nil {
		return nil, ErrJournal
	}
	fd, err := unix.Open(abs, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrJournal
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || !validLinuxJournalStat(st.Uid, uint32(os.Geteuid()), st.Mode) {
		return nil, ErrJournal
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, ErrJournal
	}
	info, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, ErrJournal
	}
	rst, ok := info.Sys().(*syscall.Stat_t)
	if !ok || rst.Dev != st.Dev || rst.Ino != st.Ino || !validLinuxJournalStat(rst.Uid, uint32(os.Geteuid()), rst.Mode) {
		root.Close()
		return nil, ErrJournal
	}

	openLock := func(name string) (*os.File, error) {
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
		if err != nil {
			return nil, ErrJournal
		}
		if finfo, err := f.Stat(); err != nil || !finfo.Mode().IsRegular() {
			f.Close()
			return nil, ErrJournal
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			f.Close()
			if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
				return nil, ErrScopeConflict
			}
			return nil, ErrJournal
		}
		return f, nil
	}

	tableLock, err := openLock(fmt.Sprintf("table-%d.lock", table))
	if err != nil {
		root.Close()
		return nil, err
	}
	var prioLock *os.File
	if priority != 0 {
		prioLock, err = openLock(fmt.Sprintf("priority-%d.lock", priority))
		if err != nil {
			tableLock.Close()
			root.Close()
			return nil, err
		}
	}
	return &ScopeLock{root: root, tableLock: tableLock, prioLock: prioLock}, nil
}

func (s *ScopeLock) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	if s.prioLock != nil {
		errs = append(errs, s.prioLock.Close())
	}
	if s.tableLock != nil {
		errs = append(errs, s.tableLock.Close())
	}
	if s.root != nil {
		errs = append(errs, s.root.Close())
	}
	return errors.Join(errs...)
}

func (j *FileJournal) Load() (*Plan, error) {
	f, err := j.root.OpenFile("lease.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrJournal
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, ErrJournal
	}
	raw, err := io.ReadAll(io.LimitReader(f, journalLimit+1))
	if err != nil || len(raw) > journalLimit {
		return nil, ErrJournal
	}
	var record journalRecord
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil || record.Version != 1 || decoder.Decode(new(any)) != io.EOF {
		return nil, ErrJournal
	}
	return &record.Plan, nil
}

func (j *FileJournal) Save(plan Plan) error {
	if pending, err := j.Load(); err != nil || pending != nil {
		return ErrJournal
	}
	raw, err := json.Marshal(journalRecord{Version: 1, Plan: plan})
	if err != nil || len(raw) > journalLimit {
		return ErrJournal
	}
	if err := j.root.Remove("lease.tmp"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrJournal
	}
	f, err := j.root.OpenFile("lease.tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrJournal
	}
	_, writeErr := f.Write(raw)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrJournal
	}
	if err := j.root.Rename("lease.tmp", "lease.json"); err != nil {
		return ErrJournal
	}
	return j.syncDir()
}

func (j *FileJournal) Delete() error {
	if err := j.root.Remove("lease.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrJournal
	}
	return j.syncDir()
}

func (j *FileJournal) syncDir() error {
	dir, err := j.root.Open(".")
	if err != nil {
		return ErrJournal
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return ErrJournal
	}
	return nil
}
