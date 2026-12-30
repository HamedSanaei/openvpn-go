//go:build windows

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
	"unsafe"

	"golang.org/x/sys/windows"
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

// EnsureJournalDir creates missing directory components of path with a
// protected, private Windows DACL (SYSTEM, Administrators, and current user)
// without following reparse points and without modifying ACLs on any
// pre-existing directory. Callers must still open via OpenJournal.
func EnsureJournalDir(path string) error {
	abs, err := cleanWindowsJournalPath(path)
	if err != nil {
		return ErrJournal
	}
	if err := rejectWindowsReparsePoints(abs); err != nil {
		return ErrJournal
	}
	sd, err := privateJournalSecurityDescriptor()
	if err != nil {
		return ErrJournal
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	vol := filepath.VolumeName(abs)
	rel := strings.TrimPrefix(abs, vol)
	rel = strings.TrimLeft(rel, `\/`)
	cur := vol + `\`
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		ptr, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return ErrJournal
		}
		attrs, attrErr := windows.GetFileAttributes(ptr)
		if attrErr == nil {
			if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
				return ErrJournal
			}
			continue
		}
		if !errors.Is(attrErr, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(attrErr, windows.ERROR_PATH_NOT_FOUND) {
			return ErrJournal
		}
		if err := windows.CreateDirectory(ptr, &sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return ErrJournal
		}
	}
	return nil
}

func cleanWindowsJournalPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, '\x00') {
		return "", ErrJournal
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrJournal
	}
	abs = filepath.Clean(abs)
	if filepath.VolumeName(abs) == "" {
		return "", ErrJournal
	}
	return abs, nil
}

func rejectWindowsReparsePoints(abs string) error {
	vol := filepath.VolumeName(abs)
	rel := strings.TrimPrefix(abs, vol)
	rel = strings.TrimLeft(rel, `\/`)
	cur := vol + `\`
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		ptr, err := windows.UTF16PtrFromString(cur)
		if err != nil {
			return ErrJournal
		}
		attrs, err := windows.GetFileAttributes(ptr)
		if err != nil {
			if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return nil
			}
			return ErrJournal
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return ErrJournal
		}
	}
	return nil
}

func allowedWindowsJournalSIDs() (userSID *windows.SID, allowed []*windows.SID, err error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return nil, nil, ErrJournal
	}
	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, ErrJournal
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, nil, ErrJournal
	}
	allowed = []*windows.SID{sysSID, adminSID}
	if !tu.User.Sid.Equals(sysSID) && !tu.User.Sid.Equals(adminSID) {
		allowed = append(allowed, tu.User.Sid)
	}
	return tu.User.Sid, allowed, nil
}

func privateJournalSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	userSID, allowed, err := allowedWindowsJournalSIDs()
	if err != nil {
		return nil, err
	}
	// Protected DACL (D:P) disabling inheritance; grants Full Access only to
	// SYSTEM, BUILTIN\Administrators, and (when distinct) the current user.
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if len(allowed) == 3 {
		sddl += "(A;OICI;FA;;;" + userSID.String() + ")"
	}
	return windows.SecurityDescriptorFromString(sddl)
}

func sidInList(sid *windows.SID, allowed []*windows.SID) bool {
	if sid == nil {
		return false
	}
	for _, candidate := range allowed {
		if sid.Equals(candidate) {
			return true
		}
	}
	return false
}

func verifyWindowsJournalSecurity(handle windows.Handle) error {
	_, allowed, err := allowedWindowsJournalSIDs()
	if err != nil {
		return ErrJournal
	}
	sd, err := windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return ErrJournal
	}
	owner, _, err := sd.Owner()
	if err != nil || !sidInList(owner, allowed) {
		return ErrJournal
	}
	ctrl, _, err := sd.Control()
	if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
		return ErrJournal
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return ErrJournal
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return ErrJournal
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !sidInList(trustee, allowed) {
				return ErrJournal
			}
		case windows.ACCESS_DENIED_ACE_TYPE:
			// Explicit deny ACEs narrow access rather than expanding it.
		default:
			return ErrJournal
		}
	}
	return nil
}

// OpenJournal opens and exclusively locks a private hostnet journal directory
// on Windows after verifying reparse-point absence, owner and restrictive DACL.
func OpenJournal(path string) (*FileJournal, error) {
	abs, err := cleanWindowsJournalPath(path)
	if err != nil {
		return nil, ErrJournal
	}
	if err := rejectWindowsReparsePoints(abs); err != nil {
		return nil, ErrJournal
	}
	ptr, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return nil, ErrJournal
	}
	dirHandle, err := windows.CreateFile(
		ptr,
		windows.READ_CONTROL|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, ErrJournal
	}
	defer windows.CloseHandle(dirHandle)

	var dirInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dirHandle, &dirInfo); err != nil ||
		dirInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		dirInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, ErrJournal
	}
	if err := verifyWindowsJournalSecurity(dirHandle); err != nil {
		return nil, ErrJournal
	}

	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, ErrJournal
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() {
		root.Close()
		return nil, ErrJournal
	}
	lock, err := root.OpenFile("lease.lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		root.Close()
		return nil, ErrJournal
	}
	var lockInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(lock.Fd()), &lockInfo); err != nil ||
		lockInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		lockInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		lock.Close()
		root.Close()
		return nil, ErrJournal
	}
	var ol windows.Overlapped
	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
	if err := windows.LockFileEx(windows.Handle(lock.Fd()), flags, 0, 1, 0, &ol); err != nil {
		lock.Close()
		root.Close()
		return nil, ErrJournal
	}
	return &FileJournal{root: root, lock: lock}, nil
}

func (j *FileJournal) Close() error {
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(j.lock.Fd()), 0, 1, 0, &ol)
	return errors.Join(j.lock.Close(), j.root.Close())
}

// ScopeLock holds process-exclusive atomic reservations on a dedicated hostnet
// scope ID and optional priority for the full lease lifetime.
type ScopeLock struct {
	root      *os.Root
	tableLock *os.File
	prioLock  *os.File
}

// ReserveScope atomically reserves table (and priority when nonzero) inside a
// verified private directory on Windows. Returns ErrScopeConflict if another
// active instance already holds the same table or rule priority.
func ReserveScope(dir string, table, priority uint32) (*ScopeLock, error) {
	if table < 1000 || table > 2147483647 || (priority != 0 && !validRulePriority(priority)) {
		return nil, ErrPolicy
	}
	if err := EnsureJournalDir(dir); err != nil {
		return nil, ErrJournal
	}
	abs, err := cleanWindowsJournalPath(dir)
	if err != nil {
		return nil, ErrJournal
	}
	if err := rejectWindowsReparsePoints(abs); err != nil {
		return nil, ErrJournal
	}
	ptr, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return nil, ErrJournal
	}
	dirHandle, err := windows.CreateFile(
		ptr,
		windows.READ_CONTROL|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, ErrJournal
	}
	defer windows.CloseHandle(dirHandle)

	var dirInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dirHandle, &dirInfo); err != nil ||
		dirInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		dirInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return nil, ErrJournal
	}
	if err := verifyWindowsJournalSecurity(dirHandle); err != nil {
		return nil, ErrJournal
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, ErrJournal
	}

	openLock := func(name string) (*os.File, error) {
		f, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE, 0600)
		if err != nil {
			return nil, ErrJournal
		}
		var fi windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi); err != nil ||
			fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			f.Close()
			return nil, ErrJournal
		}
		var ol windows.Overlapped
		flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK | windows.LOCKFILE_FAIL_IMMEDIATELY)
		if err := windows.LockFileEx(windows.Handle(f.Fd()), flags, 0, 1, 0, &ol); err != nil {
			f.Close()
			if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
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
			var ol windows.Overlapped
			_ = windows.UnlockFileEx(windows.Handle(tableLock.Fd()), 0, 1, 0, &ol)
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
	var ol windows.Overlapped
	if s.prioLock != nil {
		_ = windows.UnlockFileEx(windows.Handle(s.prioLock.Fd()), 0, 1, 0, &ol)
		errs = append(errs, s.prioLock.Close())
	}
	if s.tableLock != nil {
		_ = windows.UnlockFileEx(windows.Handle(s.tableLock.Fd()), 0, 1, 0, &ol)
		errs = append(errs, s.tableLock.Close())
	}
	if s.root != nil {
		errs = append(errs, s.root.Close())
	}
	return errors.Join(errs...)
}

func (j *FileJournal) Load() (*Plan, error) {
	f, err := j.root.Open("lease.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrJournal
	}
	defer f.Close()
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &fi); err != nil ||
		fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return nil, ErrJournal
	}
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
	return nil
}

func (j *FileJournal) Delete() error {
	if err := j.root.Remove("lease.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return ErrJournal
	}
	return nil
}
