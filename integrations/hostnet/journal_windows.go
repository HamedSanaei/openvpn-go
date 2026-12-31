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
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsACLPolicy int

const (
	windowsACLPolicyPerUser windowsACLPolicy = iota
	windowsACLPolicyMachine
)

type windowsPrincipalIdentity struct {
	UserSID  *windows.SID
	Elevated bool
	IsAdmin  bool
}

var (
	windowsMachineStateRootFn       = defaultWindowsMachineStateRoot
	currentWindowsPrincipalFn       = defaultCurrentWindowsPrincipal
	getHandleSecurityInfoFn         = defaultGetHandleSecurityInfo
	applyProtectedMachineSecurityFn = defaultApplyProtectedMachineSecurity
)

func defaultGetHandleSecurityInfo(_ string, handle windows.Handle) (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.GetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
}

func defaultApplyProtectedMachineSecurity(_ string, handle windows.Handle, owner *windows.SID, dacl *windows.ACL) error {
	return applyProtectedMachineSecurity(handle, owner, dacl)
}

func defaultWindowsMachineStateRoot() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil || strings.TrimSpace(base) == "" {
		base = strings.TrimSpace(os.Getenv("ProgramData"))
	}
	if base == "" || !filepath.IsAbs(base) {
		return "", ErrJournal
	}
	return filepath.Join(filepath.Clean(base), "openvpn-go", "state"), nil
}

func isPathEqualOrInside(parent, candidate string) bool {
	p := strings.TrimRight(filepath.Clean(parent), `\/`)
	c := strings.TrimRight(filepath.Clean(candidate), `\/`)
	if strings.EqualFold(c, p) {
		return true
	}
	prefix := p + `\`
	return len(c) > len(prefix) && strings.EqualFold(c[:len(prefix)], prefix)
}

func windowsPolicyForPath(abs string) windowsACLPolicy {
	root, err := windowsMachineStateRootFn()
	if err == nil && root != "" && isPathEqualOrInside(root, abs) {
		return windowsACLPolicyMachine
	}
	return windowsACLPolicyPerUser
}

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
// protected Windows DACL without following reparse points and without modifying
// ACLs on any pre-existing directory. Directories inside the machine-wide
// ProgramData state subtree receive a machine-wide descriptor (owner
// BUILTIN\Administrators; protected DACL granting inherited Full Access only to
// SYSTEM and BUILTIN\Administrators, with no individual creator user SID).
// Per-user directories receive a private descriptor (SYSTEM, Administrators,
// and current user). Callers must still open via OpenJournal or ReserveScope.
func EnsureJournalDir(path string) error {
	abs, err := cleanWindowsJournalPath(path)
	if err != nil {
		return ErrJournal
	}
	if err := rejectWindowsReparsePoints(abs); err != nil {
		return ErrJournal
	}
	sd, err := securityDescriptorForPolicy(windowsPolicyForPath(abs))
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

func defaultCurrentWindowsPrincipal() (windowsPrincipalIdentity, error) {
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return windowsPrincipalIdentity{}, ErrJournal
	}
	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		return windowsPrincipalIdentity{}, ErrJournal
	}
	isAdmin := tu.User.Sid.Equals(sysSID) || tu.User.Sid.Equals(adminSID)
	if !isAdmin {
		// CheckTokenMembership requires NULL (Token(0)) or an impersonation token.
		if member, merr := windows.Token(0).IsMember(adminSID); merr == nil && member {
			isAdmin = true
		}
	}
	return windowsPrincipalIdentity{
		UserSID:  tu.User.Sid,
		Elevated: tok.IsElevated(),
		IsAdmin:  isAdmin,
	}, nil
}

func currentWindowsPrincipal() (windowsPrincipalIdentity, error) {
	return currentWindowsPrincipalFn()
}

// canNormalizeMachineState reports whether id is authorized to migrate a legacy
// machine-wide state directory under ProgramData: only LocalSystem or an
// elevated Administrator process is permitted.
func canNormalizeMachineState(id windowsPrincipalIdentity) bool {
	sysSID, _, err := wellKnownMachineSIDs()
	if err != nil {
		return false
	}
	if id.UserSID != nil && id.UserSID.Equals(sysSID) {
		return true
	}
	return id.Elevated && id.IsAdmin
}

func wellKnownMachineSIDs() (sysSID, adminSID *windows.SID, err error) {
	sysSID, err = windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, ErrJournal
	}
	adminSID, err = windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, nil, ErrJournal
	}
	return sysSID, adminSID, nil
}

func allowedWindowsJournalSIDs() (userSID *windows.SID, allowed []*windows.SID, err error) {
	id, err := currentWindowsPrincipal()
	if err != nil {
		return nil, nil, ErrJournal
	}
	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		return nil, nil, ErrJournal
	}
	allowed = []*windows.SID{sysSID, adminSID}
	if !id.UserSID.Equals(sysSID) && !id.UserSID.Equals(adminSID) {
		allowed = append(allowed, id.UserSID)
	}
	return id.UserSID, allowed, nil
}

// machineStateSecurityDescriptor creates the common machine-wide descriptor for
// elevated interactive processes and LocalSystem services sharing ProgramData
// state: owner BUILTIN\Administrators and a protected DACL granting inherited
// Full Access exclusively to SYSTEM and BUILTIN\Administrators.
func machineStateSecurityDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.SecurityDescriptorFromString("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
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

func securityDescriptorForPolicy(policy windowsACLPolicy) (*windows.SECURITY_DESCRIPTOR, error) {
	if policy == windowsACLPolicyMachine {
		return machineStateSecurityDescriptor()
	}
	return privateJournalSecurityDescriptor()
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

const windowsFileAllAccess windows.ACCESS_MASK = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1FF

func aceHasFullAccess(mask windows.ACCESS_MASK) bool {
	return (mask&windowsFileAllAccess) == windowsFileAllAccess || (mask&windows.GENERIC_ALL) != 0
}

// isLegacyIndividualUserSID reports whether sid is a local/domain individual
// user account SID (S-1-5-21-<domain>-<rid> with built-in Administrator RID 500
// or user RID >= 1000), excluding broad/well-known groups such as Everyone,
// Users, Authenticated Users, or Domain Users (RID 513).
func isLegacyIndividualUserSID(sid *windows.SID) bool {
	if sid == nil {
		return false
	}
	rest, ok := strings.CutPrefix(sid.String(), "S-1-5-21-")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "-")
	if len(parts) != 4 {
		return false
	}
	rid, err := strconv.ParseUint(parts[3], 10, 32)
	if err != nil {
		return false
	}
	return rid == 500 || rid >= 1000
}

func verifyWindowsSecurityDescriptor(sd *windows.SECURITY_DESCRIPTOR, policy windowsACLPolicy, id windowsPrincipalIdentity) error {
	if sd == nil {
		return ErrJournal
	}
	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		return ErrJournal
	}
	allowed := []*windows.SID{sysSID, adminSID}
	if policy == windowsACLPolicyPerUser && id.UserSID != nil && !id.UserSID.Equals(sysSID) && !id.UserSID.Equals(adminSID) {
		allowed = append(allowed, id.UserSID)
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

	var hasSysFull, hasAdminFull bool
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
			if policy == windowsACLPolicyMachine && aceHasFullAccess(ace.Mask) {
				if trustee.Equals(sysSID) {
					hasSysFull = true
				} else if trustee.Equals(adminSID) {
					hasAdminFull = true
				}
			}
		case windows.ACCESS_DENIED_ACE_TYPE:
			if policy == windowsACLPolicyMachine {
				return ErrJournal
			}
		default:
			return ErrJournal
		}
	}
	if policy == windowsACLPolicyMachine && (!hasSysFull || !hasAdminFull) {
		return ErrJournal
	}
	return nil
}

// inspectWindowsLegacySD validates a legacy machine-state security descriptor
// (either a protected directory or a regular child file inside it). It enforces
// SYSTEM and BUILTIN\Administrators Full Control, rejects all deny/unknown ACEs
// and broad/group trustees, permits at most one individual legacy user SID, and
// ensures any individual user Owner exactly matches that single creator SID.
func inspectWindowsLegacySD(sd *windows.SECURITY_DESCRIPTOR, requireProtected bool, expectedCreator *windows.SID) (creatorSID *windows.SID, alreadyStrict bool, ok bool) {
	if sd == nil {
		return nil, false, false
	}
	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		return nil, false, false
	}
	machineSIDs := []*windows.SID{sysSID, adminSID}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return nil, false, false
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		return nil, false, false
	}
	if requireProtected && ctrl&windows.SE_DACL_PROTECTED == 0 {
		return nil, false, false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return nil, false, false
	}

	var hasSysFull, hasAdminFull bool
	var extraUserSID *windows.SID
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return nil, false, false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return nil, false, false
		}
		trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if trustee.Equals(sysSID) {
			if aceHasFullAccess(ace.Mask) {
				hasSysFull = true
			}
			continue
		}
		if trustee.Equals(adminSID) {
			if aceHasFullAccess(ace.Mask) {
				hasAdminFull = true
			}
			continue
		}
		if !isLegacyIndividualUserSID(trustee) {
			return nil, false, false
		}
		if expectedCreator != nil && !trustee.Equals(expectedCreator) {
			return nil, false, false
		}
		if extraUserSID == nil {
			extraUserSID = trustee
		} else if !extraUserSID.Equals(trustee) {
			return nil, false, false
		}
	}
	if !hasSysFull || !hasAdminFull {
		return nil, false, false
	}

	if sidInList(owner, machineSIDs) {
		if extraUserSID == nil {
			return nil, true, true
		}
		return extraUserSID, false, true
	}
	if !isLegacyIndividualUserSID(owner) {
		return nil, false, false
	}
	if expectedCreator != nil {
		if !owner.Equals(expectedCreator) {
			return nil, false, false
		}
		return owner, false, true
	}
	// Directory with an individual user Owner must exactly match the single
	// legacy creator user SID present in its protected DACL.
	if extraUserSID == nil || !owner.Equals(extraUserSID) {
		return nil, false, false
	}
	return extraUserSID, false, true
}

// legacyCreatorMachineSID validates whether sd matches the exact legacy ACL
// created by earlier builds under ProgramData (protected DACL granting Full
// Control to SYSTEM, BUILTIN\Administrators, and a single legacy individual
// creator user SID, with Owner equal to SYSTEM, BUILTIN\Administrators, or
// that exact same creator user SID) and returns the validated creator SID.
func legacyCreatorMachineSID(sd *windows.SECURITY_DESCRIPTOR) (*windows.SID, bool) {
	creator, alreadyStrict, ok := inspectWindowsLegacySD(sd, true, nil)
	if !ok || alreadyStrict || creator == nil {
		return nil, false
	}
	return creator, true
}

// isAcceptableLegacyChildSD validates an existing regular state file inside a
// legacy machine-state directory prior to migrating its Owner and DACL. It
// accepts both valid legacy creator child descriptors and already-normalized
// strict machine-wide child descriptors so interrupted migrations can safely
// resume when the parent directory is still legacy.
func isAcceptableLegacyChildSD(sd *windows.SECURITY_DESCRIPTOR, expectedCreator *windows.SID) bool {
	_, _, ok := inspectWindowsLegacySD(sd, false, expectedCreator)
	return ok
}

func applyProtectedMachineSecurity(handle windows.Handle, owner *windows.SID, dacl *windows.ACL) error {
	if owner == nil || dacl == nil {
		return ErrJournal
	}
	return windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner,
		nil,
		dacl,
		nil,
	)
}

func applyProtectedMachineDACL(handle windows.Handle, dacl *windows.ACL) error {
	return windows.SetSecurityInfo(
		handle,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func normalizeLegacyMachineStateDir(abs string, id windowsPrincipalIdentity) error {
	if !canNormalizeMachineState(id) {
		return ErrJournal
	}
	if windowsPolicyForPath(abs) != windowsACLPolicyMachine {
		return ErrJournal
	}
	if err := rejectWindowsReparsePoints(abs); err != nil {
		return ErrJournal
	}
	ptr, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return ErrJournal
	}
	writeHandle, err := windows.CreateFile(
		ptr,
		windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(writeHandle)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(writeHandle, &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return ErrJournal
	}
	curSD, err := getHandleSecurityInfoFn(".", writeHandle)
	if err != nil {
		return ErrJournal
	}
	creatorSID, ok := legacyCreatorMachineSID(curSD)
	if !ok {
		return ErrJournal
	}

	targetSD, err := machineStateSecurityDescriptor()
	if err != nil {
		return err
	}
	targetOwner, _, err := targetSD.Owner()
	if err != nil || targetOwner == nil {
		return ErrJournal
	}
	targetDACL, _, err := targetSD.DACL()
	if err != nil || targetDACL == nil {
		return ErrJournal
	}
	fileSD, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return err
	}
	fileDACL, _, err := fileSD.DACL()
	if err != nil || fileDACL == nil {
		return ErrJournal
	}

	// Open and validate all pre-existing expected regular state files BEFORE
	// modifying any Owner or DACL, so unexpected files or reparse points fail
	// cleanly without partial ACL changes or data loss.
	type childTarget struct {
		name   string
		handle windows.Handle
	}
	var children []childTarget
	defer func() {
		for _, ch := range children {
			windows.CloseHandle(ch.handle)
		}
	}()
	for _, child := range []string{"lease.json", "lease.lock", "windows-managed-host.lock"} {
		childPath := filepath.Join(abs, child)
		cPtr, cerr := windows.UTF16PtrFromString(childPath)
		if cerr != nil {
			return ErrJournal
		}
		ch, cerr := windows.CreateFile(
			cPtr,
			windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if cerr != nil {
			if errors.Is(cerr, windows.ERROR_FILE_NOT_FOUND) {
				continue
			}
			return cerr
		}
		var cInfo windows.ByHandleFileInformation
		if statErr := windows.GetFileInformationByHandle(ch, &cInfo); statErr != nil ||
			cInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
			cInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			windows.CloseHandle(ch)
			return ErrJournal
		}
		childSD, sdErr := getHandleSecurityInfoFn(child, ch)
		if sdErr != nil || !isAcceptableLegacyChildSD(childSD, creatorSID) {
			windows.CloseHandle(ch)
			return ErrJournal
		}
		children = append(children, childTarget{name: child, handle: ch})
	}

	// Normalize and verify every existing child file FIRST so the parent
	// directory remains the legacy migration-completion marker until all
	// children are strictly migrated. If any child update fails, the parent
	// stays legacy and a subsequent authorized invocation resumes cleanly.
	for _, child := range children {
		if err := applyProtectedMachineSecurityFn(child.name, child.handle, targetOwner, fileDACL); err != nil {
			return fmt.Errorf("normalize %s: %w", child.name, err)
		}
		childVerifiedSD, err := getHandleSecurityInfoFn(child.name, child.handle)
		if err != nil {
			return ErrJournal
		}
		if err := verifyWindowsSecurityDescriptor(childVerifiedSD, windowsACLPolicyMachine, id); err != nil {
			return fmt.Errorf("verify %s: %w", child.name, err)
		}
	}

	// Normalize and verify the parent directory LAST so migration is marked
	// complete only after all existing child state files are strictly verified.
	if err := applyProtectedMachineSecurityFn(".", writeHandle, targetOwner, targetDACL); err != nil {
		return fmt.Errorf("normalize directory: %w", err)
	}
	verifiedSD, err := getHandleSecurityInfoFn(".", writeHandle)
	if err != nil {
		return ErrJournal
	}
	return verifyWindowsSecurityDescriptor(verifiedSD, windowsACLPolicyMachine, id)
}

func verifyWindowsJournalSecurity(abs string, handle windows.Handle, policy windowsACLPolicy) error {
	id, err := currentWindowsPrincipal()
	if err != nil {
		return ErrJournal
	}
	sd, err := getHandleSecurityInfoFn(".", handle)
	if err != nil || sd == nil {
		return ErrJournal
	}
	if err := verifyWindowsSecurityDescriptor(sd, policy, id); err == nil {
		return nil
	}
	if policy != windowsACLPolicyMachine {
		return ErrJournal
	}
	if _, ok := legacyCreatorMachineSID(sd); ok {
		if canNormalizeMachineState(id) {
			normErr := normalizeLegacyMachineStateDir(abs, id)
			if normErr == nil {
				return nil
			}
			return fmt.Errorf("%w: existing machine-wide state directory %q has a legacy creator-specific owner or ACL and automatic migration failed (%v); administrative repair is required (set owner to BUILTIN\\Administrators or SYSTEM and grant protected Full Control only to SYSTEM and BUILTIN\\Administrators)", ErrJournal, abs, normErr)
		}
		return fmt.Errorf("%w: existing machine-wide state directory %q has a legacy creator-specific owner or ACL that requires administrative repair (run elevated as Administrator or LocalSystem, or set owner to BUILTIN\\Administrators or SYSTEM and grant protected Full Control only to SYSTEM and BUILTIN\\Administrators)", ErrJournal, abs)
	}
	return fmt.Errorf("%w: machine-wide state directory %q has an invalid owner or ACL and requires administrative repair (set owner to BUILTIN\\Administrators or SYSTEM and grant protected Full Control only to SYSTEM and BUILTIN\\Administrators)", ErrJournal, abs)
}

func openVerifiedWindowsStateRoot(path string) (*os.Root, error) {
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
	if err := verifyWindowsJournalSecurity(abs, dirHandle, windowsPolicyForPath(abs)); err != nil {
		return nil, err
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
	return root, nil
}

// OpenJournal opens and exclusively locks a private hostnet journal directory
// on Windows after verifying reparse-point absence, owner and restrictive DACL.
func OpenJournal(path string) (*FileJournal, error) {
	root, err := openVerifiedWindowsStateRoot(path)
	if err != nil {
		return nil, err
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

// ScopeLock holds a process-exclusive host-level reservation for Windows
// managed networking for the full tunnel lifetime. Because Windows applies
// routes to the global active routing table without Linux-style per-table RPDB
// isolation, all managed Windows client and server interface instances share
// one exclusive host lock regardless of the requested table or priority ID.
type ScopeLock struct {
	root     *os.Root
	hostLock *os.File
}

// ReserveScope atomically acquires the shared host-level Windows managed
// networking lock inside a verified private directory. Returns ErrScopeConflict
// if another active managed client or server instance already holds the lock,
// regardless of table or priority values.
func ReserveScope(dir string, table, priority uint32) (*ScopeLock, error) {
	if table < 1000 || table > 2147483647 || (priority != 0 && !validRulePriority(priority)) {
		return nil, ErrPolicy
	}
	if err := EnsureJournalDir(dir); err != nil {
		return nil, ErrJournal
	}
	root, err := openVerifiedWindowsStateRoot(dir)
	if err != nil {
		return nil, err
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

	hostLock, err := openLock("windows-managed-host.lock")
	if err != nil {
		root.Close()
		return nil, err
	}
	return &ScopeLock{root: root, hostLock: hostLock}, nil
}

func (s *ScopeLock) Close() error {
	if s == nil {
		return nil
	}
	var errs []error
	var ol windows.Overlapped
	if s.hostLock != nil {
		_ = windows.UnlockFileEx(windows.Handle(s.hostLock.Fd()), 0, 1, 0, &ol)
		errs = append(errs, s.hostLock.Close())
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
