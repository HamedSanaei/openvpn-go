//go:build windows

package hostnet

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func mustParseSID(t *testing.T, s string) *windows.SID {
	t.Helper()
	sid, err := windows.StringToSid(s)
	if err != nil {
		t.Fatalf("StringToSid(%q): %v", s, err)
	}
	return sid
}

func mustParseSD(t *testing.T, sddl string) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(%q): %v", sddl, err)
	}
	return sd
}

func readPathSD(t *testing.T, path string, isDir bool) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if isDir {
		flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, err := windows.CreateFile(
		ptr,
		windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		flags,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(%q): %v", path, err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		t.Fatalf("GetSecurityInfo(%q): %v", path, err)
	}
	return sd
}

func TestWindowsMachineStateCrossIdentityCompatibility(t *testing.T) {
	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		t.Fatal(err)
	}
	adminUserSID := mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1001")
	otherAdminUserSID := mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1002")
	unprivilegedUserSID := mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1009")

	elevatedAdmin := windowsPrincipalIdentity{UserSID: adminUserSID, Elevated: true, IsAdmin: true}
	otherAdmin := windowsPrincipalIdentity{UserSID: otherAdminUserSID, Elevated: true, IsAdmin: true}
	localSystem := windowsPrincipalIdentity{UserSID: sysSID, Elevated: true, IsAdmin: true}
	regularUser := windowsPrincipalIdentity{UserSID: unprivilegedUserSID, Elevated: false, IsAdmin: false}
	unelevatedAdmin := windowsPrincipalIdentity{UserSID: adminUserSID, Elevated: false, IsAdmin: true}
	elevatedNonAdmin := windowsPrincipalIdentity{UserSID: unprivilegedUserSID, Elevated: true, IsAdmin: false}

	// Verify migration authorization policy strictly permits only LocalSystem
	// and elevated Administrators.
	t.Run("migration_authorization_requires_elevated_admin_or_localsystem", func(t *testing.T) {
		if !canNormalizeMachineState(localSystem) {
			t.Fatal("LocalSystem denied migration authorization")
		}
		if !canNormalizeMachineState(elevatedAdmin) {
			t.Fatal("elevated Administrator denied migration authorization")
		}
		if canNormalizeMachineState(regularUser) {
			t.Fatal("non-elevated ordinary user granted migration authorization")
		}
		if canNormalizeMachineState(unelevatedAdmin) {
			t.Fatal("non-elevated split-token admin granted migration authorization")
		}
		if canNormalizeMachineState(elevatedNonAdmin) {
			t.Fatal("elevated non-admin granted migration authorization")
		}
	})

	// Scenario 1: Elevated interactive administrator creates machine state ->
	// verify owner & DACL contain only SYSTEM + BUILTIN\Administrators with OICI
	// inheritance and no individual creator SID -> LocalSystem validates it ->
	// administrator (and a different administrator) reopens it cleanly.
	t.Run("scenario1_elevated_admin_creates_localsystem_and_admin_open", func(t *testing.T) {
		sd, err := machineStateSecurityDescriptor()
		if err != nil {
			t.Fatalf("machineStateSecurityDescriptor: %v", err)
		}
		owner, _, err := sd.Owner()
		if err != nil || !owner.Equals(adminSID) {
			t.Fatalf("machine state owner = %v (err=%v), want BUILTIN\\Administrators (%s)", owner, err, adminSID)
		}
		ctrl, _, err := sd.Control()
		if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("machine state DACL is not protected: ctrl=%#x err=%v", ctrl, err)
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil || dacl.AceCount != 2 {
			t.Fatalf("machine state DACL ACE count = %d (err=%v), want exactly 2 (SYSTEM + Administrators)", dacl.AceCount, err)
		}
		const wantInherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
		var seenSY, seenBA bool
		for i := uint32(0); i < uint32(dacl.AceCount); i++ {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatalf("GetAce(%d): %v", i, err)
			}
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
				t.Fatalf("unexpected ACE type %d", ace.Header.AceType)
			}
			if ace.Header.AceFlags&wantInherit != wantInherit {
				t.Fatalf("ACE %d missing OICI inheritance flags: %#x", i, ace.Header.AceFlags)
			}
			if !aceHasFullAccess(ace.Mask) {
				t.Fatalf("ACE %d lacks Full Access mask: %#x", i, ace.Mask)
			}
			trustee := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			switch {
			case trustee.Equals(sysSID):
				seenSY = true
			case trustee.Equals(adminSID):
				seenBA = true
			default:
				t.Fatalf("unexpected individual or foreign trustee SID in machine state DACL: %s", trustee)
			}
		}
		if !seenSY || !seenBA {
			t.Fatalf("machine state DACL missing required principals: SY=%t BA=%t", seenSY, seenBA)
		}

		if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, localSystem); err != nil {
			t.Fatalf("LocalSystem failed to validate admin-created machine state: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, elevatedAdmin); err != nil {
			t.Fatalf("elevated Admin failed to reopen machine state: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, otherAdmin); err != nil {
			t.Fatalf("second elevated Admin failed to open machine state: %v", err)
		}
	})

	// Scenario 2: LocalSystem creates machine state (owner SYSTEM, protected SY+BA
	// DACL) -> elevated Administrator validates it -> shared LockFileEx lock
	// blocks concurrent acquisition and allows reacquisition after release.
	t.Run("scenario2_localsystem_creates_admin_opens_and_shared_lock", func(t *testing.T) {
		sysCreatedSD := mustParseSD(t, "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
		if err := verifyWindowsSecurityDescriptor(sysCreatedSD, windowsACLPolicyMachine, elevatedAdmin); err != nil {
			t.Fatalf("elevated Admin failed to validate LocalSystem-created machine state: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(sysCreatedSD, windowsACLPolicyMachine, localSystem); err != nil {
			t.Fatalf("LocalSystem failed to revalidate its own machine state: %v", err)
		}

		scopeDir := filepath.Join(t.TempDir(), "scopes")
		lockA, err := ReserveScope(scopeDir, 1050, 1050)
		if err != nil {
			t.Fatalf("first ReserveScope: %v", err)
		}
		if lockB, err := ReserveScope(scopeDir, 1051, 1051); !errors.Is(err, ErrScopeConflict) {
			if lockB != nil {
				_ = lockB.Close()
			}
			_ = lockA.Close()
			t.Fatalf("concurrent ReserveScope = %v, want ErrScopeConflict", err)
		}
		if err := lockA.Close(); err != nil {
			t.Fatalf("lockA.Close: %v", err)
		}
		lockC, err := ReserveScope(scopeDir, 1051, 1051)
		if err != nil {
			t.Fatalf("ReserveScope after release: %v", err)
		}
		_ = lockC.Close()
	})

	// Legacy owner & DACL detection matrix: accepts exact legacy creator patterns
	// (Owner = BA, Owner = SY, or Owner = exact single creator user SID in DACL)
	// and rejects every untrusted, mismatched, broad, deny, or unprotected SD.
	t.Run("legacy_creator_detection_and_negative_machine_acls", func(t *testing.T) {
		cases := []struct {
			name        string
			sddl        string
			wantCreator *windows.SID
		}{
			{
				name:        "legacy_creator_owner_matches_single_dacl_creator_sid",
				sddl:        "O:S-1-5-21-111111111-222222222-333333333-1001D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: adminUserSID,
			},
			{
				name:        "legacy_administrators_owner_with_single_creator_sid",
				sddl:        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: adminUserSID,
			},
			{
				name:        "legacy_localsystem_owner_with_single_creator_sid",
				sddl:        "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: adminUserSID,
			},
			{
				name:        "owner_different_from_dacl_creator_sid_rejected",
				sddl:        "O:S-1-5-21-111111111-222222222-333333333-1009D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: nil,
			},
			{
				name:        "untrusted_individual_owner_without_matching_creator_ace_rejected",
				sddl:        "O:S-1-5-21-111111111-222222222-333333333-1009D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
				wantCreator: nil,
			},
			{
				name:        "untrusted_group_owner_everyone_rejected",
				sddl:        "O:WDD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: nil,
			},
			{
				name:        "multiple_creator_user_sids_rejected",
				sddl:        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1002)",
				wantCreator: nil,
			},
			{
				name:        "permissive_everyone_ace_rejected",
				sddl:        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;WD)",
				wantCreator: nil,
			},
			{
				name:        "permissive_builtin_users_ace_rejected",
				sddl:        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)",
				wantCreator: nil,
			},
			{
				name:        "permissive_authenticated_users_ace_rejected",
				sddl:        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;AU)",
				wantCreator: nil,
			},
			{
				name:        "domain_users_rid_513_rejected",
				sddl:        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;S-1-5-21-111111111-222222222-333333333-513)",
				wantCreator: nil,
			},
			{
				name:        "unprotected_inherited_dacl_rejected",
				sddl:        "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: nil,
			},
			{
				name:        "missing_localsystem_ace_rejected",
				sddl:        "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: nil,
			},
			{
				name:        "missing_administrators_ace_rejected",
				sddl:        "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: nil,
			},
			{
				name:        "explicit_deny_against_localsystem_rejected",
				sddl:        "O:BAD:P(D;OICI;FA;;;SY)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
				wantCreator: nil,
			},
			{
				name:        "explicit_deny_against_other_user_rejected_on_machine_state",
				sddl:        "O:BAD:P(D;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1009)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				wantCreator: nil,
			},
			{
				name:        "unexpected_callback_ace_type_rejected",
				sddl:        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(XA;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001;(Member_of {SID(BA)}))",
				wantCreator: nil,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sd := mustParseSD(t, tc.sddl)
				if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, localSystem); !errors.Is(err, ErrJournal) {
					t.Fatalf("LocalSystem strict verify = %v, want ErrJournal", err)
				}
				if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, elevatedAdmin); !errors.Is(err, ErrJournal) {
					t.Fatalf("Admin strict verify = %v, want ErrJournal", err)
				}
				gotSID, gotOK := legacyCreatorMachineSID(sd)
				if tc.wantCreator == nil {
					if gotOK || gotSID != nil {
						t.Fatalf("legacyCreatorMachineSID = (%v, %t), want (nil, false)", gotSID, gotOK)
					}
				} else if !gotOK || gotSID == nil || !gotSID.Equals(tc.wantCreator) {
					t.Fatalf("legacyCreatorMachineSID = (%v, %t), want (%s, true)", gotSID, gotOK, tc.wantCreator)
				}
			})
		}
	})

	// Child file legacy SD validation accepts inherited/protected files matching
	// the validated creator SID and rejects unrelated owners or permissive ACEs.
	t.Run("legacy_child_file_sd_validation", func(t *testing.T) {
		goodInherited := mustParseSD(t, "O:S-1-5-21-111111111-222222222-333333333-1001D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-111111111-222222222-333333333-1001)")
		if !isAcceptableLegacyChildSD(goodInherited, adminUserSID) {
			t.Fatal("valid inherited legacy child file rejected")
		}
		goodSysOwned := mustParseSD(t, "O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-111111111-222222222-333333333-1001)")
		if !isAcceptableLegacyChildSD(goodSysOwned, adminUserSID) {
			t.Fatal("valid SYSTEM-owned legacy child file rejected")
		}
		badOtherOwner := mustParseSD(t, "O:S-1-5-21-111111111-222222222-333333333-1009D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-111111111-222222222-333333333-1001)")
		if isAcceptableLegacyChildSD(badOtherOwner, adminUserSID) {
			t.Fatal("child file with unrelated owner accepted")
		}
		badOtherACE := mustParseSD(t, "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;S-1-5-21-111111111-222222222-333333333-1009)")
		if isAcceptableLegacyChildSD(badOtherACE, adminUserSID) {
			t.Fatal("child file with different user ACE accepted")
		}
		badEveryone := mustParseSD(t, "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;WD)")
		if isAcceptableLegacyChildSD(badEveryone, adminUserSID) {
			t.Fatal("child file with Everyone ACE accepted")
		}
		badDeny := mustParseSD(t, "O:BAD:(D;;FA;;;S-1-5-21-111111111-222222222-333333333-1009)(A;;FA;;;SY)(A;;FA;;;BA)")
		if isAcceptableLegacyChildSD(badDeny, adminUserSID) {
			t.Fatal("child file with explicit deny ACE accepted")
		}
	})

	// Scenario B: Legacy directory with SYSTEM owner and legacy creator DACL ->
	// detected as valid legacy migration candidate -> after migration to machine
	// descriptor, elevated Administrator and LocalSystem both validate it cleanly.
	t.Run("scenario_b_legacy_localsystem_owner_migrates_for_admin_access", func(t *testing.T) {
		legacySysSD := mustParseSD(t, "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)")
		creator, ok := legacyCreatorMachineSID(legacySysSD)
		if !ok || creator == nil || !creator.Equals(adminUserSID) {
			t.Fatalf("legacyCreatorMachineSID(SYSTEM-owned legacy) = (%v, %t), want (%s, true)", creator, ok, adminUserSID)
		}
		if !canNormalizeMachineState(elevatedAdmin) || !canNormalizeMachineState(localSystem) {
			t.Fatal("authorized principals denied migration of SYSTEM-owned legacy state")
		}
		migratedSD, err := machineStateSecurityDescriptor()
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyWindowsSecurityDescriptor(migratedSD, windowsACLPolicyMachine, elevatedAdmin); err != nil {
			t.Fatalf("elevated Admin failed to validate migrated machine state: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(migratedSD, windowsACLPolicyMachine, otherAdmin); err != nil {
			t.Fatalf("second elevated Admin failed to validate migrated machine state: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(migratedSD, windowsACLPolicyMachine, localSystem); err != nil {
			t.Fatalf("LocalSystem failed to validate migrated machine state: %v", err)
		}
	})

	// Per-user state remains private to current user (plus SYSTEM & Administrators)
	// and rejects unrelated users and permissive groups.
	t.Run("per_user_state_remains_private", func(t *testing.T) {
		ownSD := mustParseSD(t, "O:S-1-5-21-111111111-222222222-333333333-1009D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1009)")
		if err := verifyWindowsSecurityDescriptor(ownSD, windowsACLPolicyPerUser, regularUser); err != nil {
			t.Fatalf("owner failed per-user verification: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(ownSD, windowsACLPolicyPerUser, elevatedAdmin); !errors.Is(err, ErrJournal) {
			t.Fatalf("unrelated user accepted for per-user state: %v", err)
		}
		sharedSD := mustParseSD(t, "O:S-1-5-21-111111111-222222222-333333333-1009D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1009)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1002)")
		if err := verifyWindowsSecurityDescriptor(sharedSD, windowsACLPolicyPerUser, regularUser); !errors.Is(err, ErrJournal) {
			t.Fatalf("extra unrelated user ACE accepted in per-user state: %v", err)
		}
	})
}

func TestWindowsMachineStatePathBoundaryAndLegacyNormalizationPreservesJournal(t *testing.T) {
	origRootFn := windowsMachineStateRootFn
	origPrincipalFn := currentWindowsPrincipalFn
	t.Cleanup(func() {
		windowsMachineStateRootFn = origRootFn
		currentWindowsPrincipalFn = origPrincipalFn
	})

	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	machineRoot := filepath.Join(base, "ProgramData", "openvpn-go", "state")
	windowsMachineStateRootFn = func() (string, error) { return machineRoot, nil }

	// 1. Path boundary check: only machineRoot and its strict children select
	// machine-wide policy; sibling/arbitrary directories remain per-user.
	if windowsPolicyForPath(machineRoot) != windowsACLPolicyMachine {
		t.Fatalf("machine root did not select machine policy")
	}
	if windowsPolicyForPath(filepath.Join(machineRoot, "scopes")) != windowsACLPolicyMachine {
		t.Fatalf("machine scopes dir did not select machine policy")
	}
	if windowsPolicyForPath(filepath.Join(machineRoot, "journal-ovpn0")) != windowsACLPolicyMachine {
		t.Fatalf("machine journal dir did not select machine policy")
	}
	if windowsPolicyForPath(machineRoot+"-other") != windowsACLPolicyPerUser {
		t.Fatalf("sibling prefix path falsely matched machine policy")
	}
	if windowsPolicyForPath(filepath.Join(base, "arbitrary", "journal")) != windowsACLPolicyPerUser {
		t.Fatalf("arbitrary path falsely matched machine policy")
	}

	// 2. Reparse point inside machine state root is rejected before any ACL change.
	realTarget := filepath.Join(base, "real-target")
	if err := os.MkdirAll(realTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(machineRoot, 0700); err != nil {
		t.Fatal(err)
	}
	juncPath := filepath.Join(machineRoot, "journal-junction")
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if out, err := exec.Command(cmdExe, "/c", "mklink", "/J", juncPath, realTarget).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(juncPath) })
	if got, err := OpenJournal(juncPath); err == nil || !errors.Is(err, ErrJournal) {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("OpenJournal(machine junction) = %v, want ErrJournal", err)
	}

	// 3. Create a real legacy directory using the actual previous security
	// descriptor (privateJournalSecurityDescriptor: no explicit O:, protected
	// DACL granting SYSTEM + Administrators + current creator SID) and persist
	// a real lease.json inside it.
	journalDir := filepath.Join(base, "per-user-stage", "journal-migrate")
	if err := EnsureJournalDir(journalDir); err != nil {
		t.Fatal(err)
	}
	j, err := OpenJournal(journalDir)
	if err != nil {
		t.Fatal(err)
	}
	wantPlan := Plan{
		Link:      "ovpn0",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.2/24")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
	}
	if err := j.Save(wantPlan); err != nil {
		j.Close()
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	leasePath := filepath.Join(journalDir, "lease.json")
	beforeLeaseBytes, err := os.ReadFile(leasePath)
	if err != nil {
		t.Fatal(err)
	}

	// Point machine root at journalDir's parent so OpenJournal applies the
	// machine-wide policy and migration path to this real legacy directory.
	windowsMachineStateRootFn = func() (string, error) { return filepath.Dir(journalDir), nil }

	// 3a. Non-elevated caller MUST NOT be authorized to migrate machine state,
	// regardless of whether the host runner itself is elevated; lease.json must
	// remain untouched.
	realPrincipal, err := defaultCurrentWindowsPrincipal()
	if err != nil {
		t.Fatal(err)
	}
	currentWindowsPrincipalFn = func() (windowsPrincipalIdentity, error) {
		return windowsPrincipalIdentity{UserSID: realPrincipal.UserSID, Elevated: false, IsAdmin: false}, nil
	}
	if got, err := OpenJournal(journalDir); err == nil || !errors.Is(err, ErrJournal) || !strings.Contains(err.Error(), "administrative repair") {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("non-elevated OpenJournal on legacy machine dir = %v, want actionable ErrJournal", err)
	}
	afterRefusedBytes, err := os.ReadFile(leasePath)
	if err != nil || !bytes.Equal(afterRefusedBytes, beforeLeaseBytes) {
		t.Fatalf("lease.json modified after refused non-elevated open: err=%v", err)
	}
	currentWindowsPrincipalFn = defaultCurrentWindowsPrincipal

	// 3b. Under an authorized elevated Administrator / LocalSystem context
	// (e.g. GitHub Actions windows-2025 CI), OpenJournal MUST migrate BOTH Owner
	// (even when the previous default Owner was the individual creator user SID)
	// and DACL on the directory and existing state files, preserve lease.json
	// bytes identically, and produce a descriptor valid for both LocalSystem and
	// elevated Administrators.
	if canNormalizeMachineState(realPrincipal) {
		// Ensure Scenario A explicitly exercises migrating an individual
		// creator user SID Owner (even on hosts where an elevated token's
		// default TokenOwner is BUILTIN\Administrators).
		if !realPrincipal.UserSID.Equals(sysSID) && !realPrincipal.UserSID.Equals(adminSID) {
			for _, target := range []struct {
				path  string
				isDir bool
			}{
				{path: journalDir, isDir: true},
				{path: leasePath, isDir: false},
			} {
				ptr, err := windows.UTF16PtrFromString(target.path)
				if err != nil {
					t.Fatal(err)
				}
				flags := uint32(windows.FILE_FLAG_OPEN_REPARSE_POINT)
				if target.isDir {
					flags |= windows.FILE_FLAG_BACKUP_SEMANTICS
				}
				h, err := windows.CreateFile(
					ptr,
					windows.READ_CONTROL|windows.WRITE_OWNER,
					windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
					nil,
					windows.OPEN_EXISTING,
					flags,
					0,
				)
				if err != nil {
					t.Fatalf("open %q for WRITE_OWNER: %v", target.path, err)
				}
				setErr := windows.SetSecurityInfo(
					h,
					windows.SE_FILE_OBJECT,
					windows.OWNER_SECURITY_INFORMATION,
					realPrincipal.UserSID,
					nil,
					nil,
					nil,
				)
				windows.CloseHandle(h)
				if setErr != nil {
					t.Fatalf("set legacy creator owner on %q: %v", target.path, setErr)
				}
			}
			preOwner, _, err := readPathSD(t, journalDir, true).Owner()
			if err != nil || !preOwner.Equals(realPrincipal.UserSID) {
				t.Fatalf("pre-migration owner = %v (err=%v), want creator SID %s", preOwner, err, realPrincipal.UserSID)
			}
		}

		reopened, err := OpenJournal(journalDir)
		if err != nil {
			t.Fatalf("elevated OpenJournal legacy migration failed: %v", err)
		}
		defer reopened.Close()
		gotPlan, err := reopened.Load()
		if err != nil || gotPlan == nil || gotPlan.Link != wantPlan.Link || len(gotPlan.Routes) != 1 {
			t.Fatalf("lease.json did not survive migration: got=%+v err=%v", gotPlan, err)
		}
		afterMigratedBytes, err := os.ReadFile(leasePath)
		if err != nil || !bytes.Equal(afterMigratedBytes, beforeLeaseBytes) {
			t.Fatalf("lease.json bytes changed during migration: err=%v", err)
		}

		// Verify final directory Owner is BUILTIN\Administrators (or SYSTEM),
		// DACL contains ONLY SYSTEM + Administrators, and both simulated
		// LocalSystem and elevated Administrator identities validate it.
		finalDirSD := readPathSD(t, journalDir, true)
		finalOwner, _, err := finalDirSD.Owner()
		if err != nil || (!finalOwner.Equals(adminSID) && !finalOwner.Equals(sysSID)) {
			t.Fatalf("migrated directory owner = %v (err=%v), want BUILTIN\\Administrators or SYSTEM", finalOwner, err)
		}
		finalDACL, _, err := finalDirSD.DACL()
		if err != nil || finalDACL == nil || finalDACL.AceCount != 2 {
			t.Fatalf("migrated directory ACE count = %v (err=%v), want 2 (SYSTEM + Administrators)", finalDACL, err)
		}
		simSys := windowsPrincipalIdentity{UserSID: sysSID, Elevated: true, IsAdmin: true}
		simAdmin := windowsPrincipalIdentity{UserSID: mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1002"), Elevated: true, IsAdmin: true}
		if err := verifyWindowsSecurityDescriptor(finalDirSD, windowsACLPolicyMachine, simSys); err != nil {
			t.Fatalf("LocalSystem validation failed after migration: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(finalDirSD, windowsACLPolicyMachine, simAdmin); err != nil {
			t.Fatalf("elevated Admin validation failed after migration: %v", err)
		}

		// Verify lease.json and lease.lock Owners and DACLs were also normalized strictly.
		for _, child := range []string{leasePath, filepath.Join(journalDir, "lease.lock")} {
			finalChildSD := readPathSD(t, child, false)
			if err := verifyWindowsSecurityDescriptor(finalChildSD, windowsACLPolicyMachine, simSys); err != nil {
				t.Fatalf("migrated %s failed LocalSystem strict machine validation: %v", filepath.Base(child), err)
			}
			if err := verifyWindowsSecurityDescriptor(finalChildSD, windowsACLPolicyMachine, simAdmin); err != nil {
				t.Fatalf("migrated %s failed elevated Admin strict machine validation: %v", filepath.Base(child), err)
			}
		}
	} else {
		// Non-elevated local workstation: verify real NTFS DACL replacement on
		// lease.json leaves bytes intact, then restore user DACL for TempDir cleanup.
		userSD, err := privateJournalSecurityDescriptor()
		if err != nil {
			t.Fatal(err)
		}
		userDACL, _, err := userSD.DACL()
		if err != nil {
			t.Fatal(err)
		}
		fileSD, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)")
		if err != nil {
			t.Fatal(err)
		}
		fileDACL, _, err := fileSD.DACL()
		if err != nil {
			t.Fatal(err)
		}
		lPtr, err := windows.UTF16PtrFromString(leasePath)
		if err != nil {
			t.Fatal(err)
		}
		lh, err := windows.CreateFile(
			lPtr,
			windows.READ_CONTROL|windows.WRITE_DAC,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if err != nil {
			t.Fatalf("open lease.json for WRITE_DAC: %v", err)
		}
		t.Cleanup(func() {
			if ch, err := windows.CreateFile(
				lPtr,
				windows.WRITE_DAC,
				windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
				nil,
				windows.OPEN_EXISTING,
				windows.FILE_FLAG_OPEN_REPARSE_POINT,
				0,
			); err == nil {
				_ = applyProtectedMachineDACL(ch, userDACL)
				windows.CloseHandle(ch)
			}
		})
		if err := applyProtectedMachineDACL(lh, fileDACL); err != nil {
			windows.CloseHandle(lh)
			t.Fatalf("applyProtectedMachineDACL(lease.json): %v", err)
		}
		appliedSD, err := windows.GetSecurityInfo(lh, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			windows.CloseHandle(lh)
			t.Fatal(err)
		}
		appliedDACL, _, err := appliedSD.DACL()
		if err != nil || appliedDACL == nil || appliedDACL.AceCount != 2 {
			windows.CloseHandle(lh)
			t.Fatalf("normalized lease.json ACE count = %v (err=%v), want 2", appliedDACL, err)
		}
		if err := applyProtectedMachineDACL(lh, userDACL); err != nil {
			windows.CloseHandle(lh)
			t.Fatalf("restore user DACL: %v", err)
		}
		windows.CloseHandle(lh)
		afterBytes, err := os.ReadFile(leasePath)
		if err != nil || !bytes.Equal(afterBytes, beforeLeaseBytes) {
			t.Fatalf("lease.json bytes changed after ACL normalization: err=%v", err)
		}
	}
}

func TestWindowsMachineStateLegacyMigrationResumable(t *testing.T) {
	origRootFn := windowsMachineStateRootFn
	origPrincipalFn := currentWindowsPrincipalFn
	origGetSD := getHandleSecurityInfoFn
	origApplySD := applyProtectedMachineSecurityFn
	t.Cleanup(func() {
		windowsMachineStateRootFn = origRootFn
		currentWindowsPrincipalFn = origPrincipalFn
		getHandleSecurityInfoFn = origGetSD
		applyProtectedMachineSecurityFn = origApplySD
	})

	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		t.Fatal(err)
	}
	creatorSIDStr := "S-1-5-21-111111111-222222222-333333333-1001"
	creatorSID := mustParseSID(t, creatorSIDStr)
	elevatedAdmin := windowsPrincipalIdentity{UserSID: creatorSID, Elevated: true, IsAdmin: true}
	localSystem := windowsPrincipalIdentity{UserSID: sysSID, Elevated: true, IsAdmin: true}

	legacyDirSD := func() *windows.SECURITY_DESCRIPTOR {
		return mustParseSD(t, "O:"+creatorSIDStr+"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+creatorSIDStr+")")
	}
	legacyChildSD := func() *windows.SECURITY_DESCRIPTOR {
		return mustParseSD(t, "O:"+creatorSIDStr+"D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;"+creatorSIDStr+")")
	}
	strictDirSD := func() *windows.SECURITY_DESCRIPTOR {
		return mustParseSD(t, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	}
	strictChildSD := func() *windows.SECURITY_DESCRIPTOR {
		return mustParseSD(t, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	}

	wantPlan := Plan{
		Link:      "ovpn0",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.2/24")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
	}

	type migrationFixture struct {
		journalDir  string
		leasePath   string
		leaseBytes  []byte
		sds         map[string]*windows.SECURITY_DESCRIPTOR
		applyOrder  []string
		failTarget  string
		failEnabled bool
	}

	newFixture := func(t *testing.T, createScopeLock bool) *migrationFixture {
		t.Helper()
		// Restore defaults while creating real staging files on disk.
		windowsMachineStateRootFn = origRootFn
		currentWindowsPrincipalFn = origPrincipalFn
		getHandleSecurityInfoFn = origGetSD
		applyProtectedMachineSecurityFn = origApplySD

		base := t.TempDir()
		machineRoot := filepath.Join(base, "ProgramData", "openvpn-go", "state")
		journalDir := filepath.Join(machineRoot, "journal-resumable")
		// Create journalDir with legacy per-user descriptor and write a real lease.json via FileJournal.Save.
		windowsMachineStateRootFn = func() (string, error) { return filepath.Join(base, "unrelated-root"), nil }
		if err := EnsureJournalDir(journalDir); err != nil {
			t.Fatal(err)
		}
		j, err := OpenJournal(journalDir)
		if err != nil {
			t.Fatal(err)
		}
		if err := j.Save(wantPlan); err != nil {
			j.Close()
			t.Fatal(err)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
		if createScopeLock {
			if err := os.WriteFile(filepath.Join(journalDir, "windows-managed-host.lock"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		leasePath := filepath.Join(journalDir, "lease.json")
		beforeBytes, err := os.ReadFile(leasePath)
		if err != nil {
			t.Fatal(err)
		}

		fx := &migrationFixture{
			journalDir: journalDir,
			leasePath:  leasePath,
			leaseBytes: beforeBytes,
			sds: map[string]*windows.SECURITY_DESCRIPTOR{
				".":                         legacyDirSD(),
				"lease.json":                legacyChildSD(),
				"lease.lock":                legacyChildSD(),
				"windows-managed-host.lock": legacyChildSD(),
			},
		}

		windowsMachineStateRootFn = func() (string, error) { return machineRoot, nil }
		currentWindowsPrincipalFn = func() (windowsPrincipalIdentity, error) { return elevatedAdmin, nil }
		getHandleSecurityInfoFn = func(target string, _ windows.Handle) (*windows.SECURITY_DESCRIPTOR, error) {
			sd, ok := fx.sds[target]
			if !ok {
				return nil, ErrJournal
			}
			return sd, nil
		}
		applyProtectedMachineSecurityFn = func(target string, _ windows.Handle, owner *windows.SID, dacl *windows.ACL) error {
			fx.applyOrder = append(fx.applyOrder, target)
			if owner == nil || !owner.Equals(adminSID) {
				t.Fatalf("applyProtectedMachineSecurity(%q) owner = %v, want BUILTIN\\Administrators", target, owner)
			}
			if dacl == nil || dacl.AceCount != 2 {
				t.Fatalf("applyProtectedMachineSecurity(%q) DACL = %v, want 2 ACEs", target, dacl)
			}
			if fx.failEnabled && target == fx.failTarget {
				return windows.ERROR_ACCESS_DENIED
			}
			if target == "." {
				fx.sds[target] = strictDirSD()
			} else {
				fx.sds[target] = strictChildSD()
			}
			return nil
		}
		return fx
	}

	assertAllStrict := func(t *testing.T, fx *migrationFixture, targets ...string) {
		t.Helper()
		for _, target := range targets {
			sd := fx.sds[target]
			if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, elevatedAdmin); err != nil {
				t.Fatalf("%s failed strict admin verify: %v", target, err)
			}
			if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, localSystem); err != nil {
				t.Fatalf("%s failed strict LocalSystem verify: %v", target, err)
			}
		}
		afterBytes, err := os.ReadFile(fx.leasePath)
		if err != nil || !bytes.Equal(afterBytes, fx.leaseBytes) {
			t.Fatalf("lease.json bytes changed during migration: err=%v", err)
		}
	}

	assertParentStillLegacy := func(t *testing.T, fx *migrationFixture) {
		t.Helper()
		if err := verifyWindowsSecurityDescriptor(fx.sds["."], windowsACLPolicyMachine, elevatedAdmin); !errors.Is(err, ErrJournal) {
			t.Fatalf("parent directory became strict prematurely: err=%v", err)
		}
		gotCreator, ok := legacyCreatorMachineSID(fx.sds["."])
		if !ok || !gotCreator.Equals(creatorSID) {
			t.Fatalf("parent directory no longer recognized as resumable legacy dir: (%v, %t)", gotCreator, ok)
		}
		afterBytes, err := os.ReadFile(fx.leasePath)
		if err != nil || !bytes.Equal(afterBytes, fx.leaseBytes) {
			t.Fatalf("lease.json bytes changed after failed migration: err=%v", err)
		}
	}

	// Scenario A: All operations succeed — children normalized first, parent last.
	t.Run("scenario_a_all_succeed_children_before_parent", func(t *testing.T) {
		fx := newFixture(t, true)
		j, err := OpenJournal(fx.journalDir)
		if err != nil {
			t.Fatalf("OpenJournal migration failed: %v", err)
		}
		defer j.Close()
		wantOrder := []string{"lease.json", "lease.lock", "windows-managed-host.lock", "."}
		if strings.Join(fx.applyOrder, ",") != strings.Join(wantOrder, ",") {
			t.Fatalf("migration order = %v, want %v (children before parent)", fx.applyOrder, wantOrder)
		}
		assertAllStrict(t, fx, ".", "lease.json", "lease.lock", "windows-managed-host.lock")
		gotPlan, err := j.Load()
		if err != nil || gotPlan == nil || gotPlan.Link != wantPlan.Link {
			t.Fatalf("Load after migration = (%+v, %v), want %+v", gotPlan, err, wantPlan)
		}
	})

	// Scenario B: First child update fails -> parent remains legacy -> retry completes.
	t.Run("scenario_b_first_child_fails_parent_stays_legacy_and_retry_succeeds", func(t *testing.T) {
		fx := newFixture(t, true)
		fx.failTarget = "lease.json"
		fx.failEnabled = true

		if j, err := OpenJournal(fx.journalDir); !errors.Is(err, ErrJournal) {
			if j != nil {
				_ = j.Close()
			}
			t.Fatalf("attempt 1 OpenJournal = %v, want ErrJournal", err)
		}
		if strings.Join(fx.applyOrder, ",") != "lease.json" {
			t.Fatalf("attempt 1 applyOrder = %v, want [lease.json] only", fx.applyOrder)
		}
		assertParentStillLegacy(t, fx)
		if !isAcceptableLegacyChildSD(fx.sds["lease.json"], creatorSID) {
			t.Fatal("failed first child is no longer recoverable")
		}

		// Retry without fault completes migration cleanly.
		fx.failEnabled = false
		fx.applyOrder = nil
		j, err := OpenJournal(fx.journalDir)
		if err != nil {
			t.Fatalf("retry OpenJournal failed: %v", err)
		}
		defer j.Close()
		assertAllStrict(t, fx, ".", "lease.json", "lease.lock", "windows-managed-host.lock")
	})

	// Scenario C: Later child update fails -> earlier child is strict, parent remains legacy -> retry accepts strict child and finishes.
	t.Run("scenario_c_later_child_fails_retry_accepts_strict_earlier_child", func(t *testing.T) {
		fx := newFixture(t, true)
		fx.failTarget = "lease.lock"
		fx.failEnabled = true

		if j, err := OpenJournal(fx.journalDir); !errors.Is(err, ErrJournal) {
			if j != nil {
				_ = j.Close()
			}
			t.Fatalf("attempt 1 OpenJournal = %v, want ErrJournal", err)
		}
		if strings.Join(fx.applyOrder, ",") != "lease.json,lease.lock" {
			t.Fatalf("attempt 1 applyOrder = %v, want [lease.json lease.lock]", fx.applyOrder)
		}
		// Earlier child is already strict; failed/remaining children remain legacy; parent remains legacy.
		if err := verifyWindowsSecurityDescriptor(fx.sds["lease.json"], windowsACLPolicyMachine, elevatedAdmin); err != nil {
			t.Fatalf("earlier child lease.json should already be strict: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(fx.sds["lease.lock"], windowsACLPolicyMachine, elevatedAdmin); !errors.Is(err, ErrJournal) {
			t.Fatalf("failed child lease.lock should still be legacy: %v", err)
		}
		if err := verifyWindowsSecurityDescriptor(fx.sds["windows-managed-host.lock"], windowsACLPolicyMachine, elevatedAdmin); !errors.Is(err, ErrJournal) {
			t.Fatalf("remaining child should still be legacy: %v", err)
		}
		assertParentStillLegacy(t, fx)

		// Retry accepts already-strict lease.json and finishes all remaining children + parent.
		fx.failEnabled = false
		fx.applyOrder = nil
		j, err := OpenJournal(fx.journalDir)
		if err != nil {
			t.Fatalf("retry OpenJournal failed: %v", err)
		}
		defer j.Close()
		assertAllStrict(t, fx, ".", "lease.json", "lease.lock", "windows-managed-host.lock")
	})

	// Scenario D: Parent update fails after all children became strict -> parent remains legacy -> retry accepts strict children and finishes parent.
	t.Run("scenario_d_parent_fails_after_strict_children_and_retry_completes", func(t *testing.T) {
		fx := newFixture(t, true)
		fx.failTarget = "."
		fx.failEnabled = true

		if j, err := OpenJournal(fx.journalDir); !errors.Is(err, ErrJournal) {
			if j != nil {
				_ = j.Close()
			}
			t.Fatalf("attempt 1 OpenJournal = %v, want ErrJournal", err)
		}
		// All children are strict; parent remains legacy!
		assertAllStrict(t, fx, "lease.json", "lease.lock", "windows-managed-host.lock")
		assertParentStillLegacy(t, fx)

		// Retry accepts all strict children and completes parent migration.
		fx.failEnabled = false
		fx.applyOrder = nil
		j, err := OpenJournal(fx.journalDir)
		if err != nil {
			t.Fatalf("retry OpenJournal failed: %v", err)
		}
		defer j.Close()
		assertAllStrict(t, fx, ".", "lease.json", "lease.lock", "windows-managed-host.lock")
	})

	// Scenario E: Malicious or invalid child fails closed with ZERO mutations and intact lease.json.
	t.Run("scenario_e_malicious_or_invalid_child_fails_closed_without_mutation", func(t *testing.T) {
		t.Run("reparse_point_child", func(t *testing.T) {
			fx := newFixture(t, false)
			lockPath := filepath.Join(fx.journalDir, "lease.lock")
			if err := os.Remove(lockPath); err != nil {
				t.Fatal(err)
			}
			targetDir := filepath.Join(t.TempDir(), "junc-target")
			if err := os.MkdirAll(targetDir, 0700); err != nil {
				t.Fatal(err)
			}
			cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
			if out, err := exec.Command(cmdExe, "/c", "mklink", "/J", lockPath, targetDir).CombinedOutput(); err != nil {
				t.Fatalf("mklink /J failed: %v %s", err, out)
			}
			t.Cleanup(func() { _ = os.Remove(lockPath) })

			if j, err := OpenJournal(fx.journalDir); !errors.Is(err, ErrJournal) {
				if j != nil {
					_ = j.Close()
				}
				t.Fatalf("reparse-point child OpenJournal = %v, want ErrJournal", err)
			}
			if len(fx.applyOrder) != 0 {
				t.Fatalf("mutated security descriptors despite reparse-point child: %v", fx.applyOrder)
			}
			assertParentStillLegacy(t, fx)
		})

		t.Run("directory_instead_of_regular_file", func(t *testing.T) {
			fx := newFixture(t, false)
			badDir := filepath.Join(fx.journalDir, "windows-managed-host.lock")
			if err := os.Mkdir(badDir, 0700); err != nil {
				t.Fatal(err)
			}
			if j, err := OpenJournal(fx.journalDir); !errors.Is(err, ErrJournal) {
				if j != nil {
					_ = j.Close()
				}
				t.Fatalf("directory child OpenJournal = %v, want ErrJournal", err)
			}
			if len(fx.applyOrder) != 0 {
				t.Fatalf("mutated security descriptors despite directory child: %v", fx.applyOrder)
			}
			assertParentStillLegacy(t, fx)
		})

		badChildCases := []struct {
			name string
			sddl string
		}{
			{
				name: "unexpected_owner",
				sddl: "O:S-1-5-21-111111111-222222222-333333333-1009D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + creatorSIDStr + ")",
			},
			{
				name: "everyone_ace",
				sddl: "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;WD)",
			},
			{
				name: "builtin_users_ace",
				sddl: "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)",
			},
			{
				name: "multiple_creator_sids",
				sddl: "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + creatorSIDStr + ")(A;;FA;;;S-1-5-21-111111111-222222222-333333333-1002)",
			},
			{
				name: "explicit_deny_ace",
				sddl: "O:BAD:(D;;FA;;;S-1-5-21-111111111-222222222-333333333-1009)(A;;FA;;;SY)(A;;FA;;;BA)",
			},
			{
				name: "unexpected_callback_ace",
				sddl: "O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)(XA;;FA;;;" + creatorSIDStr + ";(Member_of {SID(BA)}))",
			},
			{
				name: "empty_dacl",
				sddl: "O:BAD:P",
			},
		}
		for _, tc := range badChildCases {
			t.Run(tc.name, func(t *testing.T) {
				fx := newFixture(t, false)
				fx.sds["lease.lock"] = mustParseSD(t, tc.sddl)
				if j, err := OpenJournal(fx.journalDir); !errors.Is(err, ErrJournal) {
					if j != nil {
						_ = j.Close()
					}
					t.Fatalf("invalid child %s OpenJournal = %v, want ErrJournal", tc.name, err)
				}
				if len(fx.applyOrder) != 0 {
					t.Fatalf("mutated security descriptors despite invalid child %s: %v", tc.name, fx.applyOrder)
				}
				assertParentStillLegacy(t, fx)
			})
		}
	})

	// Scenario F: Per-user LocalAppData state policy remains unchanged and never triggers machine migration.
	t.Run("scenario_f_per_user_localappdata_policy_unchanged", func(t *testing.T) {
		windowsMachineStateRootFn = origRootFn
		currentWindowsPrincipalFn = origPrincipalFn
		getHandleSecurityInfoFn = origGetSD
		applyProtectedMachineSecurityFn = origApplySD

		base := t.TempDir()
		windowsMachineStateRootFn = func() (string, error) {
			return filepath.Join(base, "ProgramData", "openvpn-go", "state"), nil
		}
		migrated := false
		applyProtectedMachineSecurityFn = func(target string, handle windows.Handle, owner *windows.SID, dacl *windows.ACL) error {
			migrated = true
			return applyProtectedMachineSecurity(handle, owner, dacl)
		}

		userDir := filepath.Join(base, "LocalAppData", "openvpn-go", "state", "journal-user")
		if windowsPolicyForPath(userDir) != windowsACLPolicyPerUser {
			t.Fatalf("LocalAppData path did not select per-user policy")
		}
		if err := EnsureJournalDir(userDir); err != nil {
			t.Fatalf("EnsureJournalDir(per-user): %v", err)
		}
		j, err := OpenJournal(userDir)
		if err != nil {
			t.Fatalf("OpenJournal(per-user): %v", err)
		}
		if err := j.Save(wantPlan); err != nil {
			j.Close()
			t.Fatalf("Save(per-user): %v", err)
		}
		if err := j.Close(); err != nil {
			t.Fatal(err)
		}
		if migrated {
			t.Fatal("per-user state unexpectedly triggered machine-wide migration")
		}
		// Unrelated user must still be rejected for per-user directory SD.
		realUser, err := defaultCurrentWindowsPrincipal()
		if err != nil {
			t.Fatal(err)
		}
		userSD := readPathSD(t, userDir, true)
		if err := verifyWindowsSecurityDescriptor(userSD, windowsACLPolicyPerUser, realUser); err != nil {
			t.Fatalf("current user rejected on own per-user dir: %v", err)
		}
		otherUser := windowsPrincipalIdentity{UserSID: mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1099"), Elevated: false, IsAdmin: false}
		if !realUser.UserSID.Equals(sysSID) && !realUser.UserSID.Equals(adminSID) {
			if err := verifyWindowsSecurityDescriptor(userSD, windowsACLPolicyPerUser, otherUser); !errors.Is(err, ErrJournal) {
				t.Fatalf("unrelated user accepted on per-user dir: %v", err)
			}
		}
	})

	// Real-NTFS elevated resumability check (executes on GitHub Actions windows-2025 CI):
	// wraps real SetSecurityInfo to inject transient failures in Scenarios B, C, and D
	// against actual NTFS security descriptors on disk.
	t.Run("real_ntfs_elevated_resumable_scenarios_b_c_d", func(t *testing.T) {
		windowsMachineStateRootFn = origRootFn
		currentWindowsPrincipalFn = origPrincipalFn
		getHandleSecurityInfoFn = origGetSD
		applyProtectedMachineSecurityFn = origApplySD

		realPrincipal, err := defaultCurrentWindowsPrincipal()
		if err != nil {
			t.Fatal(err)
		}
		if !canNormalizeMachineState(realPrincipal) || realPrincipal.UserSID.Equals(sysSID) || realPrincipal.UserSID.Equals(adminSID) {
			t.Skip("requires elevated individual Windows Administrator account for real NTFS legacy-creator SetSecurityInfo test")
		}

		for _, failOn := range []string{"lease.json", "lease.lock", "."} {
			t.Run("fail_then_resume_"+failOn, func(t *testing.T) {
				base := t.TempDir()
				journalDir := filepath.Join(base, "ProgramData", "openvpn-go", "state", "journal-real")
				windowsMachineStateRootFn = func() (string, error) { return filepath.Join(base, "unrelated"), nil }
				applyProtectedMachineSecurityFn = origApplySD
				if err := EnsureJournalDir(journalDir); err != nil {
					t.Fatal(err)
				}
				j, err := OpenJournal(journalDir)
				if err != nil {
					t.Fatal(err)
				}
				if err := j.Save(wantPlan); err != nil {
					j.Close()
					t.Fatal(err)
				}
				if err := j.Close(); err != nil {
					t.Fatal(err)
				}
				leasePath := filepath.Join(journalDir, "lease.json")
				beforeBytes, err := os.ReadFile(leasePath)
				if err != nil {
					t.Fatal(err)
				}

				windowsMachineStateRootFn = func() (string, error) { return filepath.Dir(journalDir), nil }
				injected := false
				applyProtectedMachineSecurityFn = func(target string, handle windows.Handle, owner *windows.SID, dacl *windows.ACL) error {
					if !injected && target == failOn {
						injected = true
						return windows.ERROR_ACCESS_DENIED
					}
					return applyProtectedMachineSecurity(handle, owner, dacl)
				}

				// Attempt 1 fails -> real NTFS parent directory MUST remain legacy!
				if got, err := OpenJournal(journalDir); !errors.Is(err, ErrJournal) {
					if got != nil {
						_ = got.Close()
					}
					t.Fatalf("attempt 1 (failOn=%s) = %v, want ErrJournal", failOn, err)
				}
				if !injected {
					t.Fatalf("fault for %s was never triggered", failOn)
				}
				midDirSD := readPathSD(t, journalDir, true)
				if err := verifyWindowsSecurityDescriptor(midDirSD, windowsACLPolicyMachine, realPrincipal); !errors.Is(err, ErrJournal) {
					t.Fatalf("real NTFS parent became strict after %s failure: %v", failOn, err)
				}
				if failOn == "lease.lock" || failOn == "." {
					midLeaseSD := readPathSD(t, leasePath, false)
					if err := verifyWindowsSecurityDescriptor(midLeaseSD, windowsACLPolicyMachine, localSystem); err != nil {
						t.Fatalf("real NTFS lease.json should already be strict before retry (failOn=%s): %v", failOn, err)
					}
				}
				if failOn == "." {
					midLockSD := readPathSD(t, filepath.Join(journalDir, "lease.lock"), false)
					if err := verifyWindowsSecurityDescriptor(midLockSD, windowsACLPolicyMachine, localSystem); err != nil {
						t.Fatalf("real NTFS lease.lock should already be strict before retry (failOn=%s): %v", failOn, err)
					}
				}

				// Attempt 2 resumes and finishes cleanly on real NTFS!
				reopened, err := OpenJournal(journalDir)
				if err != nil {
					t.Fatalf("retry OpenJournal (after %s failure) failed: %v", failOn, err)
				}
				defer reopened.Close()
				afterBytes, err := os.ReadFile(leasePath)
				if err != nil || !bytes.Equal(afterBytes, beforeBytes) {
					t.Fatalf("lease.json bytes changed across real NTFS retry: err=%v", err)
				}
				for _, check := range []struct {
					path  string
					isDir bool
				}{
					{journalDir, true},
					{leasePath, false},
					{filepath.Join(journalDir, "lease.lock"), false},
				} {
					sd := readPathSD(t, check.path, check.isDir)
					if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, localSystem); err != nil {
						t.Fatalf("final real NTFS %s failed LocalSystem verify: %v", check.path, err)
					}
					if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, elevatedAdmin); err != nil {
						t.Fatalf("final real NTFS %s failed admin verify: %v", check.path, err)
					}
				}
			})
		}
	})
}
