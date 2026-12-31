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
