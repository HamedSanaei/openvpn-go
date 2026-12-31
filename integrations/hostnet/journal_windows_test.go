//go:build windows

package hostnet

import (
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

func TestWindowsMachineStateCrossIdentityCompatibility(t *testing.T) {
	sysSID, adminSID, err := wellKnownMachineSIDs()
	if err != nil {
		t.Fatal(err)
	}
	adminUserSID := mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1001")
	otherAdminUserSID := mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1002")
	unprivilegedUserSID := mustParseSID(t, "S-1-5-21-111111111-222222222-333333333-1009")

	elevatedAdmin := windowsPrincipalIdentity{UserSID: adminUserSID, Elevated: true}
	otherAdmin := windowsPrincipalIdentity{UserSID: otherAdminUserSID, Elevated: true}
	localSystem := windowsPrincipalIdentity{UserSID: sysSID, Elevated: true}
	regularUser := windowsPrincipalIdentity{UserSID: unprivilegedUserSID, Elevated: false}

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

		// LocalSystem validates directory created by elevated Administrator.
		if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, localSystem); err != nil {
			t.Fatalf("LocalSystem failed to validate admin-created machine state: %v", err)
		}
		// Original and second elevated Administrators both validate it cleanly.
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

		// Shared LockFileEx reservation rejects concurrent acquisitions regardless
		// of table ID and permits reacquisition after release.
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

	// Negative security validation on machine-wide state descriptors.
	t.Run("rejects_untrusted_user_owner_permissive_and_malformed_machine_acls", func(t *testing.T) {
		cases := []struct {
			name             string
			sddl             string
			expectLegacyNorm bool
		}{
			{
				name:             "legacy_single_creator_user_ace_rejected_by_strict_verify_and_flagged_for_normalization",
				sddl:             "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)",
				expectLegacyNorm: true,
			},
			{
				name:             "two_extra_user_aces_not_auto_normalized",
				sddl:             "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1001)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1002)",
				expectLegacyNorm: false,
			},
			{
				name:             "untrusted_individual_owner_rejected_and_not_normalized",
				sddl:             "O:S-1-5-21-111111111-222222222-333333333-1009D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
				expectLegacyNorm: false,
			},
			{
				name:             "permissive_everyone_ace_rejected_and_not_normalized",
				sddl:             "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;WD)",
				expectLegacyNorm: false,
			},
			{
				name:             "permissive_builtin_users_ace_rejected_and_not_normalized",
				sddl:             "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)",
				expectLegacyNorm: false,
			},
			{
				name:             "domain_users_rid_513_rejected_and_not_normalized",
				sddl:             "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;S-1-5-21-111111111-222222222-333333333-513)",
				expectLegacyNorm: false,
			},
			{
				name:             "unprotected_inherited_dacl_rejected_and_not_normalized",
				sddl:             "O:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
				expectLegacyNorm: false,
			},
			{
				name:             "missing_localsystem_ace_rejected",
				sddl:             "O:BAD:P(A;OICI;FA;;;BA)",
				expectLegacyNorm: false,
			},
			{
				name:             "missing_administrators_ace_rejected",
				sddl:             "O:SYD:P(A;OICI;FA;;;SY)",
				expectLegacyNorm: false,
			},
			{
				name:             "explicit_deny_against_localsystem_rejected",
				sddl:             "O:BAD:P(D;OICI;FA;;;SY)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
				expectLegacyNorm: false,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sd := mustParseSD(t, tc.sddl)
				if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, localSystem); !errors.Is(err, ErrJournal) {
					t.Fatalf("LocalSystem verify = %v, want ErrJournal", err)
				}
				if err := verifyWindowsSecurityDescriptor(sd, windowsACLPolicyMachine, elevatedAdmin); !errors.Is(err, ErrJournal) {
					t.Fatalf("Admin verify = %v, want ErrJournal", err)
				}
				if got := isLegacyCreatorMachineSD(sd); got != tc.expectLegacyNorm {
					t.Fatalf("isLegacyCreatorMachineSD = %t, want %t", got, tc.expectLegacyNorm)
				}
			})
		}
	})

	// Per-user state remains private to current user (plus SYSTEM & Administrators)
	// and rejects unrelated users and permissive groups.
	t.Run("per_user_state_remains_private", func(t *testing.T) {
		ownSD := mustParseSD(t, "O:S-1-5-21-111111111-222222222-333333333-1009D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1009)")
		if err := verifyWindowsSecurityDescriptor(ownSD, windowsACLPolicyPerUser, regularUser); err != nil {
			t.Fatalf("owner failed per-user verification: %v", err)
		}
		// Different unprivileged user MUST be rejected.
		if err := verifyWindowsSecurityDescriptor(ownSD, windowsACLPolicyPerUser, elevatedAdmin); !errors.Is(err, ErrJournal) {
			t.Fatalf("unrelated user accepted for per-user state: %v", err)
		}
		// Extra unrelated user ACE MUST be rejected.
		sharedSD := mustParseSD(t, "O:S-1-5-21-111111111-222222222-333333333-1009D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1009)(A;OICI;FA;;;S-1-5-21-111111111-222222222-333333333-1002)")
		if err := verifyWindowsSecurityDescriptor(sharedSD, windowsACLPolicyPerUser, regularUser); !errors.Is(err, ErrJournal) {
			t.Fatalf("extra unrelated user ACE accepted in per-user state: %v", err)
		}
	})
}

func TestWindowsMachineStatePathBoundaryAndLegacyNormalizationPreservesJournal(t *testing.T) {
	origRootFn := windowsMachineStateRootFn
	t.Cleanup(func() { windowsMachineStateRootFn = origRootFn })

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

	// 3. Create a real journal with a persisted lease.json and test both:
	//    (a) untrusted/non-machine owner under machine root returns actionable
	//        administrative-repair error WITHOUT deleting lease.json, and
	//    (b) applying protected machine DACL preserves lease.json contents intact.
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

	// Point machine root at journalDir's parent to test machine-policy opening on
	// this directory containing a real lease.json.
	windowsMachineStateRootFn = func() (string, error) { return filepath.Dir(journalDir), nil }

	if windows.GetCurrentProcessToken().IsElevated() {
		// Elevated host (e.g. GitHub Actions windows-latest): directory was created
		// with the legacy per-user DACL (SY + BA + creator user SID) and owner
		// BUILTIN\Administrators; OpenJournal MUST normalize its ACL to SY+BA only
		// and preserve lease.json intact!
		reopened, err := OpenJournal(journalDir)
		if err != nil {
			t.Fatalf("elevated OpenJournal normalization failed: %v", err)
		}
		defer reopened.Close()
		gotPlan, err := reopened.Load()
		if err != nil || gotPlan == nil || gotPlan.Link != wantPlan.Link || len(gotPlan.Routes) != 1 {
			t.Fatalf("lease.json did not survive normalization: got=%+v err=%v", gotPlan, err)
		}
	} else {
		// Non-elevated host: directory owner is the unprivileged user SID (not
		// SYSTEM/Administrators), so OpenJournal MUST refuse without normalizing
		// or deleting lease.json, returning an actionable repair diagnostic.
		if got, err := OpenJournal(journalDir); err == nil || !errors.Is(err, ErrJournal) || !strings.Contains(err.Error(), "administrative repair") {
			if got != nil {
				_ = got.Close()
			}
			t.Fatalf("non-elevated OpenJournal on machine root = %v, want actionable ErrJournal", err)
		}
		// Verify lease.json survived untouched by switching back to per-user policy.
		windowsMachineStateRootFn = func() (string, error) { return machineRoot, nil }
		reopened, err := OpenJournal(journalDir)
		if err != nil {
			t.Fatalf("per-user reopen after refused machine check: %v", err)
		}
		gotPlan, err := reopened.Load()
		_ = reopened.Close()
		if err != nil || gotPlan == nil || gotPlan.Link != wantPlan.Link || len(gotPlan.Routes) != 1 {
			t.Fatalf("lease.json was damaged after refused machine open: got=%+v err=%v", gotPlan, err)
		}

		// Also verify real NTFS DACL replacement via applyProtectedMachineDACL
		// leaves lease.json bytes intact, then restore user DACL for TempDir cleanup.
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
		leasePath := filepath.Join(journalDir, "lease.json")
		beforeBytes, err := os.ReadFile(leasePath)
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
			// Restore current user access so t.TempDir() cleanup can remove lease.json.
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
		// Verify applied DACL on lease.json has only SYSTEM + Administrators.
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
		// Restore user read access and verify lease.json bytes are byte-for-byte identical.
		if err := applyProtectedMachineDACL(lh, userDACL); err != nil {
			windows.CloseHandle(lh)
			t.Fatalf("restore user DACL: %v", err)
		}
		windows.CloseHandle(lh)
		afterBytes, err := os.ReadFile(leasePath)
		if err != nil || string(afterBytes) != string(beforeBytes) {
			t.Fatalf("lease.json bytes changed after ACL normalization: err=%v", err)
		}
	}
}
