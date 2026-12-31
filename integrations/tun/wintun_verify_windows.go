//go:build windows

package tun

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const maxWintunDLLBytes = 4 << 20

// WintunVerification records the pre-load verification result for wintun.dll.
type WintunVerification struct {
	Path           string
	Version        string
	Arch           string
	SHA256         string
	SignatureValid bool
}

// ResolveWintunDLL locates an official wintun.dll using either an explicit
// absolute path or fixed installation directories. It never searches the
// current working directory or PATH.
func ResolveWintunDLL(explicit string) (string, error) {
	if explicit != "" {
		return validateWintunPath(explicit)
	}
	for _, candidate := range defaultWintunSearchPaths() {
		if path, err := validateWintunPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("%w: wintun.dll not found in fixed installation paths", ErrDriver)
}

func defaultWintunSearchPaths() []string {
	var paths []string
	if exe, err := os.Executable(); err == nil && filepath.IsAbs(exe) {
		dir := filepath.Dir(exe)
		paths = append(paths,
			filepath.Join(dir, "wintun.dll"),
			filepath.Join(dir, "drivers", "wintun.dll"),
		)
	}
	if pd := os.Getenv("ProgramData"); pd != "" && filepath.IsAbs(pd) && !strings.HasPrefix(pd, `\\`) {
		paths = append(paths, filepath.Join(pd, "openvpn-go", "drivers", "wintun.dll"))
	}
	if local := os.Getenv("LOCALAPPDATA"); local != "" && filepath.IsAbs(local) && !strings.HasPrefix(local, `\\`) {
		paths = append(paths, filepath.Join(local, "openvpn-go", "drivers", "wintun.dll"))
	}
	return paths
}

func validateWintunPath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty wintun.dll path", ErrDriver)
	}
	if strings.HasPrefix(raw, `\\`) {
		return "", fmt.Errorf("%w: UNC path is not permitted for wintun.dll", ErrDriver)
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("%w: wintun.dll path must be absolute", ErrDriver)
	}
	cleaned := filepath.Clean(raw)
	if !strings.EqualFold(filepath.Base(cleaned), "wintun.dll") {
		return "", fmt.Errorf("%w: driver filename must be wintun.dll", ErrDriver)
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return "", fmt.Errorf("%w: stat wintun.dll: %v", ErrDriver, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: wintun.dll must be a regular non-symlink file", ErrDriver)
	}
	attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(cleaned))
	if err != nil {
		return "", fmt.Errorf("%w: query attributes: %v", ErrDriver, err)
	}
	if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", fmt.Errorf("%w: reparse point is not permitted for wintun.dll", ErrDriver)
	}
	return cleaned, nil
}

// VerifyWintunDLL checks path confinement, exact pinned SHA-256 digest for the
// current architecture, and Windows Authenticode signature trust via
// WinVerifyTrust before any DLL is loaded into the process.
func VerifyWintunDLL(path string) (WintunVerification, error) {
	return verifyWintunDLLForArch(path, runtime.GOARCH, verifyAuthenticode)
}

func verifyWintunDLLForArch(path, goarch string, sigCheck func(string) error) (WintunVerification, error) {
	expectedHash, ok := WintunExpectedSHA256(goarch)
	if !ok {
		return WintunVerification{}, fmt.Errorf("%w: unsupported Windows architecture %q", ErrDriver, goarch)
	}
	cleaned, err := validateWintunPath(path)
	if err != nil {
		return WintunVerification{}, err
	}
	file, err := os.Open(cleaned)
	if err != nil {
		return WintunVerification{}, fmt.Errorf("%w: open wintun.dll: %v", ErrDriver, err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxWintunDLLBytes {
		return WintunVerification{}, fmt.Errorf("%w: unexpected wintun.dll file size or type", ErrDriver)
	}
	hasher := sha256.New()
	n, err := io.Copy(hasher, io.LimitReader(file, maxWintunDLLBytes+1))
	if err != nil || n > maxWintunDLLBytes {
		return WintunVerification{}, fmt.Errorf("%w: read wintun.dll failed", ErrDriver)
	}
	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if actualHash != expectedHash {
		return WintunVerification{}, fmt.Errorf("%w: wintun.dll SHA-256 mismatch (got %s, want %s for Wintun %s/%s)",
			ErrDriver, actualHash, expectedHash, WintunVersion, goarch)
	}
	if err := sigCheck(cleaned); err != nil {
		return WintunVerification{}, fmt.Errorf("%w: Authenticode verification failed: %v", ErrDriver, err)
	}
	return WintunVerification{
		Path:           cleaned,
		Version:        WintunVersion,
		Arch:           goarch,
		SHA256:         actualHash,
		SignatureValid: true,
	}, nil
}

// WinVerifyTrust structures from WinTrust.h for verifying PE Authenticode
// signatures strictly via system32\wintrust.dll.
var (
	modWintrust        = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust = modWintrust.NewProc("WinVerifyTrust")

	wintrustActionGenericVerifyV2 = windows.GUID{
		Data1: 0x00aac56b,
		Data2: 0xcd44,
		Data3: 0x11d0,
		Data4: [8]byte{0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee},
	}
)

const (
	wtdUINone             = 2
	wtdRevokeNone         = 0
	wtdChoiceFile         = 1
	wtdStateActionVerify  = 1
	wtdStateActionClose   = 2
	wtdCacheOnlyURLRetriv = 0x00000004
)

type winTrustFileInfo struct {
	cbStruct      uint32
	pcwszFilePath *uint16
	hFile         windows.Handle
	pgKnownSubj   *windows.GUID
}

type winTrustData struct {
	cbStruct            uint32
	pPolicyCallbackData uintptr
	pSIPClientData      uintptr
	dwUIChoice          uint32
	fdwRevocationChecks uint32
	dwUnionChoice       uint32
	pFile               *winTrustFileInfo
	dwStateAction       uint32
	hWVTStateData       windows.Handle
	pwszURLReference    *uint16
	dwProvFlags         uint32
	dwUIContext         uint32
	pSignatureSettings  uintptr
}

func verifyAuthenticode(absPath string) error {
	pathPtr, err := windows.UTF16PtrFromString(absPath)
	if err != nil {
		return err
	}
	fileInfo := winTrustFileInfo{
		cbStruct:      uint32(unsafe.Sizeof(winTrustFileInfo{})),
		pcwszFilePath: pathPtr,
	}
	data := winTrustData{
		cbStruct:            uint32(unsafe.Sizeof(winTrustData{})),
		dwUIChoice:          wtdUINone,
		fdwRevocationChecks: wtdRevokeNone,
		dwUnionChoice:       wtdChoiceFile,
		pFile:               &fileInfo,
		dwStateAction:       wtdStateActionVerify,
		dwProvFlags:         wtdCacheOnlyURLRetriv,
	}
	if err := procWinVerifyTrust.Find(); err != nil {
		return err
	}
	r1, _, _ := procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&data)),
	)
	data.dwStateAction = wtdStateActionClose
	_, _, _ = procWinVerifyTrust.Call(
		0,
		uintptr(unsafe.Pointer(&wintrustActionGenericVerifyV2)),
		uintptr(unsafe.Pointer(&data)),
	)
	if r1 != 0 {
		return fmt.Errorf("WinVerifyTrust returned 0x%08x", uint32(r1))
	}
	return nil
}
