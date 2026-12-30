package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hamedsanaei/openvpn-go/profile"
)

type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok, warn, fail, info
	Detail string `json:"detail"`
}

type doctorReport struct {
	Version     versionInfo       `json:"version"`
	OS          string            `json:"os"`
	Arch        string            `json:"arch"`
	RoleSupport map[string]string `json:"role_support"`
	Checks      []doctorCheck     `json:"checks"`
	Ready       bool              `json:"ready"`
}

func buildDoctorReport(configPath, wintunDLL string) doctorReport {
	checks := collectPlatformDoctor(wintunDLL)
	if strings.TrimSpace(configPath) != "" {
		checks = append(checks, doctorCheckConfig(configPath))
	}
	ready := true
	for _, c := range checks {
		if c.Status == "fail" {
			ready = false
			break
		}
	}
	return doctorReport{
		Version:     currentVersionInfo(),
		OS:          runtime.GOOS,
		Arch:        runtime.GOARCH,
		RoleSupport: platformRoleSupport(),
		Checks:      checks,
		Ready:       ready,
	}
}

func doctorCheckConfig(path string) doctorCheck {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		if _, err := loadAndValidateServerConfig(path); err != nil {
			return doctorCheck{Name: "config", Status: "fail", Detail: "server config invalid: " + err.Error()}
		}
		return doctorCheck{Name: "config", Status: "ok", Detail: "server configuration valid"}
	}
	f, err := os.Open(path)
	if err != nil {
		return doctorCheck{Name: "config", Status: "fail", Detail: "could not open client profile"}
	}
	defer f.Close()
	report, err := profile.InspectWithOptions(f, profile.Options{})
	if err != nil {
		return doctorCheck{Name: "config", Status: "fail", Detail: "client profile inspection failed: " + err.Error()}
	}
	if report.Incomplete {
		return doctorCheck{Name: "config", Status: "fail", Detail: "client profile inspection incomplete"}
	}
	for _, entry := range report.Entries {
		if entry.Capability == profile.Rejected || entry.Capability == profile.PolicyDisabled {
			return doctorCheck{Name: "config", Status: "warn", Detail: fmt.Sprintf("directive %q at line %d requires explicit policy or is unsupported (%s)", entry.Directive, entry.Line, entry.Code)}
		}
	}
	return doctorCheck{Name: "config", Status: "ok", Detail: "client profile directives supported under strict policy"}
}

func writeDoctor(w io.Writer, report doctorReport, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	if _, err := fmt.Fprintf(w, "openvpn-go doctor (%s/%s, %s)\n", report.OS, report.Arch, report.Version.Version); err != nil {
		return err
	}
	for _, c := range report.Checks {
		if _, err := fmt.Fprintf(w, "  [%-4s] %-16s %s\n", strings.ToUpper(c.Status), c.Name, c.Detail); err != nil {
			return err
		}
	}
	state := "ready"
	if !report.Ready {
		state = "not ready (resolve FAIL items before running a tunnel)"
	}
	_, err := fmt.Fprintf(w, "Summary: %s\n", state)
	return err
}
