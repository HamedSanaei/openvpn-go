package main

import (
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// Build metadata injected reproducibly at release time via -ldflags.
var (
	version   = "dev"
	commit    = "unknown"
	buildDate = ""
)

type versionInfo struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Target    string `json:"target"`
	GoVersion string `json:"go_version"`
	Local     bool   `json:"local"`
	BuildDate string `json:"build_date,omitempty"`
}

func currentVersionInfo() versionInfo {
	v := version
	c := commit
	local := v == "dev"
	if c == "unknown" || c == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			var dirty bool
			for _, s := range bi.Settings {
				switch s.Key {
				case "vcs.revision":
					if s.Value != "" {
						c = s.Value
					}
				case "vcs.modified":
					dirty = s.Value == "true"
				}
			}
			if dirty && c != "" && c != "unknown" {
				c += "-dirty"
			}
		}
		if c == "" {
			c = "unknown"
		}
	}
	return versionInfo{
		Version:   v,
		Commit:    c,
		Target:    runtime.GOOS + "/" + runtime.GOARCH,
		GoVersion: runtime.Version(),
		Local:     local,
		BuildDate: buildDate,
	}
}

func writeVersion(w io.Writer, asJSON bool) error {
	info := currentVersionInfo()
	if asJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}
	suffix := ""
	if info.Local {
		suffix = ", local build"
	}
	_, err := fmt.Fprintf(w, "openvpn-go %s (commit %s, %s, %s%s)\n",
		info.Version, info.Commit, info.Target, info.GoVersion, suffix)
	return err
}
