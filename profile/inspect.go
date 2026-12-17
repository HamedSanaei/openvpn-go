package profile

import (
	"bytes"
	"cmp"
	"io"
	"slices"

	"github.com/hamedsanaei/openvpn-go/client"
)

// Capability describes whether a directive can be used by this parser.
type Capability string

const (
	Supported      Capability = "supported"
	Ignored        Capability = "ignored"
	Rejected       Capability = "rejected"
	PolicyDisabled Capability = "policy-disabled"
)

// CapabilityEntry includes only registry names and stable diagnostic codes.
// An unknown directive has an empty Directive field.
type CapabilityEntry struct {
	Line       int        `json:"line"`
	Directive  string     `json:"directive,omitempty"`
	Capability Capability `json:"capability"`
	Code       Code       `json:"code,omitempty"`
}

const maxInspectEntries = 4096

// Report is a redacted, line-ordered directive capability summary.
// Incomplete is true when an unterminated section or the entry limit stopped
// independent inspection of remaining lines.
type Report struct {
	Entries    []CapabilityEntry `json:"entries"`
	Incomplete bool              `json:"incomplete,omitempty"`
}

// Inspect classifies all directive lines it can read within the normal profile
// limits. It never opens references, interprets inline material or dials a
// peer. A Supported entry still requires Parse to validate required
// directives, referenced files, credentials and certificate/key material.
func Inspect(r io.Reader) (Report, error) {
	return InspectWithOptions(r, Options{})
}

// InspectWithOptions classifies a profile under the configured import policy.
// It uses the same directive policy as Parse without loading files or credentials.
// Entries are returned in deterministic ascending line order and bounded to
// 4096 entries; exceeding that cap sets Report.Incomplete and returns a
// redacted CodeLimit diagnostic alongside the collected entries.
func InspectWithOptions(r io.Reader, opts Options) (Report, error) {
	policy, err := opts.normalizedOptions()
	if err != nil {
		return Report{}, err
	}
	if r == nil {
		return Report{}, (location{}).diagnostic(CodeRead)
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxProfile+1))
	defer clear(raw)
	if err != nil {
		return Report{}, (location{}).diagnostic(CodeRead)
	}
	if len(raw) > maxProfile {
		return Report{}, (location{}).diagnostic(CodeLimit)
	}
	p := parser{opts: policy, cfg: client.Config{TLS: &client.TLSConfig{}}}
	report := Report{Entries: []CapabilityEntry{}}
	err = p.read(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")), &report)
	if err == nil && policy.generic() && !report.Incomplete && !slices.ContainsFunc(report.Entries, func(e CapabilityEntry) bool {
		return e.Capability == Rejected || e.Capability == PolicyDisabled
	}) {
		if check := p.finishPolicy(false); check != nil {
			err = report.reject(check.(*Diagnostic))
		}
	}
	slices.SortStableFunc(report.Entries, func(a, b CapabilityEntry) int { return cmp.Compare(a.Line, b.Line) })
	return report, err
}

func (r *Report) reject(diag *Diagnostic) error {
	if r == nil {
		return diag
	}
	r.replace(location{line: diag.Line, name: diag.Directive}, Rejected, diag.Code)
	return nil
}

func (r *Report) replace(loc location, capability Capability, code Code) {
	for i, entry := range r.Entries {
		if entry.Line == loc.line && entry.Directive == loc.name {
			r.Entries[i].Capability, r.Entries[i].Code = capability, code
			return
		}
	}
}

func (r *Report) record(loc location, err error, ignored bool) error {
	if r == nil {
		return err
	}
	if len(r.Entries) >= maxInspectEntries {
		r.Incomplete = true
		return loc.diagnostic(CodeLimit)
	}
	entry := CapabilityEntry{Line: loc.line, Directive: loc.name, Capability: Supported}
	if err != nil {
		diag := err.(*Diagnostic) // The profile parser returns redacted diagnostics.
		entry.Code = diag.Code
		entry.Capability = Rejected
		if diag.Code == CodeUnsupported && loc.name != "" {
			entry.Capability = PolicyDisabled
		}
	} else if ignored {
		entry.Capability, entry.Code = Ignored, CodeIgnored
	}
	r.Entries = append(r.Entries, entry)
	return nil
}
