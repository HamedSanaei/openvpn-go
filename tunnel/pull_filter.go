package tunnel

import (
	"bytes"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ErrPullFilterLimit indicates that a policy has reached its rule limit.
var ErrPullFilterLimit = errors.New("too many OpenVPN pull filters")

type pullFilter struct {
	action PushAction
	prefix string
}

// WithPullFilter returns a copy with one additional prefix rule. The first
// matching rule wins. A policy accepts at most 128 rules with nonempty UTF-8
// prefixes up to 1024 bytes each. Commas and control characters are invalid.
// Accept cannot override a class restriction or RouteNoPull. Reject fails
// negotiation, as does trying to ignore a mandatory or security option.
func (p PushPolicy) WithPullFilter(action PushAction, prefix string) (PushPolicy, error) {
	var rules []pullFilter
	if p.filters != nil {
		rules = *p.filters
	}
	if len(rules) >= 128 {
		return p, ErrPullFilterLimit
	}
	if action > PushReject || len(prefix) == 0 || len(prefix) > 1024 || !utf8.ValidString(prefix) ||
		strings.ContainsRune(prefix, ',') || strings.ContainsFunc(prefix, unicode.IsControl) {
		return p, errors.New("invalid OpenVPN pull filter")
	}
	// Keep value copies comparable and independent, including after client.New.
	rules = append(rules[:len(rules):len(rules)], pullFilter{action, prefix})
	p.filters = &rules
	return p, nil
}

// PullFilterAction matches a single unmodified option, including its name
// and arguments. Unmatched options return PushAccept. The caller still
// applies negotiation checks, class policy and RouteNoPull.
func (p PushPolicy) PullFilterAction(option []byte) PushAction {
	if p.filters != nil {
		for _, rule := range *p.filters {
			if bytes.HasPrefix(option, []byte(rule.prefix)) {
				return rule.action
			}
		}
	}
	return PushAccept
}
