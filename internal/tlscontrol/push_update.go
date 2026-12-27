package tlscontrol

import (
	"bytes"
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// Keep only accepted network options. Rebuilding from their original groups
// preserves inherited metrics and DHCP fallbacks hidden by indexed DNS.
type networkOption struct {
	name, value string
}

// One queue per authenticated connection, shared across soft resets. Only
// the authoritative control reader may stage changes. RetireControl joins
// any such operation before the new reader starts.
type pushUpdates struct {
	options []networkOption
	ready   chan tunnel.Configuration
}

func newPushUpdates() *pushUpdates {
	return &pushUpdates{ready: make(chan tunnel.Configuration, 4)}
}

func (n Negotiation) TunnelUpdates() <-chan tunnel.Configuration {
	if n.updates == nil {
		return nil
	}
	return n.updates.ready
}

func liveNetworkOption(name string, args []string) bool {
	switch name {
	case "route", "route-ipv6", "route-gateway", "route-ipv6-gateway", "route-metric", "dns":
		return true
	case "dhcp-option":
		if len(args) == 0 { // Removal names the whole option.
			return true
		}
		switch args[0] {
		case "DNS", "DNS6", "DOMAIN", "ADAPTER_DOMAIN_SUFFIX", "DOMAIN-SEARCH":
			return true
		}
	}
	return false
}

// Wire draft §8.4 replaces all instances of a name together. Validate the
// complete candidate before publishing anything or advancing the baseline.
func (u *pushUpdates) stage(base tunnel.Configuration, options []byte, policy tunnel.PushPolicy) error {
	if u == nil || len(options) == 0 || len(options) > maxCommand-len("PUSH_UPDATE,") {
		return ErrNegotiation
	}
	var replacements []networkOption
	removed := make(map[string]bool)
	for raw := range bytes.SplitSeq(options, []byte{','}) {
		option, remove := bytes.CutPrefix(raw, []byte{'-'})
		// Optional operations still have to pass the same strict allow-list.
		option, _ = bytes.CutPrefix(option, []byte{'?'})
		key, arg, hasValue := bytes.Cut(option, []byte{' '})
		name, value := string(key), string(arg)
		if remove == hasValue || hasValue && value == "" || len(value) > 1024 ||
			!validKeyString(value) || strings.ContainsFunc(value, unicode.IsControl) ||
			!liveNetworkOption(name, strings.Fields(value)) {
			return ErrNegotiation
		}
		action := policy.Routes
		if name == "dns" || name == "dhcp-option" {
			action = policy.DNS
		}
		filter := policy.PullFilterAction(option)
		if filter == tunnel.PushReject || action == tunnel.PushReject {
			return ErrNegotiation
		}
		if policy.RouteNoPull || action == tunnel.PushIgnore || filter == tunnel.PushIgnore {
			continue
		}
		if priorRemoval, seen := removed[name]; seen && (priorRemoval || remove) {
			return ErrNegotiation
		}
		removed[name] = remove
		if !remove {
			replacements = append(replacements, networkOption{name, value})
		}
	}
	if len(removed) == 0 {
		return nil
	}
	next := make([]networkOption, 0, len(u.options)+len(replacements))
	for _, old := range u.options {
		if _, replaced := removed[old.name]; !replaced {
			next = append(next, old)
		}
	}
	next = append(next, replacements...)
	if slices.Equal(next, u.options) {
		return nil
	}

	// The link's initial snapshot supplies only immutable settings. Clear
	// both gateways before replaying the retained and replacement groups.
	base.GatewayIPv4, base.GatewayIPv6 = netip.Addr{}, netip.Addr{}
	push := pushState{Negotiation: Negotiation{Tunnel: base}, policy: policy}
	size := len("PUSH_UPDATE")
	for _, opt := range next {
		size += len(opt.name) + len(opt.value) + 2
		if size > maxCommand || push.tunnelOption(opt.name, opt.value, tunnel.PushAccept) != nil {
			return ErrNegotiation
		}
	}
	if err := push.finishTunnel(); err != nil {
		return err
	}
	select {
	case u.ready <- push.Tunnel:
		u.options = next
		return nil
	default:
		// Never block control retirement or silently skip a configuration.
		return ErrNegotiation
	}
}
