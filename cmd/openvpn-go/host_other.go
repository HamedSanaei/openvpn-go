//go:build !linux && !windows

package main

import (
	"context"
	"net/netip"
	"runtime"

	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
	"github.com/hamedsanaei/openvpn-go/integrations/tun"
)

func platformRoleSupport() map[string]string {
	return map[string]string{
		"client_tun": "unsupported on " + runtime.GOOS + " (validation and SDK only)",
		"server_tun": "unsupported on " + runtime.GOOS + " (validation and SDK only)",
		"inspect":    "supported",
		"service":    "unsupported on " + runtime.GOOS,
	}
}

func collectPlatformDoctor(_ string) []doctorCheck {
	return []doctorCheck{
		{
			Name:   "tunnel_backend",
			Status: "warn",
			Detail: "native host TUN runtime is unsupported on " + runtime.GOOS + "; inspect, validate and server init work locally",
		},
	}
}

func newPlatformHostBackend(string, uint32, bool) (hostnet.Backend, error) {
	return nil, tun.ErrUnsupported
}

type noopJournal struct{}

func (noopJournal) Close() error                 { return nil }
func (noopJournal) Load() (*hostnet.Plan, error) { return nil, tun.ErrUnsupported }
func (noopJournal) Save(hostnet.Plan) error      { return tun.ErrUnsupported }
func (noopJournal) Delete() error                { return tun.ErrUnsupported }

func defaultPlatformJournalDir(string) (string, error) {
	return "", tun.ErrUnsupported
}

func openPlatformJournal(string) (noopJournal, error) {
	return noopJournal{}, tun.ErrUnsupported
}

func setInterfaceLinkUp(context.Context, string, int) (func(), error) {
	return nil, tun.ErrUnsupported
}

func configureServerInterface(context.Context, string, int, netip.Prefix, netip.Prefix) (func(), error) {
	return nil, tun.ErrUnsupported
}
