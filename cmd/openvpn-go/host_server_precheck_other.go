//go:build !linux

package main

import (
	"context"

	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
)

func precheckPlatformServerInterface(context.Context, hostnet.Plan) error {
	return nil
}
