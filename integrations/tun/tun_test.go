package tun

import (
	"errors"
	"strings"
	"testing"
)

func TestInvalidConfig(t *testing.T) {
	for _, cfg := range []Config{
		{Name: "", MTU: 1500},
		{Name: "ovpn-test-toolong", MTU: 1500},
		{Name: ".", MTU: 1500},
		{Name: "..", MTU: 1500},
		{Name: "ovpn/test", MTU: 1500},
		{Name: "ovpn:test", MTU: 1500},
		{Name: "ovpn%d", MTU: 1500},
		{Name: "%d", MTU: 1500},
		{Name: "%", MTU: 1500},
		{Name: "ovpn%test", MTU: 1500},
		{Name: "ovpn test", MTU: 1500},
		{Name: "ovpn\t", MTU: 1500},
		{Name: strings.Repeat("a", 16), MTU: 1500},
		{Name: "ovpn-test0", MTU: -1},
		{Name: "ovpn-test0", MTU: 67},
		{Name: "ovpn-test0", MTU: 65536},
	} {
		if _, err := Open(cfg); !errors.Is(err, ErrConfig) {
			t.Fatalf("Open(%+v) error = %v, want ErrConfig", cfg, err)
		}
	}
}
