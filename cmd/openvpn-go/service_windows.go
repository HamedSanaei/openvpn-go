//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/sys/windows/svc"
)

func isRunningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

func runWithServiceLifecycle(ctx context.Context, useService bool, serviceName string, stderr io.Writer, runFn func(context.Context) error) error {
	if !useService && !isRunningAsService() {
		return runFn(ctx)
	}
	if !isRunningAsService() {
		return errors.New("--service requires execution under the Windows Service Control Manager (SCM)")
	}
	if serviceName == "" {
		serviceName = "openvpn-go"
	}
	handler := &windowsServiceHandler{
		runFn:  runFn,
		stderr: stderr,
	}
	if err := svc.Run(serviceName, handler); err != nil {
		return fmt.Errorf("Windows service %q: %w", serviceName, err)
	}
	return handler.runErr
}

type windowsServiceHandler struct {
	runFn  func(context.Context) error
	stderr io.Writer
	runErr error
}

func (h *windowsServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- h.runFn(ctx)
	}()

	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-done:
			cancel()
			h.runErr = err
			s <- svc.Status{State: svc.StopPending}
			if err != nil && !errors.Is(err, context.Canceled) {
				if h.stderr != nil {
					fmt.Fprintln(h.stderr, "service stopped with error:", err)
				}
				return false, 1
			}
			return false, 0
		case req := <-r:
			switch req.Cmd {
			case svc.Interrogate:
				s <- req.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case err := <-done:
					h.runErr = err
				case <-time.After(15 * time.Second):
					h.runErr = errors.New("service shutdown timed out waiting for tunnel cleanup")
				}
				if h.runErr != nil && !errors.Is(h.runErr, context.Canceled) {
					return false, 1
				}
				return false, 0
			}
		}
	}
}
