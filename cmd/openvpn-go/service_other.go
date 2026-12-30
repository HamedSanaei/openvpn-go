//go:build !windows

package main

import (
	"context"
	"io"
)

func isRunningAsService() bool { return false }

func runWithServiceLifecycle(ctx context.Context, _ bool, _ string, _ io.Writer, runFn func(context.Context) error) error {
	return runFn(ctx)
}
