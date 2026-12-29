//go:build !windows

package main

import (
	"context"
	"errors"
	"io"
)

var errNoWindows = errors.New("VMs holen geht nur unter Windows")

func requireAdmin() error { return errNoWindows }

func freeSpace(string) (uint64, bool) { return 0, false }

func runVMScript(context.Context, scriptInput, any, io.Writer) ([]string, error) {
	return nil, errNoWindows
}
