//go:build !windows

package vss

import (
	"context"
	"errors"
)

var errNoVSS = errors.New("VSS gibt es nur auf Windows")

// List gibt es nur auf Windows.
func List() ([]Volume, error) { return nil, errNoVSS }

// Create gibt es nur auf Windows.
func Create(context.Context, []Volume, Options) (*Set, error) { return nil, errNoVSS }
