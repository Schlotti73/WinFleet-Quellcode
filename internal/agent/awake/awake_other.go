//go:build !windows

package awake

func hold() (func(), error) { return func() {}, nil }
