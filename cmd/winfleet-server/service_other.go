//go:build !windows

package main

import "errors"

// serviceName heißt unter Linux die übliche systemd-Unit.
const serviceName = "winfleet-server"

var errNoService = errors.New("nur unter Windows; unter Linux eine systemd-Unit mit winfleet-server serve verwenden")

func installCmd([]string) error   { return errNoService }
func uninstallCmd([]string) error { return errNoService }
func serviceCmd([]string) error   { return errNoService }

// serviceRunning: Unter Linux und in Docker gibt es keinen Dienst, den die
// Kommandozeile abfragen könnte.
func serviceRunning() (bool, error) { return false, nil }
