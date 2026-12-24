//go:build !windows

package main

import "errors"

func runAsService() (bool, error) { return false, nil }

func install([]string) error {
	return errors.New("install is for Windows; see docs/guide.md for Docker and systemd")
}

func uninstall([]string) error { return errors.New("uninstall is for Windows") }
