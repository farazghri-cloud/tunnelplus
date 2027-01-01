//go:build windows

package main

import "os"

func notifyReload(_ chan<- os.Signal) {
	// SIGHUP is not available on Windows; use `tunnelplus reload` via Admin API.
}
