//go:build !linux

package main

import (
	"errors"
	"net"
)

// This worker requires actual Linux peer credentials. Unsupported hosts fail
// closed; use the Linux container profile rather than weakening the boundary.
func peerCredentialsSupported() bool   { return false }
func peerUID(net.Conn) (uint32, error) { return 0, errors.New("peer credentials unavailable") }
