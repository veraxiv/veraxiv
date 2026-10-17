//go:build !linux

package main

import (
	"errors"
	"net"
)

func peerCredentialsSupported() bool   { return false }
func peerUID(net.Conn) (uint32, error) { return 0, errors.New("actual peer credentials unavailable") }
