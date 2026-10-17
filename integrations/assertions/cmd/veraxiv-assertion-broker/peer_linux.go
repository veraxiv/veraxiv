//go:build linux

package main

import (
	"errors"
	"net"
	"syscall"
)

func peerCredentialsSupported() bool { return true }
func peerUID(connection net.Conn) (uint32, error) {
	unix, ok := connection.(*net.UnixConn)
	if !ok {
		return 0, errors.New("unix peer required")
	}
	raw, err := unix.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var failure error
	err = raw.Control(func(fd uintptr) {
		credential, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		failure = e
		if e == nil {
			uid = credential.Uid
		}
	})
	if err != nil {
		return 0, err
	}
	return uid, failure
}
