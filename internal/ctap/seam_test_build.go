//go:build testseam

/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const TestSeam = true

func mockDevices() ([]Device, bool) {
	v, ok := os.LookupEnv("AGE_FIDO2_RK_MOCK")
	if !ok {
		return nil, false
	}
	var devs []Device
	for _, path := range strings.Split(v, ":") {
		if path == "" {
			continue
		}
		d := Device{Path: path, Product: "mock authenticator"}
		d.open = func() (Link, error) { return dialSeqpacket(path) }
		devs = append(devs, d)
	}
	return devs, true
}

type seqpacket struct{ fd int }

func dialSeqpacket(path string) (Link, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		unix.Close(fd)
		return nil, fmt.Errorf("connecting to %s: %w", path, err)
	}
	return &seqpacket{fd: fd}, nil
}

func (s *seqpacket) FD() int                          { return s.fd }
func (s *seqpacket) ReadReport(p []byte) (int, error) { return unix.Read(s.fd, p) }
func (s *seqpacket) Close() error                     { return unix.Close(s.fd) }

func (s *seqpacket) WriteReport(p []byte) error {
	for {
		_, err := unix.Write(s.fd, p)
		if errors.Is(err, unix.EAGAIN) {
			fds := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLOUT}}
			_, _ = unix.Poll(fds, 1000)
			continue
		}
		return err
	}
}
