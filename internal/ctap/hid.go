/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

const (
	reportSize    = 64
	initData      = reportSize - 7
	contData      = reportSize - 5
	maxHIDMessage = initData + 128*contData
	broadcastCID  = 0xffffffff

	cmdPing      = 0x81
	cmdInit      = 0x86
	cmdCBOR      = 0x90
	cmdCancel    = 0x91
	cmdKeepalive = 0xbb
	cmdError     = 0xbf

	hidErrChannelBusy = 0x06

	KeepaliveProcessing = 1
	KeepaliveUPNeeded   = 2

	cancelGrace = 2 * time.Second
)

type Link interface {
	FD() int
	ReadReport(p []byte) (int, error)
	WriteReport(p []byte) error
	Close() error
}

type HID struct {
	l       Link
	cid     uint32
	evfd    int
	Version [3]byte
	Caps    byte
}

func openHID(ctx context.Context, l Link) (*HID, error) {
	ev, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		_ = l.Close()
		return nil, err
	}
	h := &HID{l: l, cid: broadcastCID, evfd: ev}
	if err := h.init(ctx); err != nil {
		_ = h.Close()
		return nil, err
	}
	return h, nil
}

func (h *HID) Close() error {
	_ = unix.Close(h.evfd)
	return h.l.Close()
}

func (h *HID) init(ctx context.Context) error {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	if err := h.send(cmdInit, nonce[:]); err != nil {
		return err
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		cmd, payload, err := h.receive(ctx, deadline, false, nil)
		if err != nil {
			return fmt.Errorf("CTAPHID INIT: %w", err)
		}
		if cmd != cmdInit || len(payload) < 17 || !bytes.Equal(payload[:8], nonce[:]) {
			continue
		}
		h.cid = binary.BigEndian.Uint32(payload[8:12])
		if h.cid == 0 || h.cid == broadcastCID {
			return malformed("CTAPHID INIT allocated channel %#x", h.cid)
		}
		copy(h.Version[:], payload[13:16])
		h.Caps = payload[16]
		return nil
	}
}

func (h *HID) send(cmd byte, data []byte) error {
	if len(data) > maxHIDMessage {
		return fmt.Errorf("CTAPHID message of %d bytes is too long", len(data))
	}
	var pkt [reportSize]byte
	binary.BigEndian.PutUint32(pkt[0:4], h.cid)
	pkt[4] = cmd
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(data))) // #nosec G115 -- a file descriptor, or a length checked against maxHIDMessage
	n := copy(pkt[7:], data)
	if err := h.l.WriteReport(pkt[:]); err != nil {
		return err
	}
	data = data[n:]
	for seq := byte(0); len(data) > 0; seq++ {
		clear(pkt[4:])
		pkt[4] = seq
		n = copy(pkt[5:], data)
		if err := h.l.WriteReport(pkt[:]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (h *HID) receive(ctx context.Context, deadline time.Time, cancelable bool, keepalive func(byte)) (byte, []byte, error) {
	var (
		pkt      [reportSize]byte
		msg      []byte
		cmd      byte
		want     int
		seq      byte
		started  bool
		canceled error
	)
	var drain [8]byte
	_, _ = unix.Read(h.evfd, drain[:])
	stop := make(chan struct{})
	defer close(stop)
	if cancelable {
		go func() {
			select {
			case <-ctx.Done():
				var one [8]byte
				binary.NativeEndian.PutUint64(one[:], 1)
				_, _ = unix.Write(h.evfd, one[:])
			case <-stop:
			}
		}()
	}
	for {
		wait := -1
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				if canceled != nil {
					return 0, nil, canceled
				}
				return 0, nil, ErrTimeout
			}
			wait = int(left/time.Millisecond) + 1
		}
		fds := []unix.PollFd{{Fd: int32(h.l.FD()), Events: unix.POLLIN}, {Fd: int32(h.evfd), Events: unix.POLLIN}} // #nosec G115 -- a file descriptor, or a length checked against maxHIDMessage
		if _, err := unix.Poll(fds, wait); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return 0, nil, err
		}
		if fds[1].Revents&unix.POLLIN != 0 {
			_, _ = unix.Read(h.evfd, drain[:])
			if cancelable && canceled == nil && ctx.Err() != nil {
				canceled = ErrCanceled
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					canceled = ErrTimeout
				}
				if err := h.send(cmdCancel, nil); err != nil {
					return 0, nil, canceled
				}
				deadline = time.Now().Add(cancelGrace)
			}
		}
		if fds[0].Revents&unix.POLLIN == 0 {
			if fds[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return 0, nil, errors.New("the device went away")
			}
			continue
		}
		n, err := h.l.ReadReport(pkt[:])
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return 0, nil, err
		}
		if n < 5 || binary.BigEndian.Uint32(pkt[0:4]) != h.cid {
			continue
		}
		if pkt[4]&0x80 != 0 {
			if n < 7 {
				continue
			}
			c := pkt[4]
			length := int(binary.BigEndian.Uint16(pkt[5:7]))
			if length > maxHIDMessage {
				return 0, nil, malformed("CTAPHID message of %d bytes", length)
			}
			if c == cmdKeepalive {
				if length > 0 && keepalive != nil && canceled == nil {
					keepalive(pkt[7])
				}
				continue
			}
			cmd, want, seq, started = c, length, 0, true
			msg = make([]byte, 0, length)
			msg = append(msg, pkt[7:7+min(length, initData)]...)
		} else {
			if !started || pkt[4] != seq {
				return 0, nil, malformed("CTAPHID continuation out of sequence")
			}
			seq++
			msg = append(msg, pkt[5:5+min(want-len(msg), contData)]...)
		}
		if len(msg) < want {
			continue
		}
		if canceled != nil {
			return 0, nil, canceled
		}
		if cmd == cmdError {
			if len(msg) < 1 {
				return 0, nil, malformed("empty CTAPHID error")
			}
			if msg[0] == hidErrChannelBusy {
				return 0, nil, ErrChannelBusy
			}
			return 0, nil, &HIDError{Code: msg[0]}
		}
		return cmd, msg, nil
	}
}

func (h *HID) CBOR(ctx context.Context, request []byte, keepalive func(byte)) ([]byte, error) {
	if err := h.send(cmdCBOR, request); err != nil {
		return nil, err
	}
	var deadline time.Time
	if d, ok := ctx.Deadline(); ok {
		deadline = d.Add(cancelGrace)
	}
	cmd, payload, err := h.receive(ctx, deadline, true, keepalive)
	if err != nil {
		return nil, err
	}
	if cmd != cmdCBOR {
		return nil, malformed("unexpected CTAPHID command %#02x", cmd)
	}
	if len(payload) < 1 {
		return nil, malformed("empty CBOR response")
	}
	if Status(payload[0]) != StatusOK {
		return nil, &StatusError{Status: Status(payload[0])}
	}
	return payload[1:], nil
}
