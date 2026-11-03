/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package secmem

import (
	"errors"
	"os"
	"runtime"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

type Buf struct {
	mem []byte
	n   int
}

var (
	pageSize     = os.Getpagesize()
	secretBroken atomic.Bool
	lastBackend  atomic.Value
)

func New(n int) (*Buf, error) {
	if n <= 0 {
		return nil, errors.New("secmem: buffer of no size")
	}
	size := (n + pageSize - 1) / pageSize * pageSize
	if !secretBroken.Load() {
		mem, err := mapSecret(size)
		if err == nil {
			lastBackend.Store("memfd_secret")
			return &Buf{mem: mem, n: n}, nil
		}
		secretBroken.Store(true)
	}
	mem, err := mapLocked(size)
	if err != nil {
		return nil, err
	}
	lastBackend.Store("mlock")
	return &Buf{mem: mem, n: n}, nil
}

func Copy(src []byte) (*Buf, error) {
	b, err := New(len(src))
	if err != nil {
		return nil, err
	}
	copy(b.mem, src)
	return b, nil
}

func Backend() string {
	if s, ok := lastBackend.Load().(string); ok {
		return s
	}
	return "none"
}

func mapSecret(size int) ([]byte, error) {
	fd, _, errno := unix.Syscall(unix.SYS_MEMFD_SECRET, unix.O_CLOEXEC, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	defer func() { _ = unix.Close(int(fd)) }()
	if err := unix.Ftruncate(int(fd), int64(size)); err != nil {
		return nil, err
	}
	return unix.Mmap(int(fd), 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
}

func mapLocked(size int) ([]byte, error) {
	mem, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, err
	}
	for _, step := range []func() error{
		func() error { return unix.Mlock(mem) },
		func() error { return unix.Madvise(mem, unix.MADV_DONTDUMP) },
		func() error { return unix.Madvise(mem, unix.MADV_WIPEONFORK) },
	} {
		if err := step(); err != nil {
			_ = unix.Munmap(mem)
			return nil, err
		}
	}
	return mem, nil
}

func (b *Buf) Bytes() []byte {
	if b == nil || b.mem == nil {
		return nil
	}
	return b.mem[:b.n]
}

func (b *Buf) Len() int {
	if b == nil || b.mem == nil {
		return 0
	}
	return b.n
}

func (b *Buf) Wipe() {
	if b == nil || b.mem == nil {
		return
	}
	Zero(b.mem)
	_ = unix.Munmap(b.mem)
	b.mem = nil
}

//go:noinline
func Zero(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
