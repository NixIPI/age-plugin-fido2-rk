/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"github.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

var errNoTerminal = errors.New("no terminal")

type terminal struct {
	errw io.Writer

	mu      sync.Mutex
	tty     *os.File
	saved   *unix.Termios
	opened  bool
	missing bool
}

func (t *terminal) open() (*os.File, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.opened {
		if t.missing {
			return nil, errNoTerminal
		}
		return t.tty, nil
	}
	t.opened = true
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		t.missing = true
		return nil, errNoTerminal
	}
	t.tty = f
	return f, nil
}

func (t *terminal) available() bool {
	_, err := t.open()
	return err == nil
}

func (t *terminal) restore() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.saved != nil && t.tty != nil {
		_ = unix.IoctlSetTermios(int(t.tty.Fd()), unix.TCSETS, t.saved)
		t.saved = nil
	}
}

func (t *terminal) Message(msg string) {
	_, _ = fmt.Fprintln(t.errw, msg)
}

func (t *terminal) PIN(p ctap.PINPrompt) (*secmem.Buf, error) {
	tty, err := t.open()
	if err != nil {
		return nil, ctap.ErrNoPrompt
	}
	return t.readSecret(tty, "PIN: ")
}

func (t *terminal) readSecret(tty *os.File, prompt string) (*secmem.Buf, error) {
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, ctap.ErrNoPrompt
	}
	raw := *old
	raw.Lflag &^= unix.ECHO | unix.ICANON
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	t.mu.Lock()
	t.saved = old
	t.mu.Unlock()
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &raw); err != nil {
		return nil, ctap.ErrNoPrompt
	}
	defer t.restore()
	buf, err := secmem.New(256)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprint(tty, prompt)
	n := 0
	var c [1]byte
	for {
		if _, err := tty.Read(c[:]); err != nil {
			buf.Wipe()
			_, _ = fmt.Fprintln(tty)
			return nil, ctap.ErrNoPrompt
		}
		switch c[0] {
		case '\r', '\n':
			_, _ = fmt.Fprintln(tty)
			out, err := secmem.Copy(buf.Bytes()[:n])
			buf.Wipe()
			if n == 0 {
				out.Wipe()
				return nil, errors.New("no PIN entered")
			}
			return out, err
		case 0x7f, 0x08:
			if n > 0 {
				n--
				buf.Bytes()[n] = 0
				_, _ = fmt.Fprint(tty, "\b \b")
			}
		case 0x03, 0x04:
			buf.Wipe()
			_, _ = fmt.Fprintln(tty)
			return nil, ctap.ErrDeclined
		default:
			if n < buf.Len() && c[0] >= 0x20 {
				buf.Bytes()[n] = c[0]
				n++
				_, _ = fmt.Fprint(tty, "•")
			}
		}
		c[0] = 0
	}
}

func (t *terminal) Confirm(prompt string) (bool, error) {
	line, err := t.ask(prompt + " [y/N] ")
	if err != nil {
		return false, newError("answer the question from a terminal", "confirmation required but no terminal")
	}
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes"), nil
}

func (t *terminal) ask(prompt string) (string, error) {
	tty, err := t.open()
	if err != nil {
		return "", err
	}
	_, _ = fmt.Fprint(tty, prompt)
	var b strings.Builder
	var c [1]byte
	for {
		if _, err := tty.Read(c[:]); err != nil {
			return b.String(), err
		}
		if c[0] == '\n' {
			return b.String(), nil
		}
		if b.Len() < 1024 {
			b.WriteByte(c[0])
		}
	}
}
