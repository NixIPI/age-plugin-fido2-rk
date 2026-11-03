/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/rk"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/sandbox"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

type app struct {
	ctx      context.Context
	cancel   context.CancelFunc
	cfg      config
	ui       ctap.UI
	term     *terminal
	stdout   io.Writer
	stderr   io.Writer
	ppid     int
	canceled atomic.Bool
	prompts  atomic.Bool

	dev      *ctap.Authenticator
	token    *ctap.Token
	symTotal int
	symIndex int
	outErr   error
}

func (a *app) errln(args ...any)               { _, _ = fmt.Fprintln(a.stderr, args...) }
func (a *app) errf(format string, args ...any) { _, _ = fmt.Fprintf(a.stderr, format, args...) }
func (a *app) outln(args ...any)               { a.track(fmt.Fprintln(a.stdout, args...)) }
func (a *app) outf(format string, args ...any) { a.track(fmt.Fprintf(a.stdout, format, args...)) }
func (a *app) track(_ int, err error) {
	if err != nil && a.outErr == nil {
		a.outErr = err
	}
}

func newApp(stdout, stderr io.Writer) *app {
	ctx, cancel := context.WithCancel(context.Background())
	a := &app{ctx: ctx, cancel: cancel, stdout: stdout, stderr: stderr}
	a.term = &terminal{errw: stderr}
	a.ui = a.term
	return a
}

func (a *app) debugf(format string, args ...any) {
	if a.cfg.debug {
		a.errf("age-plugin-fido2-rk: debug: "+format+"\n", args...)
	}
}

func (a *app) harden() {
	ppid, err := sandbox.Harden()
	a.ppid = ppid
	if err != nil {
		a.debugf("hardening: %v", err)
	}
	if !secmem.RuntimeSecret {
		a.errln(runtimeSecretWarning)
	}
	if a.cfg.mlockall {
		if err := sandbox.MlockAll(); err != nil {
			a.debugf("mlockall not applied: %v", err)
		} else {
			a.debugf("mlockall applied")
		}
	}
}

func (a *app) restrict() {
	s := sandbox.Restrict()
	a.debugf("sandbox: %s", s)
}

func (a *app) watchSignals() {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1)
	go func() {
		var lastInt time.Time
		for s := range ch {
			a.debugf("received %v", s)
			if s == syscall.SIGUSR1 {
				if os.Getppid() == a.ppid {
					a.debugf("ignoring a parent-death signal while the parent lives")
					continue
				}
				a.debugf("parent died; canceling")
			}
			if s == syscall.SIGINT {
				if !lastInt.IsZero() && time.Since(lastInt) < 2*time.Second {
					a.term.restore()
					os.Exit(130)
				}
				lastInt = time.Now()
			}
			a.canceled.Store(true)
			a.cancel()
			if a.prompts.Load() {
				a.term.restore()
				a.errln()
				os.Exit(130)
			}
		}
	}()
}

func (a *app) close() {
	if a.token != nil {
		a.token.Wipe()
		a.token = nil
	}
	if a.dev != nil {
		_ = a.dev.Close()
		a.dev = nil
	}
	runtime.GC()
}

func (a *app) checkPlatform() error {
	if sandbox.DetectWSL("/", os.Getenv) {
		return newError("use the plugin on a Linux host that is not a WSL guest", "WSL counts as Windows, which v1 of age-plugin-fido2-rk does not support")
	}
	return nil
}

func (a *app) device() (*ctap.Authenticator, error) {
	if a.dev != nil {
		return a.dev, nil
	}
	if err := a.checkPlatform(); err != nil {
		return nil, err
	}
	d, err := ctap.Choose(a.ctx, a.cfg.timeout, a.ui)
	if err != nil {
		return nil, err
	}
	a.dev = d
	a.debugf("device: %s, AAGUID %s, firmware %s", d.Device, d.Info.AAGUIDString(), d.Info.Firmware())
	return d, nil
}

func (a *app) getToken(perms ctap.Permission, touchFollows bool, scan string) (*ctap.Token, error) {
	if a.token != nil && !a.token.Spent() {
		if a.token.Perms&perms != perms {
			return nil, errors.New("internal error: a second token was needed")
		}
		return a.token, nil
	}
	if a.token != nil {
		a.token.Wipe()
		a.token = nil
	}
	d, err := a.device()
	if err != nil {
		return nil, err
	}
	a.prompts.Store(true)
	t, err := d.Token(a.ctx, a.ui, a.cfg.uv, perms, rk.RPID, touchFollows, scan)
	a.prompts.Store(false)
	if err != nil {
		return nil, err
	}
	a.token = t
	return t, nil
}

func (a *app) fingerprintMode() bool {
	if a.dev == nil {
		return false
	}
	m, err := a.dev.Method(a.cfg.uv)
	return err == nil && m == ctap.MethodBuiltin
}

func (a *app) confirm(prompt string) (bool, error) {
	a.prompts.Store(true)
	defer a.prompts.Store(false)
	return a.ui.Confirm(prompt)
}

func credPrefix(id []byte) string {
	n := min(len(id), 3)
	return fmt.Sprintf("%x…", id[:n])
}

func openOutput(path string, force bool) (*os.File, error) {
	if path == "" {
		return nil, nil
	}
	flags := unix.O_CREAT | unix.O_EXCL | unix.O_WRONLY | unix.O_CLOEXEC
	if force {
		flags = unix.O_CREAT | unix.O_TRUNC | unix.O_WRONLY | unix.O_CLOEXEC
	}
	fd, err := unix.Open(path, flags, 0o644)
	if errors.Is(err, unix.EEXIST) {
		return nil, newError("pass --force to overwrite it, or choose another path", "%s already exists", path)
	}
	if err != nil {
		return nil, newError("check the path and its directory's permissions", "cannot create %s: %v", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}
