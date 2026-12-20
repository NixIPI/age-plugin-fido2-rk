/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

type HintKind int

const (
	HintNone HintKind = iota
	HintSetPIN
	HintEnrollFingerprint
	HintReplug
	HintAlwaysUV
	HintListCredentials
	HintPluginKey
	HintTouchOrWait
	HintNoTerminal
	HintUVMode
)

type Problem struct {
	Msg  string
	Hint HintKind
	Arg  string
	Err  error
}

func (p *Problem) Error() string { return p.Msg }
func (p *Problem) Unwrap() error { return p.Err }

var (
	ErrNoPrompt = &Problem{Msg: "PIN required but no terminal", Hint: HintNoTerminal}
	ErrDeclined = errors.New("declined")
)

type PINPrompt struct {
	Device       Device
	TouchFollows bool
}

type UI interface {
	Message(msg string)
	PIN(p PINPrompt) (*secmem.Buf, error)
	Confirm(prompt string) (bool, error)
}

type Candidate struct {
	Device Device
	Info   *Info
	Reason string
}

func (c Candidate) Usable() bool { return c.Reason == "" && c.Info != nil }

func Requirements(info *Info) string {
	var missing []string
	if !info.HasVersion("FIDO_2_1") {
		if info.HasVersion("FIDO_2_1_PRE") {
			return "reports only FIDO_2_1_PRE; FIDO_2_1 is required"
		}
		return "does not report FIDO_2_1"
	}
	if !info.HasPinProtocol2() {
		missing = append(missing, "PIN/UV auth protocol 2")
	}
	for _, opt := range []string{"rk", "credMgmt", "pinUvAuthToken"} {
		if v, _ := info.Option(opt); !v {
			missing = append(missing, "the "+opt+" option")
		}
	}
	for _, ext := range []string{"hmac-secret", "credProtect"} {
		if !info.HasExtension(ext) {
			missing = append(missing, "the "+ext+" extension")
		}
	}
	if len(missing) > 0 {
		return "lacks " + strings.Join(missing, ", ")
	}
	return ""
}

func Discover(ctx context.Context, timeout time.Duration) ([]Candidate, error) {
	devs, err := Enumerate()
	if err != nil {
		return nil, err
	}
	out := make([]Candidate, 0, len(devs))
	for _, d := range devs {
		c := Candidate{Device: d}
		a, err := Open(ctx, d, timeout)
		if err != nil {
			c.Reason = "did not answer: " + err.Error()
		} else {
			c.Info = a.Info
			c.Reason = Requirements(a.Info)
			_ = a.Close()
		}
		Debugf("select: %s: %s", d, map[bool]string{true: "usable", false: c.Reason}[c.Reason == ""])
		out = append(out, c)
	}
	return out, nil
}

func NoDeviceError(cands []Candidate) error {
	if len(cands) == 0 {
		return &Problem{Msg: "no FIDO security key found", Hint: HintPluginKey}
	}
	lines := []string{"no usable FIDO security key found:"}
	for _, c := range cands {
		lines = append(lines, fmt.Sprintf("  %s: %s", c.Device, c.Reason))
	}
	return &Problem{Msg: strings.Join(lines, "\n"), Hint: HintPluginKey}
}

func Choose(ctx context.Context, timeout time.Duration, ui UI) (*Authenticator, error) {
	cands, err := Discover(ctx, timeout)
	if err != nil {
		return nil, err
	}
	var usable []Device
	for _, c := range cands {
		if c.Usable() {
			usable = append(usable, c.Device)
		}
	}
	switch len(usable) {
	case 0:
		return nil, NoDeviceError(cands)
	case 1:
		a, err := Open(ctx, usable[0], timeout)
		if err != nil {
			return nil, err
		}
		ui.Message("using " + a.Device.String())
		return a, nil
	}
	ui.Message(fmt.Sprintf("%d keys found; touch the key you want to use…", len(usable)))
	a, err := selectByTouch(ctx, usable, timeout)
	if err != nil {
		return nil, err
	}
	ui.Message("using " + a.Device.String())
	return a, nil
}

func selectByTouch(ctx context.Context, devs []Device, timeout time.Duration) (*Authenticator, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		err error
	}
	var (
		mu     sync.Mutex
		chosen *Authenticator
		wg     sync.WaitGroup
		errs   = make(chan result, len(devs))
	)
	for _, d := range devs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := Open(ctx, d, timeout)
			if err != nil {
				errs <- result{err: err}
				return
			}
			err = a.Select(ctx)
			mu.Lock()
			if err == nil && chosen == nil {
				chosen = a
				mu.Unlock()
				cancel()
				return
			}
			mu.Unlock()
			_ = a.Close()
			errs <- result{err: err}
		}()
	}
	wg.Wait()
	close(errs)
	if chosen != nil {
		return chosen, nil
	}
	for r := range errs {
		if errors.Is(r.err, ErrTimeout) {
			return nil, &Problem{Msg: "timed out waiting for touch", Err: ErrTimeout}
		}
	}
	if ctx.Err() != nil {
		return nil, ErrCanceled
	}
	return nil, &Problem{Msg: "no key was touched", Hint: HintPluginKey}
}
