/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"context"
	"errors"
	"fmt"
)

const (
	maxPINPrompts      = 2
	confirmThreshold   = 3
	resetWarnThreshold = 2
	resetWarning       = "a blocked FIDO PIN can only be fixed by a reset, which destroys every credential and every file encrypted only to them"
)

type UVMode string

const (
	UVAuto    UVMode = "auto"
	UVPIN     UVMode = "pin"
	UVBuiltin UVMode = "builtin"
)

func ParseUVMode(s string) (UVMode, error) {
	switch UVMode(s) {
	case "", UVAuto:
		return UVAuto, nil
	case UVPIN, UVBuiltin:
		return UVMode(s), nil
	}
	return "", fmt.Errorf("AGE_FIDO2_RK_UV must be auto, pin or builtin, not %q", s)
}

type Method int

const (
	MethodPIN Method = iota
	MethodBuiltin
)

func (a *Authenticator) PINSet() bool {
	v, _ := a.Info.Option("clientPin")
	return v
}

func (a *Authenticator) BuiltinUV() (configured, capable bool) {
	v, ok := a.Info.Option("uv")
	return v, ok
}

func (a *Authenticator) AlwaysUV() bool {
	v, _ := a.Info.Option("alwaysUv")
	return v
}

func (a *Authenticator) Method(mode UVMode) (Method, error) {
	configured, capable := a.BuiltinUV()
	switch mode {
	case UVBuiltin:
		if !capable {
			return 0, &Problem{Msg: fmt.Sprintf("AGE_FIDO2_RK_UV=builtin, but %s has no built-in user verification", a.Device.Name()), Hint: HintUVMode}
		}
		if !configured {
			return 0, &Problem{Msg: fmt.Sprintf("%s has no fingerprint enrolled", a.Device.Name()), Hint: HintEnrollFingerprint}
		}
		return MethodBuiltin, nil
	case UVPIN:
		if !a.PINSet() {
			return 0, &Problem{Msg: fmt.Sprintf("%s has no PIN set", a.Device.Name()), Hint: HintSetPIN}
		}
		return MethodPIN, nil
	}
	if configured {
		return MethodBuiltin, nil
	}
	if !a.PINSet() {
		if capable {
			return 0, &Problem{Msg: fmt.Sprintf("%s has no PIN set and no fingerprint enrolled", a.Device.Name()), Hint: HintSetPIN}
		}
		return 0, &Problem{Msg: fmt.Sprintf("%s has no PIN set", a.Device.Name()), Hint: HintSetPIN}
	}
	return MethodPIN, nil
}

func (a *Authenticator) Token(ctx context.Context, ui UI, mode UVMode, perms Permission, rpID string, touchFollows bool, scan string) (*Token, error) {
	method, err := a.Method(mode)
	if err != nil {
		return nil, err
	}
	if method == MethodBuiltin {
		t, err := a.fingerprintToken(ctx, ui, perms, rpID, scan)
		if !errors.Is(err, errUVBlocked) {
			return t, err
		}
		ui.Message("fingerprint locked after too many failed attempts; enter the key's PIN to unlock")
	}
	return a.pinToken(ctx, ui, perms, rpID, touchFollows)
}

var errUVBlocked = errors.New("built-in user verification blocked")

func (a *Authenticator) fingerprintToken(ctx context.Context, ui UI, perms Permission, rpID string, scan string) (*Token, error) {
	if scan == "" {
		scan = "scan your fingerprint…"
	}
	for {
		ui.Message(scan)
		t, err := a.TokenWithUV(ctx, perms, rpID)
		switch {
		case err == nil:
			return t, nil
		case IsStatus(err, StatusUVInvalid):
			left, rerr := a.UVRetries(ctx)
			if rerr != nil {
				return nil, rerr
			}
			if left == 0 {
				return nil, errUVBlocked
			}
			ui.Message(fmt.Sprintf("fingerprint not recognized (%d %s left)", left, plural(left, "try", "tries")))
		case IsStatus(err, StatusUVBlocked):
			return nil, errUVBlocked
		case IsStatus(err, StatusUserActionTimeout), IsStatus(err, StatusActionTimeout), errors.Is(err, ErrTimeout):
			return nil, &Problem{Msg: "timed out waiting for your fingerprint", Err: ErrTimeout}
		default:
			return nil, err
		}
	}
}

func (a *Authenticator) pinToken(ctx context.Context, ui UI, perms Permission, rpID string, touchFollows bool) (*Token, error) {
	if !a.PINSet() {
		return nil, &Problem{Msg: fmt.Sprintf("%s has no PIN set", a.Device.Name()), Hint: HintSetPIN}
	}
	retries, powerCycle, err := a.PINRetries(ctx)
	if err != nil {
		return nil, err
	}
	if powerCycle {
		return nil, &Problem{Msg: "replug your key; it blocks PIN entry after 3 wrong attempts", Hint: HintReplug}
	}
	for prompt := 0; ; prompt++ {
		if retries == 0 {
			return nil, &Problem{Msg: fmt.Sprintf("the PIN of %s is blocked; only a FIDO reset clears it, which destroys every credential on it", a.Device.Name())}
		}
		if retries <= confirmThreshold {
			msg := fmt.Sprintf("%d PIN %s left before the key's PIN locks for good", retries, plural(retries, "try", "tries"))
			if retries <= resetWarnThreshold {
				msg += "; " + resetWarning
			}
			ui.Message(msg)
			ok, err := ui.Confirm("confirm another PIN attempt?")
			if err != nil {
				return nil, err
			}
			if !ok {
				return nil, ErrDeclined
			}
		}
		pin, err := ui.PIN(PINPrompt{Device: a.Device, TouchFollows: touchFollows})
		if err != nil {
			return nil, err
		}
		t, err := a.TokenWithPIN(ctx, pin.Bytes(), perms, rpID)
		pin.Wipe()
		switch {
		case err == nil:
			return t, nil
		case IsStatus(err, StatusPINInvalid):
			left, _, rerr := a.PINRetries(ctx)
			if rerr != nil {
				return nil, rerr
			}
			retries = left
			msg := fmt.Sprintf("wrong PIN (%d %s left)", left, plural(left, "try", "tries"))
			if left <= resetWarnThreshold {
				msg += "; " + resetWarning
			}
			if prompt+1 >= maxPINPrompts {
				return nil, &Problem{Msg: msg, Err: err}
			}
			ui.Message(msg)
		case IsStatus(err, StatusPINAuthBlocked):
			return nil, &Problem{Msg: "replug your key; it blocks PIN entry after 3 wrong attempts", Hint: HintReplug, Err: err}
		case IsStatus(err, StatusPINBlocked):
			return nil, &Problem{Msg: fmt.Sprintf("the PIN of %s is blocked; only a FIDO reset clears it, which destroys every credential on it", a.Device.Name()), Err: err}
		case IsStatus(err, StatusPINPolicyViolation):
			return nil, &Problem{Msg: "the key rejected the PIN's format", Err: err}
		default:
			return nil, err
		}
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
