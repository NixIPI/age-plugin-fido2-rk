/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"errors"
	"fmt"
	"strings"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/attest"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
)

type userError struct {
	msg  string
	hint string
	err  error
}

func (e *userError) Error() string { return e.msg }
func (e *userError) Unwrap() error { return e.err }

func newError(hint, format string, args ...any) *userError {
	return &userError{msg: fmt.Sprintf(format, args...), hint: hint}
}

type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func usage(format string, args ...any) error { return &usageError{msg: fmt.Sprintf(format, args...)} }

func isYubiKey(a *ctap.Authenticator) bool {
	return a != nil && strings.HasPrefix(a.Device.Product, "Yubico ")
}

func hintText(kind ctap.HintKind, a *ctap.Authenticator) string {
	yubico := isYubiKey(a)
	dev := "<device>"
	if a != nil {
		dev = a.Device.Path
	}
	pick := func(y, other string) string {
		if yubico {
			return y
		}
		return other
	}
	switch kind {
	case ctap.HintSetPIN:
		h := pick("set a PIN with `ykman fido access change-pin`", "set a PIN with `fido2-token -S "+dev+"`")
		if a != nil {
			if _, capable := a.BuiltinUV(); capable {
				h += pick(", then enroll a fingerprint with `ykman fido fingerprints add`", ", then enroll a fingerprint with your key's vendor tool")
			}
		}
		return h
	case ctap.HintEnrollFingerprint:
		return pick("enroll a fingerprint with `ykman fido fingerprints add`", "enroll a fingerprint with your key's vendor tool")
	case ctap.HintAlwaysUV:
		return pick("turn off alwaysUv with `ykman fido config toggle-always-uv`", "turn off alwaysUv with your key's vendor tool")
	case ctap.HintListCredentials:
		return pick("age-plugin-fido2-rk list / delete, or ykman fido credentials list", "age-plugin-fido2-rk list / delete, or fido2-token -L -k age-plugin-fido2-rk "+dev)
	case ctap.HintReplug:
		return "unplug the key and plug it back in, then try again"
	case ctap.HintPluginKey:
		return "plug in a FIDO2 security key, or set FIDO2_TOKEN to its /dev/hidraw path"
	case ctap.HintNoTerminal:
		return "run it from a terminal, or with a client that supports plugin PIN requests"
	case ctap.HintUVMode:
		return "set AGE_FIDO2_RK_UV to auto or pin"
	case ctap.HintTouchOrWait:
		return "touch the key once, or wait about 30 seconds"
	}
	return ""
}

func describe(err error, a *ctap.Authenticator) (msg, hint string) {
	var ue *userError
	var p *ctap.Problem
	var ae *attest.Error
	switch {
	case errors.As(err, &ue):
		msg, hint = ue.msg, ue.hint
	case errors.As(err, &p):
		msg, hint = p.Msg, hintText(p.Hint, a)
	case errors.As(err, &ae):
		msg = ae.Error() + "; the new credential was deleted (possible counterfeit device)"
		hint = "if this is a genuine key from another vendor, pass --attestation-roots FILE; to skip the check, pass --no-attestation"
	case errors.Is(err, ctap.ErrBusy):
		msg, hint = "key is still busy with an interrupted request; touch it once to clear it, or wait ~30s", hintText(ctap.HintTouchOrWait, a)
	case errors.Is(err, ctap.ErrTimeout), ctap.IsStatus(err, ctap.StatusUserActionTimeout), ctap.IsStatus(err, ctap.StatusActionTimeout):
		msg, hint = "timed out waiting for touch", "run it again and touch the key when asked, or raise AGE_FIDO2_RK_TIMEOUT"
	case errors.Is(err, ctap.ErrMalformed):
		msg, hint = "the key sent a malformed response: "+err.Error(), "replug the key; if it persists, the device may not be a genuine authenticator"
	default:
		msg = err.Error()
	}
	if hint == "" {
		hint = "run it again with AGE_FIDO2_RK_DEBUG=1 for details"
	}
	return msg, hint
}
