/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"filippo.io/age/plugin"

	"github.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"github.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

type pluginUI struct {
	p *plugin.Plugin
}

func (u *pluginUI) Message(msg string) {
	_ = u.p.DisplayMessage(msg)
}

func (u *pluginUI) PIN(pp ctap.PINPrompt) (*secmem.Buf, error) {
	prompt := "enter PIN for " + pp.Device.Name()
	if pp.TouchFollows {
		prompt += ", then touch it"
	}
	var (
		buf     *secmem.Buf
		failure error
	)
	secmem.Do(func() {
		v, err := u.p.RequestValue(prompt, true)
		if err != nil {
			failure = ctap.ErrNoPrompt
			return
		}
		if v == "" {
			failure = ctap.ErrDeclined
			return
		}
		buf, failure = secmem.Copy([]byte(v))
	})
	return buf, failure
}

func (u *pluginUI) Confirm(prompt string) (bool, error) {
	ok, err := u.p.Confirm(prompt, "yes", "no")
	if err != nil {
		return false, newError("use a client that supports plugin confirmations", "confirmation required but the client cannot ask")
	}
	return ok, nil
}
