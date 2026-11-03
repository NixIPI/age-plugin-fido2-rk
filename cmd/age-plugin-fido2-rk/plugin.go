/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/rk"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

type recipient struct {
	a *app
	r *rk.Recipient
}

func (a *app) newRecipient(_ *plugin.Plugin, data []byte) (age.Recipient, error) {
	r, err := rk.ParseRecipientData(data)
	if err != nil {
		return nil, err
	}
	if r.Flags.Kind() == rk.KindSymmetric {
		a.symTotal++
	}
	return &recipient{a: a, r: r}, nil
}

func (r *recipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	s, _, err := r.WrapWithLabels(fileKey)
	return s, err
}

func (r *recipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	if r.r.Flags.Kind() != rk.KindSymmetric {
		s, err := r.r.Wrap(fileKey)
		if err != nil {
			return nil, nil, err
		}
		return []*age.Stanza{s}, r.r.Labels(), nil
	}
	s, err := r.a.wrapSymmetric(r.r, fileKey)
	if err != nil {
		return nil, nil, r.a.pluginError(err)
	}
	return []*age.Stanza{s}, r.r.Labels(), nil
}

func (a *app) wrapSymmetric(r *rk.Recipient, fileKey []byte) (*age.Stanza, error) {
	if err := r.Flags.Check(); err != nil {
		return nil, err
	}
	d, err := a.device()
	if err != nil {
		return nil, err
	}
	a.symIndex++
	name := credPrefix(r.CredID)
	var tok *ctap.Token
	if r.Flags.UV() {
		scan := ""
		if a.symTotal > 1 {
			scan = fmt.Sprintf("[%d/%d] scan your fingerprint to encrypt to %s", a.symIndex, a.symTotal, name)
		}
		if tok, err = a.getToken(ctap.PermGetAssertion, true, scan); err != nil {
			return nil, err
		}
	}
	verify, err := r.Verifier()
	if err != nil {
		return nil, err
	}
	switch {
	case tok != nil && a.fingerprintMode():
	case a.symTotal > 1:
		a.ui.Message(fmt.Sprintf("[%d/%d] touch your key to encrypt to %s", a.symIndex, a.symTotal, name))
	default:
		a.ui.Message("touch your key…")
	}
	salt := make([]byte, rk.SecretSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	req := ctap.AssertionRequest{RPID: rk.RPID, ClientDataHash: assertCDH(), AllowList: [][]byte{r.CredID}, Salts: [][]byte{salt, salt}, Token: tok}
	got, err := d.GetAssertion(a.ctx, req)
	if ctap.IsStatus(err, ctap.StatusNoCredentials) {
		return nil, newError(fmt.Sprintf("plug in the key that holds %s", name), "credential %s is not on %s", name, d.Device)
	}
	if err != nil {
		return nil, err
	}
	defer ctap.WipeAssertions(got)
	as := got[0]
	if as.Err != nil {
		return nil, as.Err
	}
	signed := append(append([]byte{}, as.AuthData.Raw...), req.ClientDataHash...)
	if !bytes.Equal(as.CredID, r.CredID) || !verify(signed, as.Signature) {
		return nil, newError("encrypt with the genuine key; nothing was encrypted", "the assertion is not signed by the recipient's credential (possible rogue device)")
	}
	if as.AuthData.UV() != r.Flags.UV() {
		return nil, newError("check the key's alwaysUv setting", "the key's user verification does not match the recipient's flags")
	}
	if as.User == nil {
		return nil, errors.New("the key did not return the credential's user.id")
	}
	uid, err := rk.ParseUserID(as.User.ID)
	if err != nil {
		return nil, err
	}
	if uid.Flags != r.Flags {
		return nil, newError("use the recipient printed by `age-plugin-fido2-rk recipients`", "the recipient's flags differ from its credential's (tampered recipient)")
	}
	if !as.OutputsEqual() {
		return nil, newError("plug the key in directly, without a hub or adapter you do not trust", "the key returned different outputs for the same salt (possible relay between this computer and the key)")
	}
	var (
		body    []byte
		failure error
	)
	secmem.Do(func() {
		k, err := rk.SymmetricKey(as.Output(0), r.Flags)
		if err != nil {
			failure = err
			return
		}
		body, failure = rk.SealSymmetric(k, fileKey)
		secmem.Zero(k)
	})
	if failure != nil {
		return nil, failure
	}
	return rk.SymmetricStanza(r.Flags.UV(), salt, body), nil
}

type identity struct {
	a  *app
	id *rk.Identity
}

func (a *app) newIdentity(data []byte) (age.Identity, error) {
	id, err := rk.ParseIdentityData(data)
	if err != nil {
		return nil, err
	}
	return &identity{a: a, id: id}, nil
}

type group struct {
	uv      bool
	stanzas []*rk.Stanza
	salts   [][]byte
}

func (g *group) purpose() string {
	if g.uv {
		return "read PIN-protected credentials"
	}
	return "read touch-only credentials"
}

func (i *identity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	fileKey, err := i.a.unwrap(i.id, stanzas)
	if err != nil && !errors.Is(err, age.ErrIncorrectIdentity) {
		return nil, i.a.pluginError(err)
	}
	return fileKey, err
}

func (a *app) unwrap(id *rk.Identity, stanzas []*age.Stanza) ([]byte, error) {
	up, uv := &group{}, &group{uv: true}
	for _, s := range stanzas {
		st, ok := rk.ParseStanza(s, id.ClaimsNative())
		if !ok {
			continue
		}
		g := up
		if st.UV {
			g = uv
		}
		g.stanzas = append(g.stanzas, st)
	}
	if id.Pinned() {
		if id.Flags.UV() {
			up.stanzas = nil
		} else {
			uv.stanzas = nil
		}
	}
	var groups []*group
	for _, g := range []*group{up, uv} {
		if len(g.stanzas) == 0 {
			continue
		}
		fixed := false
		for _, st := range g.stanzas {
			if st.Sym {
				g.salts = append(g.salts, st.Salt)
			} else {
				fixed = true
			}
		}
		if fixed {
			g.salts = append([][]byte{rk.Salt[:]}, g.salts...)
		}
		groups = append(groups, g)
	}
	if len(groups) == 0 {
		return nil, age.ErrIncorrectIdentity
	}
	d, err := a.device()
	if err != nil {
		return nil, err
	}
	var allow [][]byte
	if id.Pinned() {
		allow = [][]byte{id.CredID}
	}
	upFailed := false
	for _, g := range groups {
		n := (len(g.salts) + 1) / 2
		for k := 0; k < n; k++ {
			var tok *ctap.Token
			if g.uv {
				scan := ""
				switch {
				case n > 1:
					scan = fmt.Sprintf("[%d/%d] scan your fingerprint to read fingerprint-protected credentials…", k+1, n)
				case len(groups) > 1:
					scan = "scan your fingerprint to read fingerprint-protected credentials…"
				}
				if tok, err = a.getToken(ctap.PermGetAssertion, true, scan); err != nil {
					return nil, err
				}
			}
			chunk := g.salts[2*k : min(2*k+2, len(g.salts))]
			switch {
			case g.uv && a.fingerprintMode():
			case n > 1:
				a.ui.Message(fmt.Sprintf("[%d/%d] touch your key to %s…", k+1, n, g.purpose()))
			case len(groups) > 1:
				a.ui.Message(fmt.Sprintf("touch your key to %s…", g.purpose()))
			default:
				a.ui.Message("touch your key…")
			}
			got, err := d.GetAssertion(a.ctx, ctap.AssertionRequest{RPID: rk.RPID, ClientDataHash: assertCDH(), AllowList: allow, Salts: chunk, Token: tok})
			if ctap.IsStatus(err, ctap.StatusNoCredentials) {
				if !g.uv {
					upFailed = true
				}
				continue
			}
			if !g.uv && (ctap.IsStatus(err, ctap.StatusPUATRequired) || ctap.IsStatus(err, ctap.StatusOperationDenied)) && d.AlwaysUV() {
				upFailed = true
				continue
			}
			if err != nil {
				return nil, err
			}
			if fileKey := a.tryAssertions(id, g, chunk, got); fileKey != nil {
				return fileKey, nil
			}
			if !g.uv {
				upFailed = true
			}
		}
	}
	if upFailed && d.AlwaysUV() {
		a.ui.Message("a touch-only credential can't be decrypted while the key forces UV (alwaysUv)")
		a.ui.Message("hint:  " + hintText(ctap.HintAlwaysUV, d))
	}
	a.ui.Message(fmt.Sprintf("no credential on %s opens this file", d.Device))
	return nil, age.ErrIncorrectIdentity
}

func (a *app) tryAssertions(id *rk.Identity, g *group, chunk [][]byte, got []*ctap.Assertion) []byte {
	defer ctap.WipeAssertions(got)
	for _, as := range got {
		fileKey := a.tryCredential(id, g, chunk, as)
		as.Wipe()
		if fileKey != nil {
			return fileKey
		}
	}
	return nil
}

func (a *app) tryCredential(id *rk.Identity, g *group, chunk [][]byte, as *ctap.Assertion) []byte {
	if as.Err != nil {
		a.debugf("skipping a credential: %v", as.Err)
		return nil
	}
	if as.User == nil {
		a.debugf("skipping credential %s: no user.id", credPrefix(as.CredID))
		return nil
	}
	uid, err := rk.ParseUserID(as.User.ID)
	if err != nil {
		a.debugf("skipping credential %s: %v", credPrefix(as.CredID), err)
		return nil
	}
	if id.Pinned() && uid.Flags != id.Flags {
		a.ui.Message(fmt.Sprintf("the pinned identity's flags differ from credential %s's; the identity was altered, and the credential was skipped", credPrefix(as.CredID)))
		return nil
	}
	if uid.Flags.UV() != g.uv {
		return nil
	}
	var fileKey []byte
	secmem.Do(func() {
		if uid.Flags.Kind() == rk.KindSymmetric {
			for _, st := range g.stanzas {
				if !st.Sym {
					continue
				}
				for i, s := range chunk {
					if !bytes.Equal(s, st.Salt) {
						continue
					}
					k, err := rk.SymmetricKey(as.Output(i), uid.Flags)
					if err != nil {
						continue
					}
					fk, err := rk.OpenSymmetric(k, st.Body)
					secmem.Zero(k)
					if err == nil {
						fileKey = fk
						return
					}
				}
			}
			return
		}
		if !bytes.Equal(chunk[0], rk.Salt[:]) {
			return
		}
		key, err := rk.DeriveKey(as.Output(0), uid.Flags)
		if err != nil {
			a.debugf("credential %s: %v", credPrefix(as.CredID), err)
			return
		}
		for _, st := range g.stanzas {
			if st.Sym {
				continue
			}
			if fk, err := key.Unwrap(st); err == nil {
				fileKey = fk
				return
			}
		}
	})
	return fileKey
}
