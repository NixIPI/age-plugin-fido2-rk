/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/rk"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

type cred struct {
	c       *ctap.Credential
	uid     rk.UserID
	foreign error
}

func (c *cred) label() string {
	if c.c.User.Name != "" {
		return c.c.User.Name
	}
	return credPrefix(c.c.ID)
}

func (a *app) enumerate(perms ctap.Permission) ([]*cred, error) {
	d, err := a.device()
	if err != nil {
		return nil, err
	}
	scan := ""
	if perms&ctap.PermGetAssertion != 0 {
		scan = "scan your fingerprint to list and read fingerprint-protected credentials…"
	}
	tok, err := a.getToken(perms|ctap.PermCredMgmt, false, scan)
	if err != nil {
		return nil, err
	}
	list, err := d.EnumerateCredentials(a.ctx, tok, rk.RPID)
	if err != nil {
		return nil, err
	}
	out := make([]*cred, 0, len(list))
	for _, c := range list {
		cr := &cred{c: c}
		cr.uid, cr.foreign = rk.ParseUserID(c.User.ID)
		if cr.foreign != nil {
			a.debugf("credential %s is foreign: %v", credPrefix(c.ID), cr.foreign)
		}
		out = append(out, cr)
	}
	return out, nil
}

func labelWidth(creds []*cred) int {
	w := 0
	for _, c := range creds {
		w = max(w, utf8.RuneCountInString(c.label()))
	}
	return w + 2
}

func pad(s string, w int) string {
	return s + strings.Repeat(" ", max(1, w-utf8.RuneCountInString(s)))
}

func (a *app) rederive(creds []*cred) (map[*cred]*rk.Recipient, error) {
	d := a.dev
	out := map[*cred]*rk.Recipient{}
	needUV, needUP := false, false
	for _, c := range creds {
		if c.foreign != nil {
			continue
		}
		if c.uid.Flags.Kind() == rk.KindSymmetric {
			if c.c.PublicKey == nil {
				a.debugf("credential %s: no public key: %v", credPrefix(c.c.ID), c.c.KeyErr)
				continue
			}
			r, err := symmetricRecipient(c.uid.Flags, c.c.ID, c.c.PublicKey)
			if err == nil {
				out[c] = r
			}
			continue
		}
		if c.uid.Flags.UV() {
			needUV = true
		} else {
			needUP = true
		}
	}
	type pass struct {
		uv  bool
		msg string
	}
	var passes []pass
	if needUV {
		passes = append(passes, pass{true, "read PIN-protected credentials"})
	}
	if needUP {
		passes = append(passes, pass{false, "read touch-only credentials"})
	}
	fingerprint := a.fingerprintMode()
	for i, p := range passes {
		switch {
		case p.uv && fingerprint:
		case fingerprint && len(passes) > 1:
			a.ui.Message(fmt.Sprintf("touch your key to %s…", p.msg))
		case len(passes) > 1:
			a.ui.Message(fmt.Sprintf("[%d/%d] touch your key to %s…", i+1, len(passes), p.msg))
		default:
			a.ui.Message("touch your key…")
		}
		req := ctap.AssertionRequest{RPID: rk.RPID, ClientDataHash: assertCDH(), Salts: [][]byte{rk.Salt[:]}}
		if p.uv {
			tok, err := a.getToken(ctap.PermGetAssertion, true, "")
			if err != nil {
				return nil, err
			}
			req.Token = tok
		}
		got, err := d.GetAssertion(a.ctx, req)
		if ctap.IsStatus(err, ctap.StatusNoCredentials) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, as := range got {
			for _, c := range creds {
				if c.foreign != nil || !bytes.Equal(c.c.ID, as.CredID) || c.uid.Flags.UV() != p.uv || as.Err != nil {
					continue
				}
				secmem.Do(func() {
					key, err := rk.DeriveKey(as.Output(0), c.uid.Flags)
					if err == nil {
						if r, err := key.Recipient(); err == nil {
							out[c] = r
						}
					}
				})
			}
			as.Wipe()
		}
	}
	return out, nil
}

func cmdRecipients(a *app, args []string) error {
	fs := newFlags("recipients")
	native := fs.Bool("native", false, "")
	expect := fs.Bool("expect", false, "")
	outPath, force := outputFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 && !*expect {
		return usage("recipients takes no arguments without --expect")
	}
	out, err := openOutput(*outPath, *force)
	if err != nil {
		return err
	}
	if out != nil {
		defer func() { _ = out.Close() }()
	}
	a.restrict()
	var expected *expectation
	if *expect {
		if expected, err = loadExpected(fs.Args(), a.stderr); err != nil {
			return err
		}
	}
	creds, err := a.enumerate(ctap.PermGetAssertion)
	if err != nil {
		return err
	}
	recs, err := a.rederive(creds)
	if err != nil {
		return err
	}
	w := labelWidth(creds)
	for _, c := range creds {
		if c.foreign != nil {
			a.errf("%sforeign credential, not decoded\n", pad(credPrefix(c.c.ID), w))
			continue
		}
		r, ok := recs[c]
		if !ok {
			a.errf("%snot rederived: the key returned no output for it\n", pad(c.label(), w))
			continue
		}
		shown := r.String()
		if *native {
			n, err := r.Native()
			if err != nil {
				a.errf("%sskipped: no native recipient (%s)\n", pad(c.label(), w), nativeReason(c.uid.Flags))
				continue
			}
			shown = n
		}
		mark := "not attestation-checked: compare with a recipient you published, or use --expect"
		if expected != nil {
			mark = expected.mark(r)
		}
		a.errf("%s%s\n", pad(c.label(), w), mark)
		a.outln("  " + rk.Fingerprint(shown))
		a.outln("  " + shown)
		if out != nil {
			if _, err := fmt.Fprintln(out, shown); err != nil {
				return err
			}
		}
	}
	if out != nil {
		a.errf("wrote public recipients to %s\n", *outPath)
	}
	return nil
}

func nativeReason(f rk.Flags) string {
	switch {
	case f.Kind() == rk.KindSymmetric:
		return "symmetric"
	case !f.UV():
		return "--no-uv"
	}
	return f.Kind().Name()
}

func cmdPinnedIdentities(a *app, args []string) error {
	fs := newFlags("pinned-identities")
	outPath, force := outputFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usage("pinned-identities takes no arguments")
	}
	out, err := openOutput(*outPath, *force)
	if err != nil {
		return err
	}
	if out != nil {
		defer func() { _ = out.Close() }()
	}
	a.restrict()
	creds, err := a.enumerate(0)
	if err != nil {
		return err
	}
	w := labelWidth(creds)
	for _, c := range creds {
		if c.foreign != nil {
			a.errf("%sforeign credential, not decoded\n", pad(credPrefix(c.c.ID), w))
			continue
		}
		f := c.uid.Flags
		id, err := rk.PinnedIdentity(f, c.c.ID, f.UV() && f.Kind().HasNative())
		if err != nil {
			a.errf("%s%v\n", pad(c.label(), w), err)
			continue
		}
		a.errf("%s", pad(c.label(), w))
		a.outln(id.String())
		if out != nil {
			if _, err := fmt.Fprintln(out, id.String()); err != nil {
				return err
			}
		}
	}
	return nil
}

func credentialAge(created, now time.Time) string {
	days := int(now.Sub(created).Hours() / 24)
	if days < 31 {
		return fmt.Sprintf("%dd", max(days, 0))
	}
	months := (now.Year()-created.Year())*12 + int(now.Month()-created.Month())
	if now.Day() < created.Day() {
		months--
	}
	if months < 12 {
		return fmt.Sprintf("%dm", max(months, 1))
	}
	return fmt.Sprintf("%dy %dm", months/12, months%12)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func cmdList(a *app, args []string) error {
	fs := newFlags("list")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usage("list takes no arguments")
	}
	a.restrict()
	creds, err := a.enumerate(0)
	if err != nil {
		return err
	}
	lw := max(9, labelWidth(creds)-2) + 2
	now := time.Now()
	a.outf("%s%-12s%-7s%-5s%-8s%-16s%-10s%s\n", pad("LABEL", lw), "CREATED", "AGE", "UV", "KEM", "PLATFORMS", "ATTESTED", "CRED-ID")
	var foreign []*cred
	for _, c := range creds {
		if c.foreign != nil {
			foreign = append(foreign, c)
			continue
		}
		label := c.c.User.Name
		if label == "" {
			label = "-"
		}
		f := c.uid.Flags
		created := c.uid.Created()
		a.outf("%s%-12s%-7s%-5s%-8s%-16s%-10s%s\n", pad(label, lw), created.Format(time.DateOnly), credentialAge(created, now), yesNo(f.UV()), f.Kind().Token(), f.PlatformSet(), yesNo(f.Attested()), credPrefix(c.c.ID))
	}
	for _, c := range foreign {
		a.outf("foreign credential %s (not created by this version of the plugin)\n", credPrefix(c.c.ID))
	}
	if r := a.dev.Info.RemainingDiscCreds; r != nil {
		a.outf("%d slots free\n", *r)
	}
	return nil
}

func cmdDelete(a *app, args []string) error {
	fs := newFlags("delete")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usage("delete takes one LABEL or CREDENTIAL-ID-PREFIX")
	}
	target := fs.Arg(0)
	a.restrict()
	creds, err := a.enumerate(0)
	if err != nil {
		return err
	}
	var matches []*cred
	for _, c := range creds {
		if c.foreign == nil && c.c.User.Name != "" && c.c.User.Name == target {
			matches = []*cred{c}
			break
		}
	}
	if len(matches) == 0 {
		prefix := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(target, "…"), "..."))
		if _, err := hex.DecodeString(prefix + strings.Repeat("0", len(prefix)%2)); err == nil && prefix != "" {
			for _, c := range creds {
				if strings.HasPrefix(hex.EncodeToString(c.c.ID), prefix) {
					matches = append(matches, c)
				}
			}
		}
	}
	switch len(matches) {
	case 0:
		return newError("see the labels and prefixes with `age-plugin-fido2-rk list`", "no credential labeled or prefixed %q on %s", target, a.dev.Device.Name())
	case 1:
	default:
		names := make([]string, 0, len(matches))
		for _, c := range matches {
			names = append(names, hex.EncodeToString(c.c.ID[:min(len(c.c.ID), 6)])+"…")
		}
		return newError("give a longer prefix", "%q matches %d credentials: %s", target, len(matches), strings.Join(names, ", "))
	}
	c := matches[0]
	name := c.c.User.DisplayName
	if name == "" {
		name = c.label()
	}
	ok, err := a.confirm(fmt.Sprintf("delete %q? files encrypted only to it become unrecoverable", name))
	if err != nil {
		return err
	}
	if !ok {
		return ctap.ErrDeclined
	}
	if err := a.dev.DeleteCredential(a.ctx, a.token, c.c.ID); err != nil {
		return err
	}
	a.errln("✓ deleted")
	return nil
}

func cmdDevices(a *app, args []string) error {
	fs := newFlags("devices")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usage("devices takes no arguments")
	}
	a.restrict()
	if err := a.checkPlatform(); err != nil {
		return err
	}
	cands, err := ctap.Discover(a.ctx, a.cfg.timeout)
	if err != nil {
		return err
	}
	if len(cands) == 0 {
		return ctap.NoDeviceError(nil)
	}
	usable := 0
	for _, c := range cands {
		if c.Usable() {
			usable++
		}
	}
	for _, c := range cands {
		fields := []string{c.Device.Path, c.Device.Name()}
		if c.Info != nil {
			if fw := c.Info.Firmware(); fw != "" {
				fields = append(fields, "fw "+fw)
			}
			var caps []string
			if v, _ := c.Info.Option("rk"); v {
				caps = append(caps, "rk")
			}
			for _, e := range []string{"hmac-secret", "hmac-secret-mc"} {
				if c.Info.HasExtension(e) {
					caps = append(caps, e)
				}
			}
			if len(caps) > 0 {
				fields = append(fields, strings.Join(caps, " "))
			}
			fields = append(fields, uvState(c.Info))
			if r := c.Info.RemainingDiscCreds; r != nil {
				fields = append(fields, fmt.Sprintf("%d slots free", *r))
			}
		}
		switch {
		case !c.Usable():
			fields = append(fields, "✗ "+c.Reason)
		case usable == 1:
			fields = append(fields, "← selected")
		default:
			fields = append(fields, "← usable (touch to choose)")
		}
		a.outln(strings.Join(fields, "   "))
	}
	return nil
}

func uvState(info *ctap.Info) string {
	pin, _ := info.Option("clientPin")
	uv, capable := info.Option("uv")
	var s []string
	if pin {
		s = append(s, "PIN set")
	} else {
		s = append(s, "no PIN")
	}
	switch {
	case uv:
		s = append(s, "fingerprint enrolled")
	case capable:
		s = append(s, "no fingerprint enrolled")
	}
	return strings.Join(s, ", ")
}

func cmdIdentity(a *app, args []string) error {
	fs := newFlags("identity")
	native := fs.Bool("native", false, "")
	outPath, force := outputFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return usage("identity takes no arguments")
	}
	out, err := openOutput(*outPath, *force)
	if err != nil {
		return err
	}
	a.restrict()
	id := rk.EmptyIdentity
	if *native {
		id = rk.NativeIdentity
	}
	a.outln(id)
	if out != nil {
		defer func() { _ = out.Close() }()
		if _, err := io.WriteString(out, id+"\n"); err != nil {
			return err
		}
	}
	return nil
}
