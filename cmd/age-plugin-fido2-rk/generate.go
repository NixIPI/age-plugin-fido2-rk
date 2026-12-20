/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nixipi/age-plugin-fido2-rk/internal/attest"
	"github.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"github.com/nixipi/age-plugin-fido2-rk/internal/rk"
	"github.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

type generateOpts struct {
	name, displayName, kem, roots string
	symmetric, noUV, native       bool
	identity, noAttestation       bool
	nameSet, displaySet, kemSet   bool
	output                        string
	force                         bool
}

func parseGenerate(args []string) (*generateOpts, error) {
	fs := newFlags("generate")
	o := &generateOpts{}
	fs.StringVar(&o.name, "name", "", "")
	fs.StringVar(&o.displayName, "display-name", "", "")
	fs.StringVar(&o.kem, "kem", "mlkem1024p384", "")
	fs.StringVar(&o.roots, "attestation-roots", "", "")
	fs.BoolVar(&o.symmetric, "symmetric", false, "")
	fs.BoolVar(&o.noUV, "no-uv", false, "")
	fs.BoolVar(&o.native, "native", false, "")
	fs.BoolVar(&o.identity, "identity", false, "")
	fs.BoolVar(&o.noAttestation, "no-attestation", false, "")
	out, force := outputFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, usage("generate takes no arguments, got %q", fs.Arg(0))
	}
	o.output, o.force = *out, *force
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	o.nameSet, o.displaySet, o.kemSet = set["name"], set["display-name"], set["kem"]
	return o, nil
}

func (o *generateOpts) flags() (rk.Flags, error) {
	kind := rk.KindSymmetric
	if !o.symmetric {
		k, err := rk.ParseKEM(o.kem)
		if err != nil {
			return 0, usage("%v", err)
		}
		kind = k
	}
	if o.symmetric && (o.kemSet || o.native) {
		return 0, newError("drop --kem and --native, or drop --symmetric", "--symmetric can't be combined with --kem or --native; a symmetric credential has no KEM")
	}
	f := rk.Flags(kind)
	if !o.noUV {
		f |= rk.FlagUV
	}
	if !o.noAttestation {
		f |= rk.FlagAttested
	}
	if o.native && (!f.UV() || !kind.HasNative()) {
		return 0, newError("use --kem mlkem768x25519 or --kem x25519 without --no-uv for a native recipient", "--native needs a UV credential of kind mlkem768x25519 or x25519")
	}
	return f, nil
}

const displayNote = "              (changeable with --display-name or ykman; keeping the details after the label is recommended)"

func cmdGenerate(a *app, args []string) error {
	o, err := parseGenerate(args)
	if err != nil {
		return err
	}
	flags, err := o.flags()
	if err != nil {
		return err
	}
	if o.nameSet {
		if err := rk.CheckLabel(o.name); err != nil {
			return newError("choose a label of at most 25 bytes of printable UTF-8", "%v", err)
		}
	}
	if o.displaySet {
		if err := rk.CheckDisplayName(o.displayName); err != nil {
			return newError("choose a display name of at most 64 bytes of printable UTF-8", "%v", err)
		}
	}
	var rootsPEM []byte
	if o.roots != "" {
		if rootsPEM, err = os.ReadFile(o.roots); err != nil {
			return newError("check the path given to --attestation-roots", "cannot read %s: %v", o.roots, err)
		}
	}
	verifier, err := attest.NewVerifier(rootsPEM)
	if err != nil {
		return newError("pass a PEM file of root certificates", "%v", err)
	}
	out, err := openOutput(o.output, o.force)
	if err != nil {
		return err
	}
	if out != nil {
		defer func() { _ = out.Close() }()
	}
	a.restrict()

	if !o.nameSet && a.term.available() {
		a.prompts.Store(true)
		line, err := a.term.ask("label (optional, up to 25 bytes): ")
		a.prompts.Store(false)
		if err != nil {
			return err
		}
		o.name = strings.TrimRight(line, "\r")
		if o.name != "" {
			if err := rk.CheckLabel(o.name); err != nil {
				return newError("choose a label of at most 25 bytes of printable UTF-8", "%v", err)
			}
		}
	}
	if o.noUV {
		a.errln("warning: --no-uv means anyone holding this key can decrypt with a touch alone")
		a.errln("         a touch is still needed: a YubiKey 5 (firmware 5.8.0) refuses hmac-secret")
		a.errln("         without one; other keys may differ")
		ok, err := a.confirm("continue?")
		if err != nil {
			return err
		}
		if !ok {
			return ctap.ErrDeclined
		}
	}

	d, err := a.device()
	if err != nil {
		return err
	}
	if err := checkDeviceForGenerate(d, a.cfg.uv, o.noUV); err != nil {
		return err
	}
	display := rk.DisplayName(o.name, flags)
	if o.displaySet {
		display = o.displayName
	}
	a.errf("display name: %q\n%s\n", display, displayNote)

	useMC := flags.UV() && flags.Kind() != rk.KindSymmetric && d.Info.HasExtension("hmac-secret-mc")
	twoSteps := flags.Kind() != rk.KindSymmetric && !useMC
	scan := ""
	if twoSteps {
		scan = "[1/2] scan your fingerprint to create the credential…"
	}
	tok, err := a.getToken(ctap.PermMakeCredential|ctap.PermCredMgmt, true, scan)
	if err != nil {
		return err
	}
	if o.name != "" {
		if err := checkLabelFree(a, d, tok, o.name); err != nil {
			return err
		}
	}

	uid, err := rk.NewUserID(flags, time.Now(), rand.Reader)
	if err != nil {
		return err
	}
	uidBytes := uid.Bytes()
	cdh := sha256.Sum256(append([]byte("age-plugin-fido2-rk/v1/attest"), uidBytes...))
	fingerprint := a.fingerprintMode()
	switch {
	case fingerprint:
	case twoSteps:
		a.ui.Message("[1/2] touch your key to create the credential…")
	default:
		a.ui.Message("touch your key…")
	}
	req := ctap.MakeCredentialRequest{
		ClientDataHash: cdh[:],
		User:           ctap.User{ID: uidBytes, Name: o.name, DisplayName: display},
		Algs:           []int{-7, -8, -35},
		CredProtect:    3,
		Token:          tok,
	}
	if !flags.UV() {
		req.CredProtect = 1
	}
	if useMC {
		req.MCSalt = rk.Salt[:]
	}
	at, err := d.MakeCredential(a.ctx, rk.RPID, rk.RPName, req)
	if err != nil {
		if at != nil && at.AuthData != nil {
			deleteCreated(a, d, at.AuthData.CredID)
		}
		if ctap.IsStatus(err, ctap.StatusKeyStoreFull) {
			return &ctap.Problem{Msg: "no free resident-credential slots on " + d.Device.Name(), Hint: ctap.HintListCredentials}
		}
		return err
	}
	defer at.Wipe()
	credID := at.AuthData.CredID

	attLine := "attestation: skipped (--no-attestation)"
	if !o.noAttestation {
		name, err := verifier.Verify(at, flags.UV())
		if err != nil {
			deleteCreated(a, d, credID)
			return err
		}
		attLine = "attestation: " + name
		if fw := d.Info.Firmware(); fw != "" {
			attLine += " (fw " + fw + ")"
		}
		attLine += " ✓"
	}

	created := func(err error) error {
		var ue *userError
		if errors.As(err, &ue) {
			return err
		}
		msg, _ := describe(err, d)
		return newError("run `age-plugin-fido2-rk recipients` to get its recipient", "%s; credential created", msg)
	}

	var recipient *rk.Recipient
	if flags.Kind() == rk.KindSymmetric {
		recipient, err = symmetricRecipient(flags, credID, at.AuthData.CredKey)
		if err != nil {
			return created(err)
		}
	} else {
		var h *secmem.Buf
		if useMC {
			if at.MCOutputs == nil {
				deleteCreated(a, d, credID)
				return errors.New("the key advertises hmac-secret-mc but returned no output; the new credential was deleted")
			}
			if !equalHalves(at.MCOutputs.Bytes()) {
				deleteCreated(a, d, credID)
				return relayError()
			}
			h, err = secmem.Copy(at.MCOutputs.Bytes()[:32])
		} else {
			var next *ctap.Token
			purpose := "[2/2] touch your key to derive the touch-only key…"
			if flags.UV() {
				purpose = "[2/2] touch your key to derive the key…"
				if next, err = a.getToken(ctap.PermGetAssertion, true, "[2/2] scan your fingerprint to derive the key…"); err != nil {
					return created(err)
				}
			}
			if !flags.UV() || !fingerprint {
				a.ui.Message(purpose)
			}
			h, err = followUp(a, d, next, at, flags)
			if errors.Is(err, errRelay) {
				deleteCreated(a, d, credID)
				return relayError()
			}
		}
		if err != nil {
			return created(err)
		}
		var derr error
		secmem.Do(func() {
			var key *rk.Key
			if key, derr = rk.DeriveKey(h.Bytes(), flags); derr == nil {
				recipient, derr = key.Recipient()
			}
		})
		h.Wipe()
		if derr != nil {
			return created(derr)
		}
	}
	a.errln(attLine)

	slots := ""
	if err := d.Refresh(a.ctx); err == nil && d.Info.RemainingDiscCreds != nil {
		slots = fmt.Sprintf(" (%d slots left)", *d.Info.RemainingDiscCreds)
	}
	if o.name != "" {
		a.errf("✓ created %q%s\n", o.name, slots)
	} else {
		a.errf("✓ created credential %s%s\n", credPrefix(credID), slots)
	}

	rs := recipient.String()
	a.errln()
	a.outln(rs)
	a.outln(rk.Fingerprint(rs))
	if out != nil {
		if _, err := fmt.Fprintln(out, rs); err != nil {
			return created(err)
		}
		a.errf("wrote public recipient to %s\n", o.output)
	}
	if o.native {
		native, err := recipient.Native()
		if err == nil {
			a.errln("native recipient (encrypts without the plugin):")
			a.outln(native)
			a.outln(rk.Fingerprint(native))
		}
	}
	if o.identity {
		id, err := rk.PinnedIdentity(flags, credID, o.native)
		if err == nil {
			a.errln("pinned identity:")
			a.outln(id.String())
		}
	}
	a.errln()
	if flags.Kind() == rk.KindSymmetric {
		need := "this key and a touch"
		if flags.UV() {
			need = "this key, a touch and your PIN"
			if fingerprint {
				need = "this key, a touch and your fingerprint"
			}
		}
		a.errf("encrypting to this recipient needs %s, every time\n", need)
		a.errln("decrypt with:   age -d -j fido2-rk FILE")
		return nil
	}
	another := "another key"
	if isYubiKey(d) {
		another = "another YubiKey"
	}
	a.errln("decrypt with:   age -d -j fido2-rk FILE")
	a.errln("sops key line:  export SOPS_AGE_KEY=" + rk.EmptyIdentity)
	a.errln("backup:         this key is the only copy of this credential; add a second key")
	a.errf("                (age-plugin-fido2-rk generate on %s) or an offline\n", another)
	a.errln("                age1pq1… recipient, and encrypt to both")
	return nil
}

func checkDeviceForGenerate(d *ctap.Authenticator, mode ctap.UVMode, noUV bool) error {
	configured, _ := d.BuiltinUV()
	if !d.PINSet() && !configured {
		p := &ctap.Problem{Msg: d.Device.Name() + " has no PIN set and no fingerprint enrolled", Hint: ctap.HintSetPIN}
		return p
	}
	if _, err := d.Method(mode); err != nil {
		return err
	}
	if noUV && d.AlwaysUV() {
		return &ctap.Problem{Msg: "--no-uv can't be used while " + d.Device.Name() + " forces UV (alwaysUv); a touch-only credential could never produce its secret there", Hint: ctap.HintAlwaysUV}
	}
	if r := d.Info.RemainingDiscCreds; r != nil && *r == 0 {
		return &ctap.Problem{Msg: "no free resident-credential slots on " + d.Device.Name(), Hint: ctap.HintListCredentials}
	}
	return nil
}

func checkLabelFree(a *app, d *ctap.Authenticator, tok *ctap.Token, label string) error {
	creds, err := d.EnumerateCredentials(a.ctx, tok, rk.RPID)
	if err != nil {
		return err
	}
	for _, c := range creds {
		if _, err := rk.ParseUserID(c.User.ID); err != nil {
			continue
		}
		if c.User.Name == label {
			return newError("choose another --name, or delete the old credential with `age-plugin-fido2-rk delete "+label+"`", "a credential labeled %q already exists on %s", label, d.Device.Name())
		}
	}
	return nil
}

func deleteCreated(a *app, d *ctap.Authenticator, id []byte) {
	if !a.fingerprintMode() {
		a.ui.Message("the key needs user verification again to delete the new credential")
	}
	tok, err := a.getToken(ctap.PermCredMgmt, false, "scan your fingerprint to delete the new credential…")
	if err == nil {
		err = d.DeleteCredential(a.ctx, tok, id)
	}
	if err != nil {
		a.errf("warning: the new credential %s could not be deleted (%v); delete it with `age-plugin-fido2-rk delete %s`\n", credPrefix(id), err, fmt.Sprintf("%x", id[:min(len(id), 3)]))
	}
}

var errRelay = errors.New("unequal outputs")

func relayError() error {
	return newError("plug the key in directly, without a hub or adapter you do not trust, and run generate again", "the key returned different outputs for the same salt; the new credential was deleted (possible relay between this computer and the key)")
}

func equalHalves(b []byte) bool {
	if len(b) != 64 {
		return false
	}
	var diff byte
	for i := range 32 {
		diff |= b[i] ^ b[32+i]
	}
	return diff == 0
}

func assertCDH() []byte {
	r := make([]byte, 32)
	_, _ = rand.Read(r)
	h := sha256.Sum256(append([]byte("age-plugin-fido2-rk/v1/assert"), r...))
	return h[:]
}

func followUp(a *app, d *ctap.Authenticator, tok *ctap.Token, at *ctap.Attestation, flags rk.Flags) (*secmem.Buf, error) {
	req := ctap.AssertionRequest{RPID: rk.RPID, ClientDataHash: assertCDH(), AllowList: [][]byte{at.AuthData.CredID}, Salts: [][]byte{rk.Salt[:], rk.Salt[:]}}
	if flags.UV() {
		req.Token = tok
	}
	got, err := d.GetAssertion(a.ctx, req)
	if err != nil {
		return nil, err
	}
	defer ctap.WipeAssertions(got)
	as := got[0]
	if as.Err != nil {
		return nil, as.Err
	}
	signed := append(append([]byte{}, as.AuthData.Raw...), req.ClientDataHash...)
	if !at.AuthData.CredKey.Verify(signed, as.Signature) {
		return nil, newError("plug the key in directly and run generate again", "the follow-up assertion is not signed by the new credential")
	}
	if as.AuthData.UV() != flags.UV() {
		return nil, newError("check the key's alwaysUv setting", "the key's user verification did not match the credential's (UV %v)", flags.UV())
	}
	if !as.OutputsEqual() {
		return nil, errRelay
	}
	return secmem.Copy(as.Output(0))
}

func symmetricRecipient(flags rk.Flags, credID []byte, key *ctap.CredentialKey) (*rk.Recipient, error) {
	alg, err := rk.AlgFromCOSE(key.Alg)
	if err != nil {
		return nil, err
	}
	r := &rk.Recipient{Flags: flags, Alg: alg, CredID: credID}
	if key.ECDSA != nil {
		if r.CredKey, err = rk.CompressPoint(key.ECDSA); err != nil {
			return nil, err
		}
	} else {
		r.CredKey = []byte(key.Ed25519)
	}
	if len(credID) > 255 {
		return nil, errors.New("the credential ID is too long for a symmetric recipient")
	}
	return r, nil
}
