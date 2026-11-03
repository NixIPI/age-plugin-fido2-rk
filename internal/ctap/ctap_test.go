/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap/mockkey"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

const rpID = "age-plugin-fido2-rk"

type ui struct {
	pins     []string
	confirm  bool
	messages []string
	prompts  int
}

func (u *ui) Message(m string) { u.messages = append(u.messages, m) }

func (u *ui) PIN(ctap.PINPrompt) (*secmem.Buf, error) {
	u.prompts++
	if len(u.pins) == 0 {
		return nil, ctap.ErrNoPrompt
	}
	p := u.pins[0]
	u.pins = u.pins[1:]
	return secmem.Copy([]byte(p))
}

func (u *ui) Confirm(string) (bool, error) { return u.confirm, nil }

func open(t *testing.T, k *mockkey.Key) *ctap.Authenticator {
	t.Helper()
	a, err := ctap.Open(context.Background(), k.Device(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func cdh() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

func token(t *testing.T, a *ctap.Authenticator, perms ctap.Permission) *ctap.Token {
	t.Helper()
	tok, err := a.TokenWithPIN(context.Background(), []byte("123456"), perms, rpID)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func create(t *testing.T, a *ctap.Authenticator, name string, protect int) []byte {
	t.Helper()
	tok := token(t, a, ctap.PermMakeCredential)
	defer tok.Wipe()
	at, err := a.MakeCredential(context.Background(), rpID, rpID, ctap.MakeCredentialRequest{
		ClientDataHash: cdh(), User: ctap.User{ID: []byte("uid-" + name), Name: name, DisplayName: name + " - Age"},
		Algs: []int{-7, -8, -35}, CredProtect: protect, Token: tok,
	})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := at.AuthData.ExtensionInt("credProtect"); v != protect {
		t.Fatalf("credProtect %d", v)
	}
	return at.AuthData.CredID
}

func TestInfoAndRequirements(t *testing.T) {
	f := mockkey.Start(t, "123456")
	a := open(t, f)
	if r := ctap.Requirements(a.Info); r != "" {
		t.Fatalf("fake rejected: %s", r)
	}
	if a.Info.Firmware() != "5.8.0" {
		t.Fatalf("firmware %q", a.Info.Firmware())
	}
	f2 := mockkey.Start(t, "")
	f2.Configure(t, map[string]any{"versions": []string{"FIDO_2_0", "FIDO_2_1_PRE"}})
	if r := ctap.Requirements(open(t, f2).Info); !strings.Contains(r, "FIDO_2_1_PRE") {
		t.Fatalf("pre-2.1 key: %q", r)
	}
}

func TestPINToken(t *testing.T) {
	f := mockkey.Start(t, "123456")
	a := open(t, f)
	if _, err := a.TokenWithPIN(context.Background(), []byte("000000"), ctap.PermGetAssertion, rpID); !ctap.IsStatus(err, ctap.StatusPINInvalid) {
		t.Fatalf("wrong PIN: %v", err)
	}
	n, pc, err := a.PINRetries(context.Background())
	if err != nil || n != 7 || pc {
		t.Fatalf("retries %d, power cycle %v, %v", n, pc, err)
	}
	u := &ui{pins: []string{"bad", "123456"}}
	tok, err := a.Token(context.Background(), u, ctap.UVAuto, ctap.PermGetAssertion, rpID, true, "")
	if err != nil {
		t.Fatal(err)
	}
	tok.Wipe()
	if u.prompts != 2 || len(u.messages) != 1 || !strings.HasPrefix(u.messages[0], "wrong PIN (") {
		t.Fatalf("prompts %d, messages %q", u.prompts, u.messages)
	}
}

func TestPINSafety(t *testing.T) {
	f := mockkey.Start(t, "123456")
	f.Configure(t, map[string]any{"pinRetries": 3})
	a := open(t, f)
	u := &ui{pins: []string{"123456"}, confirm: false}
	if _, err := a.Token(context.Background(), u, ctap.UVAuto, ctap.PermGetAssertion, rpID, true, ""); !errors.Is(err, ctap.ErrDeclined) {
		t.Fatalf("declined confirmation: %v", err)
	}
	if u.prompts != 0 || !strings.Contains(u.messages[0], "3 PIN tries left before the key's PIN locks for good") {
		t.Fatalf("prompted before confirmation: %q", u.messages)
	}
	f.Configure(t, map[string]any{"pinRetries": 2})
	u = &ui{pins: []string{"bad", "worse", "123456"}, confirm: true}
	_, err := a.Token(context.Background(), u, ctap.UVAuto, ctap.PermGetAssertion, rpID, true, "")
	if err == nil || u.prompts != 2 || !strings.Contains(u.messages[0], "reset") {
		t.Fatalf("prompts %d, %v, %q", u.prompts, err, u.messages)
	}
	f2 := mockkey.Start(t, "123456")
	a2 := open(t, f2)
	for range 3 {
		_, _ = a2.TokenWithPIN(context.Background(), []byte("bad"), ctap.PermGetAssertion, rpID)
	}
	u = &ui{pins: []string{"123456"}}
	_, err = a2.Token(context.Background(), u, ctap.UVAuto, ctap.PermGetAssertion, rpID, true, "")
	var p *ctap.Problem
	if !errors.As(err, &p) || !strings.HasPrefix(p.Msg, "replug your key") || u.prompts != 0 {
		t.Fatalf("power-cycle state: %v, prompts %d", err, u.prompts)
	}
}

func TestNoPIN(t *testing.T) {
	a := open(t, mockkey.Start(t, ""))
	_, err := a.Token(context.Background(), &ui{}, ctap.UVAuto, ctap.PermGetAssertion, rpID, true, "")
	var p *ctap.Problem
	if !errors.As(err, &p) || p.Hint != ctap.HintSetPIN {
		t.Fatalf("no PIN: %v", err)
	}
}

func TestFingerprint(t *testing.T) {
	f := mockkey.Start(t, "123456")
	f.Configure(t, map[string]any{"builtinUv": "enrolled"})
	f.Scans(t, false, true)
	a := open(t, f)
	u := &ui{}
	tok, err := a.Token(context.Background(), u, ctap.UVAuto, ctap.PermGetAssertion, rpID, true, "")
	if err != nil {
		t.Fatal(err)
	}
	tok.Wipe()
	want := []string{"scan your fingerprint…", "fingerprint not recognized (2 tries left)", "scan your fingerprint…"}
	if strings.Join(u.messages, "|") != strings.Join(want, "|") || u.prompts != 0 {
		t.Fatalf("messages %q, PIN prompts %d", u.messages, u.prompts)
	}
	for _, m := range u.messages {
		if strings.Contains(m, "PIN") {
			t.Fatal("fingerprint flow mentions the PIN")
		}
	}
}

func TestAssertions(t *testing.T) {
	f := mockkey.Start(t, "123456")
	a := open(t, f)
	uvCred := create(t, a, "laptop", 3)
	upCred := create(t, a, "ci-touch", 1)
	salt := sha256.Sum256([]byte("age-plugin-fido2-rk/v1/salt"))
	ctx := context.Background()

	tok := token(t, a, ctap.PermGetAssertion)
	all, err := a.GetAssertion(ctx, ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), Salts: [][]byte{salt[:], salt[:]}, Token: tok})
	tok.Wipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ctap.WipeAssertions(all)
	if len(all) != 2 {
		t.Fatalf("%d credentials with UV", len(all))
	}
	var uvOut, upUnderUV []byte
	for _, as := range all {
		if as.Err != nil || !as.OutputsEqual() || !as.AuthData.UV() || as.User.Name == "" {
			t.Fatalf("assertion %+v: %v", as.User, as.Err)
		}
		if bytes.Equal(as.CredID, uvCred) {
			uvOut = append([]byte(nil), as.Output(0)...)
		} else {
			upUnderUV = append([]byte(nil), as.Output(0)...)
		}
	}

	up, err := a.GetAssertion(ctx, ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), Salts: [][]byte{salt[:]}})
	if err != nil {
		t.Fatal(err)
	}
	defer ctap.WipeAssertions(up)
	if len(up) != 1 || !bytes.Equal(up[0].CredID, upCred) || up[0].AuthData.UV() || up[0].User.Name != "" {
		t.Fatalf("touch-only discovery returned %d credentials", len(up))
	}
	if bytes.Equal(up[0].Output(0), upUnderUV) || bytes.Equal(up[0].Output(0), uvOut) {
		t.Fatal("touch-only output equals a with-UV output")
	}

	_, err = a.GetAssertion(ctx, ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), AllowList: [][]byte{uvCred}, Salts: [][]byte{salt[:]}})
	if !ctap.IsStatus(err, ctap.StatusNoCredentials) {
		t.Fatalf("credProtect 3 visible without UV: %v", err)
	}

	f.Configure(t, map[string]any{"skewSecondOutput": true})
	tok = token(t, a, ctap.PermGetAssertion)
	skew, err := a.GetAssertion(ctx, ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), AllowList: [][]byte{uvCred}, Salts: [][]byte{salt[:], salt[:]}, Token: tok})
	tok.Wipe()
	if err != nil || len(skew) != 1 || skew[0].OutputsEqual() {
		t.Fatalf("unequal outputs not detected: %v", err)
	}
	ctap.WipeAssertions(skew)
}

func TestSpentToken(t *testing.T) {
	f := mockkey.Start(t, "123456")
	a := open(t, f)
	id := create(t, a, "laptop", 3)
	ctx := context.Background()
	tok := token(t, a, ctap.PermGetAssertion|ctap.PermCredMgmt)
	defer tok.Wipe()
	if _, err := a.EnumerateCredentials(ctx, tok, rpID); err != nil || tok.Spent() {
		t.Fatalf("credential management spent the token: %v, %v", err, tok.Spent())
	}
	req := ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), Token: tok}
	got, err := a.GetAssertion(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	ctap.WipeAssertions(got)
	if !tok.Spent() {
		t.Fatal("an assertion left the token unspent")
	}
	if _, err := a.GetAssertion(ctx, req); err == nil || ctap.IsStatus(err, ctap.StatusPINAuthInvalid) {
		t.Fatalf("a spent token was sent: %v", err)
	}
	ctap.Unspend(tok)
	if _, err := a.GetAssertion(ctx, req); !ctap.IsStatus(err, ctap.StatusPINAuthInvalid) {
		t.Fatalf("the mock took a consumed token for ga: %v", err)
	}
	ctap.Unspend(tok)
	if err := a.DeleteCredential(ctx, tok, id); !ctap.IsStatus(err, ctap.StatusPINAuthInvalid) {
		t.Fatalf("the mock took a consumed token for cm: %v", err)
	}
	fresh := token(t, a, ctap.PermCredMgmt)
	defer fresh.Wipe()
	if err := a.DeleteCredential(ctx, fresh, id); err != nil {
		t.Fatalf("a fresh token: %v", err)
	}
}

func TestHMACSecretMC(t *testing.T) {
	f := mockkey.Start(t, "123456")
	f.Configure(t, map[string]any{"hmacSecretMc": true})
	a := open(t, f)
	salt := make([]byte, 32)
	tok := token(t, a, ctap.PermMakeCredential)
	at, err := a.MakeCredential(context.Background(), rpID, rpID, ctap.MakeCredentialRequest{
		ClientDataHash: cdh(), User: ctap.User{ID: []byte("mc"), DisplayName: "Age"}, Algs: []int{-7}, CredProtect: 3, MCSalt: salt, Token: tok,
	})
	tok.Wipe()
	if err != nil {
		t.Fatal(err)
	}
	defer at.Wipe()
	if at.MCOutputs == nil || !bytes.Equal(at.MCOutputs.Bytes()[:32], at.MCOutputs.Bytes()[32:]) {
		t.Fatal("no equal hmac-secret-mc outputs")
	}
	tok = token(t, a, ctap.PermGetAssertion)
	got, err := a.GetAssertion(context.Background(), ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), AllowList: [][]byte{at.AuthData.CredID}, Salts: [][]byte{salt}, Token: tok})
	tok.Wipe()
	if err != nil || !bytes.Equal(got[0].Output(0), at.MCOutputs.Bytes()[:32]) {
		t.Fatalf("makeCredential output differs from the assertion's: %v", err)
	}
	ctap.WipeAssertions(got)
}

func TestCredentialManagement(t *testing.T) {
	f := mockkey.Start(t, "123456")
	a := open(t, f)
	id := create(t, a, "laptop", 3)
	create(t, a, "backup", 3)
	tok := token(t, a, ctap.PermCredMgmt)
	defer tok.Wipe()
	creds, err := a.EnumerateCredentials(context.Background(), tok, rpID)
	if err != nil || len(creds) != 2 || creds[0].PublicKey == nil || creds[0].CredProtect != 3 {
		t.Fatalf("enumerate: %d, %v", len(creds), err)
	}
	if err := a.DeleteCredential(context.Background(), tok, id); err != nil {
		t.Fatal(err)
	}
	creds, err = a.EnumerateCredentials(context.Background(), tok, rpID)
	if err != nil || len(creds) != 1 {
		t.Fatalf("after delete: %d, %v", len(creds), err)
	}
	empty, err := a.EnumerateCredentials(context.Background(), tok, "other.example")
	if err == nil && len(empty) != 0 {
		t.Fatal("credentials of another RP listed")
	}
}

func TestCancellation(t *testing.T) {
	f := mockkey.Start(t, "123456")
	a := open(t, f)
	create(t, a, "laptop", 3)
	f.Touch(t, "hold")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(150 * time.Millisecond); cancel() }()
	start := time.Now()
	_, err := a.GetAssertion(ctx, ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), Salts: [][]byte{make([]byte, 32)}, Token: token(t, a, ctap.PermGetAssertion)})
	if !errors.Is(err, ctap.ErrCanceled) || time.Since(start) > 2*time.Second {
		t.Fatalf("cancel: %v after %s", err, time.Since(start))
	}
	if f.State(t).Cancels != 1 {
		t.Fatalf("%d CTAPHID_CANCEL packets", f.State(t).Cancels)
	}
	f.Touch(t, "auto")
	if _, err := a.GetAssertion(context.Background(), ctap.AssertionRequest{RPID: rpID, ClientDataHash: cdh(), Salts: [][]byte{make([]byte, 32)}, Token: token(t, a, ctap.PermGetAssertion)}); err != nil {
		t.Fatalf("the next request after a cancel: %v", err)
	}
}

func TestTimeout(t *testing.T) {
	f := mockkey.Start(t, "123456")
	a := open(t, f)
	a.Timeout = 200 * time.Millisecond
	f.Touch(t, "hold")
	err := a.Select(context.Background())
	if !errors.Is(err, ctap.ErrTimeout) || f.State(t).Cancels != 1 {
		t.Fatalf("timeout: %v, %d cancels", err, f.State(t).Cancels)
	}
}

func TestDescriptor(t *testing.T) {
	yubikey := []byte{0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0xc0}
	keyboard := []byte{0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0xc0}
	if !ctap.IsFIDODescriptor(yubikey) || ctap.IsFIDODescriptor(keyboard) || ctap.IsFIDODescriptor([]byte{0x06, 0xd0}) {
		t.Fatal("usage page detection")
	}
}
