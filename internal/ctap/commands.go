/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

const (
	cmdMakeCredential   = 0x01
	cmdGetAssertion     = 0x02
	cmdGetInfo          = 0x04
	cmdClientPIN        = 0x06
	cmdGetNextAssertion = 0x08
	cmdCredMgmt         = 0x0A
	cmdSelection        = 0x0B

	MaxAssertions = 256
	busyWindow    = 3 * time.Second
)

var Debugf = func(string, ...any) {}

type Info struct {
	Versions           []string        `cbor:"1,keyasint"`
	Extensions         []string        `cbor:"2,keyasint"`
	AAGUID             []byte          `cbor:"3,keyasint"`
	Options            map[string]bool `cbor:"4,keyasint"`
	MaxMsgSize         uint64          `cbor:"5,keyasint"`
	PinUvAuthProtocols []uint64        `cbor:"6,keyasint"`
	MaxCredsInList     uint64          `cbor:"7,keyasint"`
	MaxCredIDLength    uint64          `cbor:"8,keyasint"`
	FirmwareVersion    uint64          `cbor:"14,keyasint"`
	RemainingDiscCreds *uint64         `cbor:"20,keyasint"`
}

func (i *Info) HasVersion(v string) bool {
	for _, x := range i.Versions {
		if x == v {
			return true
		}
	}
	return false
}

func (i *Info) HasExtension(e string) bool {
	for _, x := range i.Extensions {
		if x == e {
			return true
		}
	}
	return false
}

func (i *Info) Option(name string) (value, present bool) {
	value, present = i.Options[name]
	return value, present
}

func (i *Info) HasPinProtocol2() bool {
	for _, p := range i.PinUvAuthProtocols {
		if p == pinProtocolVersion {
			return true
		}
	}
	return false
}

func (i *Info) Firmware() string {
	v := i.FirmwareVersion
	switch {
	case v == 0:
		return ""
	case v >= 0x10000:
		return fmt.Sprintf("%d.%d.%d", v>>16, v>>8&0xff, v&0xff)
	}
	return fmt.Sprintf("%d", v)
}

func (i *Info) AAGUIDString() string {
	if len(i.AAGUID) != 16 {
		return ""
	}
	h := fmt.Sprintf("%x", i.AAGUID)
	return strings.Join([]string{h[:8], h[8:12], h[12:16], h[16:20], h[20:]}, "-")
}

type Authenticator struct {
	Device  Device
	Info    *Info
	Timeout time.Duration
	hid     *HID
	token   *Token
}

var errSpent = errors.New("internal error: a token was used after a makeCredential or getAssertion")

func (a *Authenticator) spend() {
	if a.token != nil {
		a.token.spent = true
	}
}

func Open(ctx context.Context, d Device, timeout time.Duration) (*Authenticator, error) {
	if d.open == nil {
		return nil, fmt.Errorf("%s cannot be opened", d.Path)
	}
	l, err := d.open()
	if err != nil {
		return nil, err
	}
	h, err := openHID(ctx, l)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.Path, err)
	}
	a := &Authenticator{Device: d, Timeout: timeout, hid: h}
	if a.Info, err = a.getInfo(ctx); err != nil {
		_ = h.Close()
		return nil, fmt.Errorf("%s: %w", d.Path, err)
	}
	return a, nil
}

func (a *Authenticator) Close() error { return a.hid.Close() }

func (a *Authenticator) call(ctx context.Context, cmd byte, params any, out any) error {
	req := []byte{cmd}
	if params != nil {
		b, err := marshal(params)
		if err != nil {
			return err
		}
		req = append(req, b...)
	}
	limit := 1024
	if a.Info != nil && a.Info.MaxMsgSize > 0 {
		limit = int(min(a.Info.MaxMsgSize, uint64(maxHIDMessage))) // #nosec G115 -- clamped by min
	}
	if len(req) > limit {
		return fmt.Errorf("request of %d bytes exceeds the key's maximum of %d", len(req), limit)
	}
	start := time.Now()
	for backoff := 50 * time.Millisecond; ; backoff = min(2*backoff, 500*time.Millisecond) {
		resp, err := a.request(ctx, req)
		if errors.Is(err, ErrChannelBusy) {
			if time.Since(start) > busyWindow {
				return ErrBusy
			}
			Debugf("ctap: %s: channel busy, retrying", a.Device.Path)
			select {
			case <-ctx.Done():
				return ErrCanceled
			case <-time.After(backoff):
			}
			continue
		}
		var se *StatusError
		if errors.As(err, &se) {
			Debugf("ctap: %s: command %#02x: %s", a.Device.Path, cmd, se.Status)
		} else if err == nil {
			Debugf("ctap: %s: command %#02x: ok, %d bytes", a.Device.Path, cmd, len(resp))
		}
		if err != nil {
			return err
		}
		if out == nil {
			return nil
		}
		if len(resp) == 0 {
			return malformed("empty response to command %#02x", cmd)
		}
		return unmarshal(resp, out)
	}
}

func (a *Authenticator) request(ctx context.Context, req []byte) ([]byte, error) {
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return a.hid.CBOR(ctx, req, func(status byte) {
		if status == KeepaliveUPNeeded {
			Debugf("ctap: %s: waiting for user presence", a.Device.Path)
		}
	})
}

func (a *Authenticator) getInfo(ctx context.Context) (*Info, error) {
	var info Info
	if err := a.call(ctx, cmdGetInfo, nil, &info); err != nil {
		return nil, err
	}
	if len(info.Versions) == 0 {
		return nil, malformed("getInfo without versions")
	}
	return &info, nil
}

func (a *Authenticator) Refresh(ctx context.Context) error {
	info, err := a.getInfo(ctx)
	if err == nil {
		a.Info = info
	}
	return err
}

func (a *Authenticator) Select(ctx context.Context) error {
	return a.call(ctx, cmdSelection, nil, nil)
}

type clientPINRequest struct {
	Protocol       uint64   `cbor:"1,keyasint,omitempty"`
	Sub            uint64   `cbor:"2,keyasint"`
	KeyAgreement   *coseKey `cbor:"3,keyasint,omitempty"`
	PinUvAuthParam []byte   `cbor:"4,keyasint,omitempty"`
	PinHashEnc     []byte   `cbor:"6,keyasint,omitempty"`
	Permissions    uint64   `cbor:"9,keyasint,omitempty"`
	RPID           string   `cbor:"10,keyasint,omitempty"`
}

type clientPINResponse struct {
	KeyAgreement *coseKey `cbor:"1,keyasint"`
	Token        []byte   `cbor:"2,keyasint"`
	Retries      *uint64  `cbor:"3,keyasint"`
	PowerCycle   *bool    `cbor:"4,keyasint"`
	UVRetries    *uint64  `cbor:"5,keyasint"`
}

func (a *Authenticator) PINRetries(ctx context.Context) (int, bool, error) {
	var r clientPINResponse
	if err := a.call(ctx, cmdClientPIN, clientPINRequest{Sub: 1}, &r); err != nil {
		return 0, false, err
	}
	if r.Retries == nil {
		return 0, false, malformed("getPINRetries without a count")
	}
	return int(min(*r.Retries, 255)), r.PowerCycle != nil && *r.PowerCycle, nil // #nosec G115 -- clamped by min
}

func (a *Authenticator) UVRetries(ctx context.Context) (int, error) {
	var r clientPINResponse
	if err := a.call(ctx, cmdClientPIN, clientPINRequest{Sub: 7}, &r); err != nil {
		return 0, err
	}
	if r.UVRetries == nil {
		return 0, malformed("getUVRetries without a count")
	}
	return int(min(*r.UVRetries, 255)), nil // #nosec G115 -- clamped by min
}

func (a *Authenticator) keyAgreement(ctx context.Context) (*pinProtocol, error) {
	var r clientPINResponse
	if err := a.call(ctx, cmdClientPIN, clientPINRequest{Protocol: pinProtocolVersion, Sub: 2}, &r); err != nil {
		return nil, err
	}
	if r.KeyAgreement == nil {
		return nil, malformed("getKeyAgreement without a key")
	}
	return newPinProtocol(*r.KeyAgreement)
}

func (a *Authenticator) TokenWithPIN(ctx context.Context, pin []byte, perms Permission, rpID string) (*Token, error) {
	proto, err := a.keyAgreement(ctx)
	if err != nil {
		return nil, err
	}
	hash, err := secmem.New(16)
	if err != nil {
		proto.wipe()
		return nil, err
	}
	defer hash.Wipe()
	secmem.Do(func() {
		sum := sha256.Sum256(pin)
		copy(hash.Bytes(), sum[:16])
		clear(sum[:])
	})
	enc, err := proto.encrypt(hash.Bytes())
	if err != nil {
		proto.wipe()
		return nil, err
	}
	req := clientPINRequest{Protocol: pinProtocolVersion, Sub: 9, KeyAgreement: &proto.platform, PinHashEnc: enc, Permissions: uint64(perms), RPID: rpID}
	return a.finishToken(ctx, proto, req, perms)
}

func (a *Authenticator) TokenWithUV(ctx context.Context, perms Permission, rpID string) (*Token, error) {
	proto, err := a.keyAgreement(ctx)
	if err != nil {
		return nil, err
	}
	req := clientPINRequest{Protocol: pinProtocolVersion, Sub: 6, KeyAgreement: &proto.platform, Permissions: uint64(perms), RPID: rpID}
	return a.finishToken(ctx, proto, req, perms)
}

func (a *Authenticator) finishToken(ctx context.Context, proto *pinProtocol, req clientPINRequest, perms Permission) (*Token, error) {
	var r clientPINResponse
	if err := a.call(ctx, cmdClientPIN, req, &r); err != nil {
		proto.wipe()
		return nil, err
	}
	if len(r.Token) != 16+32 {
		proto.wipe()
		return nil, malformed("encrypted token of %d bytes", len(r.Token))
	}
	buf, err := proto.decrypt(r.Token)
	if err != nil {
		proto.wipe()
		return nil, err
	}
	a.token = &Token{buf: buf, Perms: perms, UV: true, proto: proto}
	return a.token, nil
}

type rpEntity struct {
	ID   string `cbor:"id"`
	Name string `cbor:"name,omitempty"`
}

type User struct {
	ID          []byte `cbor:"id"`
	Name        string `cbor:"name,omitempty"`
	DisplayName string `cbor:"displayName,omitempty"`
}

type credParam struct {
	Alg  int    `cbor:"alg"`
	Type string `cbor:"type"`
}

type credDescriptor struct {
	ID   []byte `cbor:"id"`
	Type string `cbor:"type"`
}

type hmacSecretInput struct {
	KeyAgreement coseKey `cbor:"1,keyasint"`
	SaltEnc      []byte  `cbor:"2,keyasint"`
	SaltAuth     []byte  `cbor:"3,keyasint"`
	Protocol     uint64  `cbor:"4,keyasint"`
}

func hmacInput(proto *pinProtocol, salts [][]byte) (*hmacSecretInput, error) {
	if len(salts) < 1 || len(salts) > 2 {
		return nil, fmt.Errorf("%d hmac-secret salts", len(salts))
	}
	plain, err := secmem.New(32 * len(salts))
	if err != nil {
		return nil, err
	}
	defer plain.Wipe()
	for i, s := range salts {
		if len(s) != 32 {
			return nil, errors.New("an hmac-secret salt is not 32 bytes")
		}
		copy(plain.Bytes()[32*i:], s)
	}
	enc, err := proto.encrypt(plain.Bytes())
	if err != nil {
		return nil, err
	}
	return &hmacSecretInput{KeyAgreement: proto.platform, SaltEnc: enc, SaltAuth: proto.authenticate(enc), Protocol: pinProtocolVersion}, nil
}

type MakeCredentialRequest struct {
	ClientDataHash []byte
	User           User
	Algs           []int
	CredProtect    int
	MCSalt         []byte
	Token          *Token
}

type AttStmt struct {
	Alg int      `cbor:"alg"`
	Sig []byte   `cbor:"sig"`
	X5C [][]byte `cbor:"x5c"`
}

type Attestation struct {
	Fmt         string
	AuthData    *AuthData
	AttStmt     AttStmt
	AttStmtRaw  cbor.RawMessage
	MCOutputs   *secmem.Buf
	ClientData  []byte
	RequestedMC bool
}

func (at *Attestation) Wipe() {
	if at != nil {
		at.MCOutputs.Wipe()
	}
}

type makeCredentialRequest struct {
	ClientDataHash    []byte          `cbor:"1,keyasint"`
	RP                rpEntity        `cbor:"2,keyasint"`
	User              User            `cbor:"3,keyasint"`
	PubKeyCredParams  []credParam     `cbor:"4,keyasint"`
	Extensions        map[string]any  `cbor:"6,keyasint,omitempty"`
	Options           map[string]bool `cbor:"7,keyasint,omitempty"`
	PinUvAuthParam    []byte          `cbor:"8,keyasint,omitempty"`
	PinUvAuthProtocol uint64          `cbor:"9,keyasint,omitempty"`
}

type makeCredentialResponse struct {
	Fmt      string          `cbor:"1,keyasint"`
	AuthData []byte          `cbor:"2,keyasint"`
	AttStmt  cbor.RawMessage `cbor:"3,keyasint"`
}

func (a *Authenticator) MakeCredential(ctx context.Context, rpID, rpName string, r MakeCredentialRequest) (*Attestation, error) {
	if r.Token == nil {
		return nil, errors.New("makeCredential needs a token")
	}
	if r.Token.spent {
		return nil, errSpent
	}
	defer a.spend()
	ext := map[string]any{"hmac-secret": true, "credProtect": r.CredProtect}
	if r.MCSalt != nil {
		in, err := hmacInput(r.Token.proto, [][]byte{r.MCSalt, r.MCSalt})
		if err != nil {
			return nil, err
		}
		ext["hmac-secret-mc"] = in
	}
	params := make([]credParam, 0, len(r.Algs))
	for _, alg := range r.Algs {
		params = append(params, credParam{Alg: alg, Type: "public-key"})
	}
	req := makeCredentialRequest{
		ClientDataHash:    r.ClientDataHash,
		RP:                rpEntity{ID: rpID, Name: rpName},
		User:              r.User,
		PubKeyCredParams:  params,
		Extensions:        ext,
		Options:           map[string]bool{"rk": true},
		PinUvAuthParam:    r.Token.param(r.ClientDataHash),
		PinUvAuthProtocol: pinProtocolVersion,
	}
	var resp makeCredentialResponse
	if err := a.call(ctx, cmdMakeCredential, req, &resp); err != nil {
		return nil, err
	}
	ad, err := ParseAuthData(resp.AuthData)
	if err != nil {
		return nil, err
	}
	if ad.CredID == nil || ad.CredKey == nil {
		return nil, malformed("makeCredential without attested credential data")
	}
	at := &Attestation{Fmt: resp.Fmt, AuthData: ad, AttStmtRaw: resp.AttStmt, ClientData: r.ClientDataHash, RequestedMC: r.MCSalt != nil}
	if resp.Fmt == "packed" {
		if err := unmarshal(resp.AttStmt, &at.AttStmt); err != nil {
			return at, err
		}
	}
	if r.MCSalt != nil {
		enc, ok, err := ad.ExtensionBytes("hmac-secret-mc")
		if err != nil {
			return at, err
		}
		if ok {
			if at.MCOutputs, err = r.Token.proto.decrypt(enc); err != nil {
				return at, err
			}
			if at.MCOutputs.Len() != 64 {
				at.MCOutputs.Wipe()
				at.MCOutputs = nil
				return at, malformed("hmac-secret-mc output of the wrong length")
			}
		}
	}
	return at, nil
}

type AssertionRequest struct {
	RPID           string
	ClientDataHash []byte
	AllowList      [][]byte
	Salts          [][]byte
	Token          *Token
}

type Assertion struct {
	CredID    []byte
	AuthData  *AuthData
	Signature []byte
	User      *User
	Outputs   *secmem.Buf
	Err       error
}

func (as *Assertion) Wipe() {
	if as != nil {
		as.Outputs.Wipe()
	}
}

func WipeAssertions(list []*Assertion) {
	for _, as := range list {
		as.Wipe()
	}
}

type getAssertionRequest struct {
	RPID              string           `cbor:"1,keyasint"`
	ClientDataHash    []byte           `cbor:"2,keyasint"`
	AllowList         []credDescriptor `cbor:"3,keyasint,omitempty"`
	Extensions        map[string]any   `cbor:"4,keyasint,omitempty"`
	Options           map[string]bool  `cbor:"5,keyasint,omitempty"`
	PinUvAuthParam    []byte           `cbor:"6,keyasint,omitempty"`
	PinUvAuthProtocol uint64           `cbor:"7,keyasint,omitempty"`
}

type getAssertionResponse struct {
	Credential          *credDescriptor `cbor:"1,keyasint"`
	AuthData            []byte          `cbor:"2,keyasint"`
	Signature           []byte          `cbor:"3,keyasint"`
	User                *User           `cbor:"4,keyasint"`
	NumberOfCredentials uint64          `cbor:"5,keyasint"`
}

func (a *Authenticator) GetAssertion(ctx context.Context, r AssertionRequest) ([]*Assertion, error) {
	if r.Token != nil && r.Token.spent {
		return nil, errSpent
	}
	defer a.spend()
	proto := (*pinProtocol)(nil)
	if r.Token != nil {
		proto = r.Token.proto
	} else if len(r.Salts) > 0 {
		var err error
		if proto, err = a.keyAgreement(ctx); err != nil {
			return nil, err
		}
		defer proto.wipe()
	}
	req := getAssertionRequest{RPID: r.RPID, ClientDataHash: r.ClientDataHash, Options: map[string]bool{"up": true}}
	for _, id := range r.AllowList {
		req.AllowList = append(req.AllowList, credDescriptor{ID: id, Type: "public-key"})
	}
	if len(r.Salts) > 0 {
		in, err := hmacInput(proto, r.Salts)
		if err != nil {
			return nil, err
		}
		req.Extensions = map[string]any{"hmac-secret": in}
	}
	if r.Token != nil {
		req.PinUvAuthParam = r.Token.param(r.ClientDataHash)
		req.PinUvAuthProtocol = pinProtocolVersion
	}
	var first getAssertionResponse
	if err := a.call(ctx, cmdGetAssertion, req, &first); err != nil {
		return nil, err
	}
	total := 1
	if first.NumberOfCredentials > 1 {
		total = int(min(first.NumberOfCredentials, MaxAssertions)) // #nosec G115 -- clamped by min
	}
	out := make([]*Assertion, 0, total)
	resp := first
	for i := 0; ; i++ {
		out = append(out, a.assertion(resp, r, proto))
		if i+1 >= total {
			break
		}
		resp = getAssertionResponse{}
		if err := a.call(ctx, cmdGetNextAssertion, nil, &resp); err != nil {
			WipeAssertions(out)
			return nil, err
		}
	}
	return out, nil
}

func (a *Authenticator) assertion(resp getAssertionResponse, r AssertionRequest, proto *pinProtocol) *Assertion {
	as := &Assertion{Signature: resp.Signature, User: resp.User}
	switch {
	case resp.Credential != nil && len(resp.Credential.ID) > 0 && len(resp.Credential.ID) <= maxCredentialID:
		as.CredID = resp.Credential.ID
	case resp.Credential == nil && len(r.AllowList) == 1:
		as.CredID = r.AllowList[0]
	default:
		as.Err = malformed("assertion without a usable credential ID")
		return as
	}
	ad, err := ParseAuthData(resp.AuthData)
	if err != nil {
		as.Err = err
		return as
	}
	as.AuthData = ad
	if ad.RPIDHash != sha256.Sum256([]byte(r.RPID)) {
		as.Err = malformed("assertion for another relying party")
		return as
	}
	if len(r.Salts) == 0 {
		return as
	}
	enc, ok, err := ad.ExtensionBytes("hmac-secret")
	switch {
	case err != nil:
		as.Err = err
	case !ok:
		as.Err = malformed("no hmac-secret output")
	default:
		buf, err := proto.decrypt(enc)
		if err != nil {
			as.Err = err
		} else if buf.Len() != 32*len(r.Salts) {
			buf.Wipe()
			as.Err = malformed("hmac-secret output of %d bytes for %d salts", buf.Len(), len(r.Salts))
		} else {
			as.Outputs = buf
		}
	}
	return as
}

func (as *Assertion) Output(i int) []byte {
	if as.Outputs == nil || 32*(i+1) > as.Outputs.Len() {
		return nil
	}
	return as.Outputs.Bytes()[32*i : 32*(i+1)]
}

func (as *Assertion) OutputsEqual() bool {
	return as.Outputs != nil && as.Outputs.Len() == 64 && bytes.Equal(as.Output(0), as.Output(1))
}

type credMgmtRequest struct {
	Sub      uint64          `cbor:"1,keyasint"`
	Params   cbor.RawMessage `cbor:"2,keyasint,omitempty"`
	Protocol uint64          `cbor:"3,keyasint,omitempty"`
	Param    []byte          `cbor:"4,keyasint,omitempty"`
}

type credMgmtParams struct {
	RPIDHash     []byte          `cbor:"1,keyasint,omitempty"`
	CredentialID *credDescriptor `cbor:"2,keyasint,omitempty"`
}

type credMgmtResponse struct {
	User        *User           `cbor:"6,keyasint"`
	Credential  *credDescriptor `cbor:"7,keyasint"`
	PublicKey   cbor.RawMessage `cbor:"8,keyasint"`
	Total       uint64          `cbor:"9,keyasint"`
	CredProtect uint64          `cbor:"10,keyasint"`
}

type Credential struct {
	ID          []byte
	User        User
	PublicKey   *CredentialKey
	KeyErr      error
	CredProtect int
}

func (a *Authenticator) credMgmt(ctx context.Context, token *Token, sub uint64, params *credMgmtParams, out any) error {
	if token != nil && token.spent {
		return errSpent
	}
	req := credMgmtRequest{Sub: sub}
	msg := []byte{byte(sub)} // #nosec G115 -- a credential-management subcommand, at most 6
	if params != nil {
		raw, err := marshal(params)
		if err != nil {
			return err
		}
		req.Params = raw
		msg = append(msg, raw...)
	}
	if token != nil {
		req.Protocol = pinProtocolVersion
		req.Param = token.param(msg)
	}
	return a.call(ctx, cmdCredMgmt, req, out)
}

func (a *Authenticator) EnumerateCredentials(ctx context.Context, token *Token, rpID string) ([]*Credential, error) {
	hash := sha256.Sum256([]byte(rpID))
	var resp credMgmtResponse
	err := a.credMgmt(ctx, token, 4, &credMgmtParams{RPIDHash: hash[:]}, &resp)
	if IsStatus(err, StatusNoCredentials) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	total := int(min(max(resp.Total, 1), MaxAssertions)) // #nosec G115 -- clamped by min
	out := make([]*Credential, 0, total)
	for i := 0; ; i++ {
		if resp.Credential == nil || resp.User == nil || len(resp.Credential.ID) == 0 {
			return nil, malformed("credential management entry without a credential or user")
		}
		c := &Credential{ID: resp.Credential.ID, User: *resp.User, CredProtect: int(min(resp.CredProtect, 255))} // #nosec G115 -- clamped by min
		c.PublicKey, c.KeyErr = ParseCOSEKey(resp.PublicKey)
		out = append(out, c)
		if i+1 >= total {
			return out, nil
		}
		resp = credMgmtResponse{}
		if err := a.credMgmt(ctx, nil, 5, nil, &resp); err != nil {
			return nil, err
		}
	}
}

func (a *Authenticator) DeleteCredential(ctx context.Context, token *Token, id []byte) error {
	return a.credMgmt(ctx, token, 6, &credMgmtParams{CredentialID: &credDescriptor{ID: id, Type: "public-key"}}, nil)
}
