/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagAT = 0x40
	FlagED = 0x80

	maxCredentialID = 1023
)

type AuthData struct {
	Raw        []byte
	RPIDHash   [32]byte
	Flags      byte
	SignCount  uint32
	AAGUID     [16]byte
	CredID     []byte
	CredKey    *CredentialKey
	Extensions map[string]cbor.RawMessage
}

func (d *AuthData) UP() bool { return d.Flags&FlagUP != 0 }
func (d *AuthData) UV() bool { return d.Flags&FlagUV != 0 }

func ParseAuthData(raw []byte) (*AuthData, error) {
	if len(raw) < 37 {
		return nil, malformed("authenticator data of %d bytes", len(raw))
	}
	d := &AuthData{Raw: raw, Flags: raw[32], SignCount: binary.BigEndian.Uint32(raw[33:37])}
	copy(d.RPIDHash[:], raw[:32])
	rest := raw[37:]
	if d.Flags&FlagAT != 0 {
		if len(rest) < 18 {
			return nil, malformed("attested credential data truncated")
		}
		copy(d.AAGUID[:], rest[:16])
		n := int(binary.BigEndian.Uint16(rest[16:18]))
		rest = rest[18:]
		if n == 0 || n > maxCredentialID || n > len(rest) {
			return nil, malformed("credential ID of %d bytes", n)
		}
		d.CredID = rest[:n]
		var key coseCredKey
		var err error
		if rest, err = unmarshalFirst(rest[n:], &key); err != nil {
			return nil, err
		}
		if d.CredKey, err = key.parse(); err != nil {
			return nil, err
		}
	}
	if d.Flags&FlagED != 0 {
		ext := map[string]cbor.RawMessage{}
		var err error
		if rest, err = unmarshalFirst(rest, &ext); err != nil {
			return nil, err
		}
		d.Extensions = ext
	}
	if len(rest) != 0 {
		return nil, malformed("%d trailing bytes in authenticator data", len(rest))
	}
	return d, nil
}

func (d *AuthData) ExtensionBytes(name string) ([]byte, bool, error) {
	raw, ok := d.Extensions[name]
	if !ok {
		return nil, false, nil
	}
	var b []byte
	if err := unmarshal(raw, &b); err != nil {
		return nil, true, err
	}
	return b, true, nil
}

func (d *AuthData) ExtensionInt(name string) (int, bool) {
	raw, ok := d.Extensions[name]
	if !ok {
		return 0, false
	}
	var v int
	if unmarshal(raw, &v) != nil {
		return 0, false
	}
	return v, true
}

type coseCredKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint,omitempty"`
}

type CredentialKey struct {
	Alg     int
	ECDSA   *ecdsa.PublicKey
	Ed25519 ed25519.PublicKey
}

func ParseCOSEKey(raw []byte) (*CredentialKey, error) {
	var key coseCredKey
	if err := unmarshal(raw, &key); err != nil {
		return nil, err
	}
	return key.parse()
}

func (k coseCredKey) parse() (*CredentialKey, error) {
	switch {
	case k.Kty == 2 && k.Alg == -7 && k.Crv == 1:
		return ecKey(-7, elliptic.P256(), k.X, k.Y)
	case k.Kty == 2 && k.Alg == -35 && k.Crv == 2:
		return ecKey(-35, elliptic.P384(), k.X, k.Y)
	case k.Kty == 1 && k.Alg == -8 && k.Crv == 6:
		if len(k.X) != ed25519.PublicKeySize {
			return nil, malformed("Ed25519 key of %d bytes", len(k.X))
		}
		return &CredentialKey{Alg: -8, Ed25519: ed25519.PublicKey(k.X)}, nil
	}
	return nil, malformed("unsupported credential key (kty %d, alg %d, crv %d)", k.Kty, k.Alg, k.Crv)
}

func ecKey(alg int, curve elliptic.Curve, x, y []byte) (*CredentialKey, error) {
	size := (curve.Params().BitSize + 7) / 8
	if len(x) != size || len(y) != size {
		return nil, malformed("EC key coordinates of %d and %d bytes", len(x), len(y))
	}
	raw := append(append([]byte{4}, x...), y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, raw)
	if err != nil {
		return nil, malformed("EC key: %v", err)
	}
	return &CredentialKey{Alg: alg, ECDSA: pub}, nil
}

func (k *CredentialKey) Verify(message, sig []byte) bool {
	switch k.Alg {
	case -7:
		d := sha256.Sum256(message)
		return ecdsa.VerifyASN1(k.ECDSA, d[:], sig)
	case -35:
		d := sha512.Sum384(message)
		return ecdsa.VerifyASN1(k.ECDSA, d[:], sig)
	case -8:
		return ed25519.Verify(k.Ed25519, message, sig)
	}
	return false
}

func (k *CredentialKey) String() string {
	return fmt.Sprintf("COSE algorithm %d", k.Alg)
}
