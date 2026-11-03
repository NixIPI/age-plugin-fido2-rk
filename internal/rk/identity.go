/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"errors"
	"fmt"
	"strings"
)

type IdentityKind byte

const (
	IdentityEmpty        IdentityKind = 0x00
	IdentityNative       IdentityKind = 0x01
	IdentityPinned       IdentityKind = 0x02
	IdentityPinnedNative IdentityKind = 0x03
)

type Identity struct {
	Kind   IdentityKind
	Flags  Flags
	CredID []byte
}

func PinnedIdentity(flags Flags, credID []byte, native bool) (*Identity, error) {
	i := &Identity{Kind: IdentityPinned, Flags: flags, CredID: credID}
	if native {
		i.Kind = IdentityPinnedNative
	}
	return i, i.check()
}

func (i *Identity) Pinned() bool { return i.Kind == IdentityPinned || i.Kind == IdentityPinnedNative }

func (i *Identity) ClaimsNative() bool {
	return i.Kind == IdentityNative || i.Kind == IdentityPinnedNative
}

func (i *Identity) Bytes() []byte {
	switch i.Kind {
	case IdentityEmpty:
		return nil
	case IdentityNative:
		return []byte{Version, byte(IdentityNative)}
	}
	b := []byte{Version, byte(i.Kind), byte(i.Flags)}
	return append(b, i.CredID...)
}

func (i *Identity) String() string {
	s, err := bech32Encode(IdentityHRP, i.Bytes())
	if err != nil {
		panic(err)
	}
	return s
}

func (i *Identity) check() error {
	if !i.Pinned() {
		return nil
	}
	if len(i.CredID) == 0 {
		return errors.New("a pinned identity needs a credential ID")
	}
	if err := i.Flags.Check(); err != nil {
		return err
	}
	if i.Kind == IdentityPinnedNative && (!i.Flags.UV() || !i.Flags.Kind().HasNative()) {
		return errors.New("a native pinned identity is issued only for UV credentials of kind mlkem768x25519 or x25519")
	}
	return nil
}

func ParseIdentity(s string) (*Identity, error) {
	hrp, data, err := bech32Decode(s)
	if err != nil {
		return nil, fmt.Errorf("malformed identity: %w", err)
	}
	if strings.ToUpper(hrp) != IdentityHRP {
		return nil, fmt.Errorf("not an %s identity", IdentityHRP)
	}
	return ParseIdentityData(data)
}

func ParseIdentityData(data []byte) (*Identity, error) {
	if len(data) == 0 {
		return &Identity{Kind: IdentityEmpty}, nil
	}
	if len(data) < 2 || data[0] != Version {
		return nil, errors.New("malformed identity: unsupported version")
	}
	i := &Identity{Kind: IdentityKind(data[1])}
	switch i.Kind {
	case IdentityNative:
		if len(data) != 2 {
			return nil, errors.New("malformed identity: trailing data")
		}
		return i, nil
	case IdentityPinned, IdentityPinnedNative:
		if len(data) < 4 {
			return nil, errors.New("malformed identity: too short")
		}
		i.Flags = Flags(data[2])
		i.CredID = data[3:]
		if err := i.check(); err != nil {
			return nil, fmt.Errorf("malformed identity: %w", err)
		}
		return i, nil
	}
	return nil, fmt.Errorf("malformed identity: kind %#02x", data[1])
}
