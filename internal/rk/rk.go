/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	RPID           = "age-plugin-fido2-rk"
	RPName         = "age-plugin-fido2-rk"
	PluginName     = "fido2-rk"
	RecipientHRP   = "age1fido2-rk"
	IdentityHRP    = "AGE-PLUGIN-FIDO2-RK-"
	Version        = 0x01
	StanzaType     = "fido2-rk"
	StanzaVersion  = "1"
	EmptyIdentity  = "AGE-PLUGIN-FIDO2-RK-1PE25CT"
	NativeIdentity = "AGE-PLUGIN-FIDO2-RK-1QYQSGJ26WG"
	LabelMax       = 25
	DisplayNameMax = 64
	SecretSize     = 32
	FileKeySize    = 16
)

var (
	Salt       = sha256.Sum256([]byte("age-plugin-fido2-rk/v1/salt"))
	RPIDHash   = sha256.Sum256([]byte(RPID))
	ErrForeign = errors.New("foreign credential")
)

type Flags byte

const (
	FlagUV       Flags = 0x01
	FlagAttested Flags = 0x02
	FlagWindows  Flags = 0x04
	FlagMacOS    Flags = 0x08
	kindMask     Flags = 0x30
	reservedMask Flags = 0xC0
)

type Kind byte

const (
	KindMLKEM1024P384  Kind = 0x00
	KindMLKEM768X25519 Kind = 0x10
	KindX25519         Kind = 0x20
	KindSymmetric      Kind = 0x30
)

func (f Flags) UV() bool       { return f&FlagUV != 0 }
func (f Flags) Attested() bool { return f&FlagAttested != 0 }
func (f Flags) Kind() Kind     { return Kind(f & kindMask) }
func (f Flags) Hex() string    { return fmt.Sprintf("%02x", byte(f)) }

func (f Flags) WithKind(k Kind) Flags { return f&^kindMask | Flags(k) }

func (f Flags) PlatformSet() string {
	s := ""
	if f&FlagMacOS != 0 {
		s += "macOS+"
	}
	if f&FlagWindows != 0 {
		s += "Windows+"
	}
	return s + "Linux"
}

func (f Flags) PlatformShort() string {
	s := ""
	if f&FlagMacOS != 0 {
		s += "mac+"
	}
	if f&FlagWindows != 0 {
		s += "Win+"
	}
	return s + "Linux"
}

func (f Flags) Check() error {
	switch {
	case f&reservedMask != 0:
		return fmt.Errorf("%w: reserved flag bits set (flags %s)", ErrForeign, f.Hex())
	case f&(FlagWindows|FlagMacOS) != 0:
		return fmt.Errorf("%w: platform set %s is not supported in v1", ErrForeign, f.PlatformSet())
	}
	return nil
}

func (k Kind) Name() string {
	switch k {
	case KindMLKEM1024P384:
		return "mlkem1024p384"
	case KindMLKEM768X25519:
		return "mlkem768x25519"
	case KindX25519:
		return "x25519"
	default:
		return "symmetric"
	}
}

func (k Kind) Token() string {
	switch k {
	case KindMLKEM1024P384:
		return "PQ1024"
	case KindMLKEM768X25519:
		return "PQ768"
	case KindX25519:
		return "X25519"
	default:
		return "Sym"
	}
}

func (k Kind) PostQuantum() bool { return k != KindX25519 }

func (k Kind) HasNative() bool { return k == KindMLKEM768X25519 || k == KindX25519 }

func ParseKEM(name string) (Kind, error) {
	switch name {
	case "mlkem1024p384":
		return KindMLKEM1024P384, nil
	case "mlkem768x25519":
		return KindMLKEM768X25519, nil
	case "x25519":
		return KindX25519, nil
	}
	return 0, fmt.Errorf("unknown KEM %q: use mlkem1024p384, mlkem768x25519 or x25519", name)
}
