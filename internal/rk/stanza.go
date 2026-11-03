/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"crypto/hpke"
	"encoding/base64"
	"errors"
	"fmt"

	"filippo.io/age"
)

const (
	fileKeyInfo  = "age-plugin-fido2-rk/v1/mlkem1024p384/file-key"
	encSize      = 1665
	sealedSize   = FileKeySize + 16
	nativeX25519 = "X25519"
	nativeHybrid = "mlkem768x25519"
)

var b64 = base64.RawStdEncoding.Strict()

func uvArg(uv bool) string {
	if uv {
		return "uv"
	}
	return "up"
}

func (r *Recipient) Wrap(fileKey []byte) (*age.Stanza, error) {
	if len(fileKey) != FileKeySize {
		return nil, errors.New("the file key is not 16 bytes")
	}
	head := []string{StanzaVersion, uvArg(r.Flags.UV())}
	switch r.Flags.Kind() {
	case KindMLKEM1024P384:
		pk, err := hpke.MLKEM1024P384().NewPublicKey(r.PublicKey)
		if err != nil {
			return nil, err
		}
		out, err := hpke.Seal(pk, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(fileKeyInfo), fileKey)
		if err != nil {
			return nil, err
		}
		if len(out) != encSize+sealedSize {
			return nil, fmt.Errorf("HPKE produced %d bytes", len(out))
		}
		return &age.Stanza{Type: StanzaType, Args: append(head, b64.EncodeToString(out[:encSize])), Body: out[encSize:]}, nil
	case KindMLKEM768X25519, KindX25519:
		native, err := r.nativeRecipient()
		if err != nil {
			return nil, err
		}
		inner, err := native.Wrap(fileKey)
		if err != nil {
			return nil, err
		}
		if len(inner) != 1 {
			return nil, fmt.Errorf("age produced %d stanzas", len(inner))
		}
		return &age.Stanza{Type: StanzaType, Args: append(head, inner[0].Args...), Body: inner[0].Body}, nil
	}
	return nil, errors.New("a symmetric recipient is wrapped with the security key")
}

type Stanza struct {
	UV     bool
	Sym    bool
	Salt   []byte
	Args   []string
	Body   []byte
	Native string
}

func ParseStanza(s *age.Stanza, native bool) (*Stanza, bool) {
	switch s.Type {
	case StanzaType:
	case nativeX25519, nativeHybrid:
		if !native {
			return nil, false
		}
		return &Stanza{UV: true, Args: s.Args, Body: s.Body, Native: s.Type}, true
	default:
		return nil, false
	}
	if len(s.Args) < 2 || s.Args[0] != StanzaVersion {
		return nil, false
	}
	st := &Stanza{Args: s.Args[2:], Body: s.Body}
	switch s.Args[1] {
	case "uv":
		st.UV = true
	case "up":
	default:
		return nil, false
	}
	if len(st.Args) > 0 && st.Args[0] == "sym" {
		if len(st.Args) != 2 || len(s.Body) != sealedSize {
			return nil, false
		}
		salt, err := b64.DecodeString(st.Args[1])
		if err != nil || len(salt) != SecretSize {
			return nil, false
		}
		st.Sym, st.Salt, st.Args = true, salt, nil
	}
	return st, true
}

func (k *Key) Unwrap(st *Stanza) ([]byte, error) {
	if st.Sym || st.UV != k.Flags.UV() {
		return nil, age.ErrIncorrectIdentity
	}
	kind := k.Flags.Kind()
	if st.Native != "" {
		switch {
		case st.Native == nativeX25519 && kind == KindX25519:
			return k.x25519.Unwrap([]*age.Stanza{{Type: nativeX25519, Args: st.Args, Body: st.Body}})
		case st.Native == nativeHybrid && kind == KindMLKEM768X25519:
			return k.hybrid.Unwrap([]*age.Stanza{{Type: nativeHybrid, Args: st.Args, Body: st.Body}})
		}
		return nil, age.ErrIncorrectIdentity
	}
	switch kind {
	case KindMLKEM1024P384:
		if len(st.Args) != 1 || len(st.Body) != sealedSize {
			return nil, age.ErrIncorrectIdentity
		}
		enc, err := b64.DecodeString(st.Args[0])
		if err != nil || len(enc) != encSize {
			return nil, age.ErrIncorrectIdentity
		}
		fileKey, err := hpke.Open(k.hpke, hpke.HKDFSHA384(), hpke.AES256GCM(), []byte(fileKeyInfo), append(enc, st.Body...))
		if err != nil {
			return nil, age.ErrIncorrectIdentity
		}
		return fileKey, nil
	case KindMLKEM768X25519:
		return k.hybrid.Unwrap([]*age.Stanza{{Type: nativeHybrid, Args: st.Args, Body: st.Body}})
	case KindX25519:
		return k.x25519.Unwrap([]*age.Stanza{{Type: nativeX25519, Args: st.Args, Body: st.Body}})
	}
	return nil, age.ErrIncorrectIdentity
}
