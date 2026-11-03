/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"

	"filippo.io/age"
)

var ErrOutputSize = errors.New("the hmac-secret output is not 32 bytes")

func Info(flags Flags) string {
	return "age-plugin-fido2-rk/v1/" + flags.Kind().Name() + "/flags=" + flags.Hex()
}

func expand(h []byte, flags Flags) ([]byte, error) {
	if len(h) != SecretSize {
		return nil, ErrOutputSize
	}
	return hkdf.Key(sha256.New, h, nil, Info(flags), SecretSize)
}

type Key struct {
	Flags  Flags
	hpke   hpke.PrivateKey
	hybrid *age.HybridIdentity
	x25519 *age.X25519Identity
}

func DeriveKey(h []byte, flags Flags) (*Key, error) {
	if err := flags.Check(); err != nil {
		return nil, err
	}
	if flags.Kind() == KindSymmetric {
		return nil, errors.New("a symmetric credential has no key pair")
	}
	seed, err := expand(h, flags)
	if err != nil {
		return nil, err
	}
	defer zero(seed)
	k := &Key{Flags: flags}
	switch flags.Kind() {
	case KindMLKEM1024P384:
		k.hpke, err = hpke.MLKEM1024P384().DeriveKeyPair(seed)
	case KindMLKEM768X25519:
		var s string
		if s, err = bech32Encode("AGE-SECRET-KEY-PQ-", seed); err == nil {
			k.hybrid, err = age.ParseHybridIdentity(s)
		}
	case KindX25519:
		var s string
		if s, err = bech32Encode("AGE-SECRET-KEY-", seed); err == nil {
			k.x25519, err = age.ParseX25519Identity(s)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("deriving the %s key: %w", flags.Kind().Name(), err)
	}
	return k, nil
}

func (k *Key) Recipient() (*Recipient, error) {
	r := &Recipient{Flags: k.Flags}
	switch k.Flags.Kind() {
	case KindMLKEM1024P384:
		r.PublicKey = k.hpke.PublicKey().Bytes()
		return r, nil
	case KindMLKEM768X25519:
		return r, r.publicFromNative(k.hybrid.Recipient().String())
	case KindX25519:
		return r, r.publicFromNative(k.x25519.Recipient().String())
	}
	return nil, errors.New("a symmetric credential has no key pair")
}

func (r *Recipient) publicFromNative(s string) error {
	_, data, err := bech32Decode(s)
	if err != nil {
		return err
	}
	r.PublicKey = data
	return nil
}

func SymmetricKey(h []byte, flags Flags) ([]byte, error) {
	if flags.Kind() != KindSymmetric {
		return nil, errors.New("not a symmetric credential")
	}
	return expand(h, flags)
}

//go:noinline
func zero(b []byte) {
	clear(b)
}
