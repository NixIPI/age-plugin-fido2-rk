/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"filippo.io/age"
)

const (
	mlkem1024p384PublicKeySize  = 1665
	mlkem768x25519PublicKeySize = 1216
	x25519PublicKeySize         = 32
)

type Alg byte

const (
	AlgES256 Alg = 0x01
	AlgEdDSA Alg = 0x02
	AlgES384 Alg = 0x03
)

func AlgFromCOSE(alg int) (Alg, error) {
	switch alg {
	case -7:
		return AlgES256, nil
	case -8:
		return AlgEdDSA, nil
	case -35:
		return AlgES384, nil
	}
	return 0, fmt.Errorf("unsupported credential algorithm %d", alg)
}

func (a Alg) keySize() int {
	switch a {
	case AlgES256:
		return 33
	case AlgEdDSA:
		return 32
	case AlgES384:
		return 49
	}
	return 0
}

type Recipient struct {
	Flags     Flags
	PublicKey []byte
	Alg       Alg
	CredID    []byte
	CredKey   []byte
}

func (r *Recipient) Bytes() []byte {
	b := []byte{Version, byte(r.Flags)}
	if r.Flags.Kind() != KindSymmetric {
		return append(b, r.PublicKey...)
	}
	b = append(b, byte(r.Alg), byte(len(r.CredID))) // #nosec G115 -- an algorithm byte, and a credential ID of at most 255 bytes
	b = append(b, r.CredID...)
	return append(b, r.CredKey...)
}

func (r *Recipient) String() string {
	s, err := bech32Encode(RecipientHRP, r.Bytes())
	if err != nil {
		panic(err)
	}
	return s
}

func Fingerprint(recipient string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(recipient)))
	h := hex.EncodeToString(sum[:16])
	groups := make([]string, 0, 8)
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return "fp: " + strings.Join(groups, " ")
}

func (r *Recipient) Fingerprint() string { return Fingerprint(r.String()) }

func (r *Recipient) Labels() []string {
	if r.Flags.Kind().PostQuantum() {
		return []string{"postquantum"}
	}
	return nil
}

func (r *Recipient) Native() (string, error) {
	if !r.Flags.UV() || !r.Flags.Kind().HasNative() {
		return "", errors.New("only UV credentials of kind mlkem768x25519 or x25519 have a native recipient")
	}
	if r.Flags.Kind() == KindMLKEM768X25519 {
		return bech32Encode("age1pq", r.PublicKey)
	}
	return bech32Encode("age", r.PublicKey)
}

func ParseRecipient(s string) (*Recipient, error) {
	hrp, data, err := bech32Decode(s)
	if err != nil {
		return nil, fmt.Errorf("malformed recipient: %w", err)
	}
	if hrp != RecipientHRP {
		return nil, fmt.Errorf("not an %s recipient", RecipientHRP)
	}
	return ParseRecipientData(data)
}

func ParseRecipientData(data []byte) (*Recipient, error) {
	if len(data) < 3 {
		return nil, errors.New("malformed recipient: too short")
	}
	if data[0] != Version {
		return nil, fmt.Errorf("unsupported recipient version %#02x", data[0])
	}
	r := &Recipient{Flags: Flags(data[1])}
	if err := r.Flags.Check(); err != nil {
		return nil, err
	}
	rest := data[2:]
	if r.Flags.Kind() == KindSymmetric {
		if err := r.parseSymmetric(rest); err != nil {
			return nil, err
		}
		return r, nil
	}
	r.PublicKey = rest
	if err := r.checkPublicKey(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Recipient) checkPublicKey() error {
	switch r.Flags.Kind() {
	case KindMLKEM1024P384:
		if len(r.PublicKey) != mlkem1024p384PublicKeySize {
			return fmt.Errorf("malformed recipient: %d-byte mlkem1024p384 key", len(r.PublicKey))
		}
		if _, err := hpke.MLKEM1024P384().NewPublicKey(r.PublicKey); err != nil {
			return fmt.Errorf("malformed recipient: %w", err)
		}
	case KindMLKEM768X25519, KindX25519:
		want := map[Kind]int{KindMLKEM768X25519: mlkem768x25519PublicKeySize, KindX25519: x25519PublicKeySize}[r.Flags.Kind()]
		if len(r.PublicKey) != want {
			return fmt.Errorf("malformed recipient: %d-byte %s key", len(r.PublicKey), r.Flags.Kind().Name())
		}
		if _, err := r.nativeRecipient(); err != nil {
			return fmt.Errorf("malformed recipient: %w", err)
		}
	}
	return nil
}

func (r *Recipient) nativeRecipient() (age.Recipient, error) {
	if r.Flags.Kind() == KindMLKEM768X25519 {
		s, err := bech32Encode("age1pq", r.PublicKey)
		if err != nil {
			return nil, err
		}
		return age.ParseHybridRecipient(s)
	}
	s, err := bech32Encode("age", r.PublicKey)
	if err != nil {
		return nil, err
	}
	return age.ParseX25519Recipient(s)
}

func (r *Recipient) parseSymmetric(b []byte) error {
	if len(b) < 3 {
		return errors.New("malformed symmetric recipient: too short")
	}
	r.Alg = Alg(b[0])
	n := int(b[1])
	if r.Alg.keySize() == 0 {
		return fmt.Errorf("malformed symmetric recipient: algorithm %#02x", b[0])
	}
	if n == 0 || len(b) != 2+n+r.Alg.keySize() {
		return errors.New("malformed symmetric recipient: lengths do not add up")
	}
	r.CredID = b[2 : 2+n]
	r.CredKey = b[2+n:]
	if _, err := r.Verifier(); err != nil {
		return fmt.Errorf("malformed symmetric recipient: %w", err)
	}
	return nil
}

type Verifier func(message, sig []byte) bool

func (r *Recipient) Verifier() (Verifier, error) {
	switch r.Alg {
	case AlgEdDSA:
		if len(r.CredKey) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key")
		}
		pub := ed25519.PublicKey(r.CredKey)
		return func(m, sig []byte) bool { return ed25519.Verify(pub, m, sig) }, nil
	case AlgES256, AlgES384:
		curve := elliptic.P256()
		if r.Alg == AlgES384 {
			curve = elliptic.P384()
		}
		pub, err := decompress(curve, r.CredKey)
		if err != nil {
			return nil, err
		}
		return func(m, sig []byte) bool {
			if r.Alg == AlgES384 {
				d := sha512Sum384(m)
				return ecdsa.VerifyASN1(pub, d, sig)
			}
			d := sha256.Sum256(m)
			return ecdsa.VerifyASN1(pub, d[:], sig)
		}, nil
	}
	return nil, fmt.Errorf("unsupported algorithm %#02x", byte(r.Alg))
}

func decompress(curve elliptic.Curve, b []byte) (*ecdsa.PublicKey, error) {
	params := curve.Params()
	size := (params.BitSize + 7) / 8
	if len(b) != 1+size || (b[0] != 2 && b[0] != 3) {
		return nil, errors.New("not a compressed point")
	}
	p := params.P
	x := new(big.Int).SetBytes(b[1:])
	if x.Cmp(p) >= 0 {
		return nil, errors.New("point out of range")
	}
	y2 := new(big.Int).Exp(x, big.NewInt(3), p)
	y2.Sub(y2, new(big.Int).Lsh(x, 1))
	y2.Sub(y2, x)
	y2.Add(y2, params.B)
	y2.Mod(y2, p)
	y := new(big.Int).ModSqrt(y2, p)
	if y == nil {
		return nil, errors.New("point not on the curve")
	}
	if y.Bit(0) != uint(b[0]&1) {
		y.Sub(p, y)
	}
	raw := make([]byte, 1+2*size)
	raw[0] = 4
	x.FillBytes(raw[1 : 1+size])
	y.FillBytes(raw[1+size:])
	return ecdsa.ParseUncompressedPublicKey(curve, raw)
}

func CompressPoint(pub *ecdsa.PublicKey) ([]byte, error) {
	raw, err := pub.Bytes()
	if err != nil {
		return nil, err
	}
	size := (len(raw) - 1) / 2
	out := make([]byte, 1+size)
	out[0] = 2 | raw[len(raw)-1]&1
	copy(out[1:], raw[1:1+size])
	return out, nil
}
