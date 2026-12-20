/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

const pinProtocolVersion = 2

type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

type pinProtocol struct {
	platform coseKey
	shared   *secmem.Buf
}

func newPinProtocol(peer coseKey) (*pinProtocol, error) {
	if peer.Kty != 2 || peer.Crv != 1 || len(peer.X) != 32 || len(peer.Y) != 32 {
		return nil, malformed("key agreement is not a P-256 key")
	}
	pub, err := ecdh.P256().NewPublicKey(append(append([]byte{4}, peer.X...), peer.Y...))
	if err != nil {
		return nil, malformed("key agreement: %v", err)
	}
	shared, err := secmem.New(64)
	if err != nil {
		return nil, err
	}
	var failure error
	p := &pinProtocol{shared: shared}
	secmem.Do(func() {
		priv, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			failure = err
			return
		}
		z, err := priv.ECDH(pub)
		if err != nil {
			failure = err
			return
		}
		salt := make([]byte, 32)
		for i, info := range []string{"CTAP2 HMAC key", "CTAP2 AES key"} {
			k, err := hkdf.Key(sha256.New, z, salt, info, 32)
			if err != nil {
				failure = err
				return
			}
			copy(shared.Bytes()[32*i:], k)
			secmem.Zero(k)
		}
		secmem.Zero(z)
		raw := priv.PublicKey().Bytes()
		p.platform = coseKey{Kty: 2, Alg: -25, Crv: 1, X: append([]byte(nil), raw[1:33]...), Y: append([]byte(nil), raw[33:65]...)}
	})
	if failure != nil {
		shared.Wipe()
		return nil, failure
	}
	return p, nil
}

func (p *pinProtocol) wipe() {
	if p != nil {
		p.shared.Wipe()
	}
}

func (p *pinProtocol) encrypt(plaintext []byte) ([]byte, error) {
	if len(plaintext)%aes.BlockSize != 0 {
		return nil, errors.New("PIN protocol plaintext is not block aligned")
	}
	out := make([]byte, aes.BlockSize+len(plaintext))
	if _, err := rand.Read(out[:aes.BlockSize]); err != nil {
		return nil, err
	}
	var failure error
	secmem.Do(func() {
		block, err := aes.NewCipher(p.shared.Bytes()[32:])
		if err != nil {
			failure = err
			return
		}
		cipher.NewCBCEncrypter(block, out[:aes.BlockSize]).CryptBlocks(out[aes.BlockSize:], plaintext)
	})
	return out, failure
}

func (p *pinProtocol) decrypt(ciphertext []byte) (*secmem.Buf, error) {
	if len(ciphertext) < 2*aes.BlockSize || len(ciphertext)%aes.BlockSize != 0 {
		return nil, malformed("PIN protocol ciphertext of %d bytes", len(ciphertext))
	}
	out, err := secmem.New(len(ciphertext) - aes.BlockSize)
	if err != nil {
		return nil, err
	}
	var failure error
	secmem.Do(func() {
		block, err := aes.NewCipher(p.shared.Bytes()[32:])
		if err != nil {
			failure = err
			return
		}
		cipher.NewCBCDecrypter(block, ciphertext[:aes.BlockSize]).CryptBlocks(out.Bytes(), ciphertext[aes.BlockSize:])
	})
	if failure != nil {
		out.Wipe()
		return nil, failure
	}
	return out, nil
}

func authenticate(key, message []byte) []byte {
	var sum []byte
	secmem.Do(func() {
		m := hmac.New(sha256.New, key)
		m.Write(message)
		sum = m.Sum(nil)
	})
	return sum
}

func (p *pinProtocol) authenticate(message []byte) []byte {
	return authenticate(p.shared.Bytes()[:32], message)
}

type Permission byte

const (
	PermMakeCredential Permission = 0x01
	PermGetAssertion   Permission = 0x02
	PermCredMgmt       Permission = 0x04
)

type Token struct {
	buf   *secmem.Buf
	Perms Permission
	UV    bool
	proto *pinProtocol
	spent bool
}

func (t *Token) Spent() bool { return t.spent }

func (t *Token) Wipe() {
	if t == nil {
		return
	}
	t.buf.Wipe()
	t.proto.wipe()
}

func (t *Token) param(message []byte) []byte {
	return authenticate(t.buf.Bytes(), message)
}
