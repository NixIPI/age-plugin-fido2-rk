/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"errors"

	"filippo.io/age"
	"golang.org/x/crypto/chacha20poly1305"
)

var zeroNonce [chacha20poly1305.NonceSize]byte

func SealSymmetric(key, fileKey []byte) ([]byte, error) {
	if len(fileKey) != FileKeySize {
		return nil, errors.New("the file key is not 16 bytes")
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, zeroNonce[:], fileKey, nil), nil // #nosec G407 -- the key seals one file key only (RK-format-86021a)
}

func OpenSymmetric(key, body []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	fileKey, err := aead.Open(nil, zeroNonce[:], body, nil)
	if err != nil || len(fileKey) != FileKeySize {
		return nil, age.ErrIncorrectIdentity
	}
	return fileKey, nil
}

func SymmetricStanza(uv bool, salt, body []byte) *age.Stanza {
	return &age.Stanza{
		Type: StanzaType,
		Args: []string{StanzaVersion, uvArg(uv), "sym", b64.EncodeToString(salt)},
		Body: body,
	}
}
