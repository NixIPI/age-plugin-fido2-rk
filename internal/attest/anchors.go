/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package attest

import "embed"

//go:embed anchors/*.pem
var anchorFS embed.FS

type Anchor struct {
	File   string
	Source string
	SHA256 string
	Root   bool
}

var Anchors = []Anchor{
	{"yubico-u2f-root-ca-serial-457200631.pem", "https://developers.yubico.com/PKI/yubico-ca-certs.txt", "0fa1386f80eb8713263ae5c1d84deb455bdf08aea50ab05503cefee82b092d42", true},
	{"yubico-fido-root-ca-serial-450203556.pem", "https://developers.yubico.com/PKI/yubico-ca-certs.txt", "35f1a54b353bfb711e6d42adbeb76c0e9dead095018e6a94783ba2192fd6faad", true},
	{"yubico-attestation-root-1.pem", "https://developers.yubico.com/PKI/yubico-ca-1.pem", "62760c6a6ef91679f454c8902b80fd009825b3f25da90f1fbace2ec6586cd5a8", true},
	{"yubico-attestation-intermediate-a-1.pem", "https://developers.yubico.com/PKI/yubico-intermediate.pem", "4698a1d3389c3ec60016c216250f1d0439922832d65142327436376dc2942b55", false},
	{"yubico-attestation-intermediate-b-1.pem", "https://developers.yubico.com/PKI/yubico-intermediate.pem", "d4cc3f456fdaf4e7812a21aab1dfe9d8e27d24e2fd2d6f21c9940109f0daa754", false},
	{"yubico-fido-attestation-a-1.pem", "https://developers.yubico.com/PKI/yubico-intermediate.pem", "4ebabc9cbc964f722c985f3784d057e9ef5dcf454dcb4f767fccca58cf16a4e8", false},
	{"yubico-fido-attestation-b-1.pem", "https://developers.yubico.com/PKI/yubico-intermediate.pem", "4eadda86ff62cff987e111a07910d8554de42f71d5d6da7744610e09012dd319", false},
	{"yubico-fido-attestation-b2-1.pem", "https://developers.yubico.com/PKI/yubico-intermediate.pem", "3c6fe819adbd80afe75dc90af7bba34c95b2b7ac64384816e033f63b7c93848b", false},
}
