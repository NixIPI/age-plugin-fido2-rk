/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"crypto/sha256"
	"testing"
)

func FuzzParseAuthData(f *testing.F) {
	h := sha256.Sum256([]byte("age-plugin-fido2-rk"))
	f.Add(append(h[:], 0x05, 0, 0, 0, 1))
	f.Add(append(append(h[:], 0x45, 0, 0, 0, 1), make([]byte, 18)...))
	f.Add(append(h[:], 0x85, 0, 0, 0, 1, 0xa1, 0x6b, 'h', 'm', 'a', 'c', '-', 's', 'e', 'c', 'r', 'e', 't', 0x40))
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := ParseAuthData(raw)
		if err != nil {
			return
		}
		_, _, _ = d.ExtensionBytes("hmac-secret")
		_, _ = d.ExtensionInt("credProtect")
		if d.CredKey != nil {
			_ = d.CredKey.Verify(raw, raw)
		}
	})
}

func FuzzResponses(f *testing.F) {
	f.Add([]byte{0xa1, 0x01, 0x81, 0x68, 'F', 'I', 'D', 'O', '_', '2', '_', '1'})
	f.Add([]byte{0xa2, 0x01, 0xa2, 0x62, 'i', 'd', 0x41, 1, 0x64, 't', 'y', 'p', 'e', 0x6a, 'p', 'u', 'b', 'l', 'i', 'c', '-', 'k', 'e', 'y', 0x05, 0x19, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, raw []byte) {
		var info Info
		if unmarshal(raw, &info) == nil {
			_ = Requirements(&info)
			_ = info.Firmware()
			_ = info.AAGUIDString()
		}
		var ga getAssertionResponse
		if unmarshal(raw, &ga) == nil {
			a := &Authenticator{}
			_ = a.assertion(ga, AssertionRequest{RPID: "age-plugin-fido2-rk", AllowList: [][]byte{{1}}}, nil)
		}
		var cm credMgmtResponse
		if unmarshal(raw, &cm) == nil && cm.PublicKey != nil {
			_, _ = ParseCOSEKey(cm.PublicKey)
		}
		var pin clientPINResponse
		_ = unmarshal(raw, &pin)
	})
}

func FuzzDescriptor(f *testing.F) {
	f.Add([]byte{0x06, 0xd0, 0xf1, 0x09, 0x01})
	f.Add([]byte{0xfe, 0x02, 0x00, 0x01, 0x02})
	f.Fuzz(func(t *testing.T, desc []byte) {
		_ = IsFIDODescriptor(desc)
	})
}
