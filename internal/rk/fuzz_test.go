/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"strings"
	"testing"

	"filippo.io/age"
)

func FuzzParseRecipient(f *testing.F) {
	key, _ := DeriveKey(secret(1), FlagUV|Flags(KindX25519))
	r, _ := key.Recipient()
	f.Add(r.String())
	f.Add("age1fido2-rk1qyqsqqqq")
	f.Fuzz(func(t *testing.T, s string) {
		r, err := ParseRecipient(s)
		if err != nil {
			return
		}
		if back, err := ParseRecipient(r.String()); err != nil || back.String() != r.String() {
			t.Fatalf("round trip of %q", s)
		}
	})
}

func FuzzParseRecipientData(f *testing.F) {
	f.Add([]byte{1, 0x30, 1, 2, 0xaa, 0xbb})
	f.Add([]byte{1, 0x21})
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := ParseRecipientData(data); err == nil {
			_ = r.String()
			_ = r.Fingerprint()
		}
	})
}

func FuzzParseIdentity(f *testing.F) {
	f.Add(EmptyIdentity)
	f.Add(NativeIdentity)
	f.Add(strings.ToLower(EmptyIdentity))
	f.Fuzz(func(t *testing.T, s string) {
		id, err := ParseIdentity(s)
		if err != nil {
			return
		}
		if back, err := ParseIdentity(id.String()); err != nil || back.Kind != id.Kind {
			t.Fatalf("round trip of %q", s)
		}
	})
}

func FuzzParseUserID(f *testing.F) {
	f.Add([]byte{1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x00, 'L', 'i', 'n', 'u', 'x'})
	f.Fuzz(func(t *testing.T, b []byte) {
		u, err := ParseUserID(b)
		if err != nil {
			return
		}
		if string(u.Bytes()) != string(b) {
			t.Fatalf("user.id %x does not round-trip", b)
		}
	})
}

func FuzzStanza(f *testing.F) {
	f.Add("fido2-rk", "1 uv AAAA", []byte{1, 2, 3})
	f.Add("fido2-rk", "1 up sym "+b64.EncodeToString(make([]byte, 32)), make([]byte, 32))
	f.Add("X25519", "AAAA", make([]byte, 32))
	keys := map[Kind]*Key{}
	for _, k := range []Kind{KindMLKEM1024P384, KindMLKEM768X25519, KindX25519} {
		keys[k], _ = DeriveKey(secret(9), FlagUV|Flags(k))
	}
	f.Fuzz(func(t *testing.T, typ, args string, body []byte) {
		s := &age.Stanza{Type: typ, Args: strings.Fields(args), Body: body}
		st, ok := ParseStanza(s, true)
		if !ok {
			return
		}
		for _, k := range keys {
			_, _ = k.Unwrap(st)
		}
	})
}
