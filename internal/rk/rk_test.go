/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

func secret(b byte) []byte { return bytes.Repeat([]byte{b}, SecretSize) }

func TestBech32BIP173(t *testing.T) {
	for _, s := range []string{
		"A12UEL5L",
		"a12uel5l",
		"an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
		"abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
		"split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
		"?1ezyfcl",
	} {
		if _, _, err := bech32Decode(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range []string{"pzry9x0s0muk", "1pzry9x0s0muk", "x1b4n0q5v", "li1dgmt3", "A1G7SGD8", "10a06t8", "1qzzfhee", "a12UEL5L"} {
		if _, _, err := bech32Decode(s); err == nil {
			t.Errorf("%s: accepted", s)
		}
	}
}

func TestIdentityConstants(t *testing.T) {
	if got := plugin.EncodeIdentity(PluginName, nil); got != EmptyIdentity {
		t.Fatalf("age encodes the empty identity as %s", got)
	}
	if got := (&Identity{Kind: IdentityEmpty}).String(); got != EmptyIdentity {
		t.Fatalf("empty identity %s", got)
	}
	if got := (&Identity{Kind: IdentityNative}).String(); got != NativeIdentity {
		t.Fatalf("native opt-in identity %s", got)
	}
	if got := plugin.EncodeIdentity(PluginName, []byte{1, 1}); got != NativeIdentity {
		t.Fatalf("age encodes the native opt-in identity as %s", got)
	}
	for _, s := range []string{EmptyIdentity, NativeIdentity, strings.ToLower(EmptyIdentity)} {
		if _, err := ParseIdentity(s); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

func TestPinnedIdentity(t *testing.T) {
	id := []byte("credential-id")
	for _, tc := range []struct {
		flags  Flags
		native bool
		ok     bool
	}{
		{FlagUV | FlagAttested, false, true},
		{FlagUV | Flags(KindX25519), true, true},
		{FlagUV | Flags(KindMLKEM768X25519), true, true},
		{FlagUV, true, false},
		{Flags(KindX25519), true, false},
		{FlagUV | FlagWindows, false, false},
		{FlagUV | 0x40, false, false},
	} {
		i, err := PinnedIdentity(tc.flags, id, tc.native)
		if (err == nil) != tc.ok {
			t.Errorf("flags %s native %v: %v", tc.flags.Hex(), tc.native, err)
			continue
		}
		if !tc.ok {
			continue
		}
		back, err := ParseIdentity(i.String())
		if err != nil || back.Kind != i.Kind || back.Flags != tc.flags || !bytes.Equal(back.CredID, id) {
			t.Errorf("round trip of %s: %+v, %v", i, back, err)
		}
		if got := plugin.EncodeIdentity(PluginName, i.Bytes()); got != i.String() {
			t.Errorf("age encodes it as %s", got)
		}
	}
	if _, err := ParseIdentity(plugin.EncodeIdentity(PluginName, []byte{1, 9})); err == nil {
		t.Error("unknown identity kind accepted")
	}
	if _, err := ParseIdentity(plugin.EncodeIdentity("other", nil)); err == nil {
		t.Error("another plugin's identity accepted")
	}
}

func TestUserID(t *testing.T) {
	now := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)
	u, err := NewUserID(FlagUV|FlagAttested, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := u.Bytes()
	if len(b) != 23 || b[0] != 1 || b[1] != 0x03 || string(b[18:]) != "Linux" {
		t.Fatalf("user.id %x", b)
	}
	back, err := ParseUserID(b)
	if err != nil || back != u {
		t.Fatalf("round trip: %+v, %v", back, err)
	}
	if got := back.Created().Format(time.DateOnly); got != "2026-10-18" {
		t.Fatalf("created %s", got)
	}
	bad := func(mutate func([]byte) []byte) {
		t.Helper()
		c := mutate(append([]byte(nil), b...))
		if _, err := ParseUserID(c); !errors.Is(err, ErrForeign) {
			t.Errorf("%x accepted: %v", c, err)
		}
	}
	bad(func(c []byte) []byte { c[0] = 2; return c })
	bad(func(c []byte) []byte { c[1] |= 0x80; return c })
	bad(func(c []byte) []byte { c[1] |= byte(FlagWindows); return append(c[:18], "Windows+Linux"...) })
	bad(func(c []byte) []byte { c[1] |= byte(FlagMacOS); return append(c[:18], "macOS+Linux"...) })
	bad(func(c []byte) []byte { return append(c[:18], "linux"...) })
	bad(func(c []byte) []byte { return c[:20] })
	if _, err := NewUserID(FlagWindows, now, rand.Reader); err == nil {
		t.Error("Windows flag issued in v1")
	}
	if _, err := NewUserID(0, time.Date(2150, 1, 1, 0, 0, 0, 0, time.UTC), rand.Reader); err == nil {
		t.Error("a date past 2149 accepted")
	}
}

func TestPlatformSetRendering(t *testing.T) {
	for flags, want := range map[Flags][2]string{
		0:                       {"Linux", "Linux"},
		FlagWindows:             {"Windows+Linux", "Win+Linux"},
		FlagMacOS:               {"macOS+Linux", "mac+Linux"},
		FlagMacOS | FlagWindows: {"macOS+Windows+Linux", "mac+Win+Linux"},
	} {
		if flags.PlatformSet() != want[0] || flags.PlatformShort() != want[1] {
			t.Errorf("%s: %s, %s", flags.Hex(), flags.PlatformSet(), flags.PlatformShort())
		}
	}
}

func TestDisplayNames(t *testing.T) {
	for _, tc := range []struct {
		label string
		flags Flags
		want  string
	}{
		{"laptop", FlagUV, "laptop - Age - Linux - PQ1024"},
		{"", FlagUV, "Age - Linux - PQ1024"},
		{"ci", FlagUV | Flags(KindMLKEM768X25519), "ci - Age - Linux - PQ768"},
		{"ci-touch", Flags(KindX25519), "ci-touch - Age - Linux - X25519 - no-UV"},
		{"vault", FlagUV | Flags(KindSymmetric), "vault - Age - Linux - Sym"},
	} {
		if got := DisplayName(tc.label, tc.flags); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
	worst := DisplayName(strings.Repeat("x", LabelMax), FlagWindows|FlagMacOS|Flags(KindX25519))
	if len(worst) != DisplayNameMax {
		t.Fatalf("the longest display name is %d bytes", len(worst))
	}
	if CheckLabel(strings.Repeat("ü", 12)+"x") != nil || CheckLabel(strings.Repeat("ü", 13)) == nil {
		t.Error("label budget is not 25 bytes")
	}
	for _, s := range []string{"", "tab\there", "\xff", "nul\x00"} {
		if CheckLabel(s) == nil {
			t.Errorf("label %q accepted", s)
		}
	}
	if CheckDisplayName(strings.Repeat("d", 65)) == nil || CheckDisplayName(strings.Repeat("d", 64)) != nil {
		t.Error("display-name limit is not 64 bytes")
	}
}

func TestInfoStrings(t *testing.T) {
	for flags, want := range map[Flags]string{
		FlagUV | FlagAttested:                        "age-plugin-fido2-rk/v1/mlkem1024p384/flags=03",
		FlagUV | Flags(KindMLKEM768X25519):           "age-plugin-fido2-rk/v1/mlkem768x25519/flags=11",
		Flags(KindX25519):                            "age-plugin-fido2-rk/v1/x25519/flags=20",
		FlagUV | FlagAttested | Flags(KindSymmetric): "age-plugin-fido2-rk/v1/symmetric/flags=33",
	} {
		if got := Info(flags); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}
	if Salt != sha256.Sum256([]byte("age-plugin-fido2-rk/v1/salt")) {
		t.Error("salt")
	}
}

var recipientPattern = regexp.MustCompile(`^age1fido2-rk1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$`)

func TestKeyKinds(t *testing.T) {
	fileKey := bytes.Repeat([]byte{0x42}, FileKeySize)
	for _, tc := range []struct {
		flags  Flags
		pkSize int
		label  bool
	}{
		{FlagUV | FlagAttested, 1665, true},
		{FlagUV | Flags(KindMLKEM768X25519), 1216, true},
		{FlagUV | Flags(KindX25519), 32, false},
		{Flags(KindX25519), 32, false},
	} {
		key, err := DeriveKey(secret(1), tc.flags)
		if err != nil {
			t.Fatal(err)
		}
		r, err := key.Recipient()
		if err != nil {
			t.Fatal(err)
		}
		if len(r.PublicKey) != tc.pkSize {
			t.Errorf("%s: %d-byte public key", tc.flags.Hex(), len(r.PublicKey))
		}
		s := r.String()
		if !recipientPattern.MatchString(s) || plugin.EncodeRecipient(PluginName, r.Bytes()) != s {
			t.Errorf("%s: recipient %.40s…", tc.flags.Hex(), s)
		}
		if (len(r.Labels()) == 1) != tc.label {
			t.Errorf("%s: labels %v", tc.flags.Hex(), r.Labels())
		}
		parsed, err := ParseRecipient(s)
		if err != nil {
			t.Fatal(err)
		}
		stanza, err := parsed.Wrap(fileKey)
		if err != nil {
			t.Fatal(err)
		}
		if stanza.Type != StanzaType || stanza.Args[0] != "1" || stanza.Args[1] != uvArg(tc.flags.UV()) {
			t.Errorf("%s: stanza %s %v", tc.flags.Hex(), stanza.Type, stanza.Args[:2])
		}
		st, ok := ParseStanza(stanza, false)
		if !ok {
			t.Fatalf("%s: own stanza not claimed", tc.flags.Hex())
		}
		got, err := key.Unwrap(st)
		if err != nil || !bytes.Equal(got, fileKey) {
			t.Fatalf("%s: unwrap: %x, %v", tc.flags.Hex(), got, err)
		}
		other, _ := DeriveKey(secret(2), tc.flags)
		if _, err := other.Unwrap(st); !errors.Is(err, age.ErrIncorrectIdentity) {
			t.Errorf("%s: another secret unwrapped: %v", tc.flags.Hex(), err)
		}
		flipped, _ := DeriveKey(secret(1), tc.flags^FlagAttested)
		if fr, _ := flipped.Recipient(); bytes.Equal(fr.PublicKey, r.PublicKey) {
			t.Errorf("%s: flags not bound into the key", tc.flags.Hex())
		}
	}
}

func TestMLKEM1024P384Stanza(t *testing.T) {
	key, _ := DeriveKey(secret(3), FlagUV)
	r, _ := key.Recipient()
	s, err := r.Wrap(make([]byte, FileKeySize))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := b64.DecodeString(s.Args[2])
	if err != nil || len(enc) != 1665 || len(s.Body) != 32 || len(s.Args) != 3 {
		t.Fatalf("enc %d bytes, body %d bytes, %d args", len(enc), len(s.Body), len(s.Args))
	}
	if n := len(r.String()); n < 2600 || n > 2800 {
		t.Errorf("recipient is %d characters", n)
	}
}

func TestNative(t *testing.T) {
	fileKey := bytes.Repeat([]byte{7}, FileKeySize)
	for _, kind := range []Kind{KindMLKEM768X25519, KindX25519} {
		flags := FlagUV | Flags(kind)
		key, _ := DeriveKey(secret(4), flags)
		r, _ := key.Recipient()
		native, err := r.Native()
		if err != nil {
			t.Fatal(err)
		}
		var nr age.Recipient
		if kind == KindX25519 {
			if !strings.HasPrefix(native, "age1") || native != key.x25519.Recipient().String() {
				t.Fatalf("native %s", native)
			}
			nr, _ = age.ParseX25519Recipient(native)
		} else {
			if !strings.HasPrefix(native, "age1pq1") || native != key.hybrid.Recipient().String() {
				t.Fatalf("native %.20s", native)
			}
			nr, _ = age.ParseHybridRecipient(native)
		}
		stanzas, err := nr.Wrap(fileKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := ParseStanza(stanzas[0], false); ok {
			t.Error("native stanza claimed without opt-in")
		}
		st, ok := ParseStanza(stanzas[0], true)
		if !ok || !st.UV {
			t.Fatal("native stanza not claimed as UV")
		}
		if got, err := key.Unwrap(st); err != nil || !bytes.Equal(got, fileKey) {
			t.Fatalf("native unwrap: %v", err)
		}
	}
	for _, flags := range []Flags{FlagUV, Flags(KindX25519), FlagUV | Flags(KindSymmetric)} {
		r := &Recipient{Flags: flags}
		if _, err := r.Native(); err == nil {
			t.Errorf("%s: native recipient issued", flags.Hex())
		}
	}
}

func TestStanzaClaims(t *testing.T) {
	for _, tc := range []struct {
		s  age.Stanza
		ok bool
	}{
		{age.Stanza{Type: "fido2-rk", Args: []string{"1", "uv", "x"}}, true},
		{age.Stanza{Type: "fido2-rk", Args: []string{"2", "uv", "x"}}, false},
		{age.Stanza{Type: "fido2-rk", Args: []string{"1", "UV", "x"}}, false},
		{age.Stanza{Type: "fido2-rk", Args: []string{"1"}}, false},
		{age.Stanza{Type: "fido2-rk", Args: []string{"1", "up", "sym", b64.EncodeToString(secret(0))}, Body: make([]byte, 32)}, true},
		{age.Stanza{Type: "fido2-rk", Args: []string{"1", "up", "sym", "short"}, Body: make([]byte, 32)}, false},
		{age.Stanza{Type: "scrypt", Args: []string{"1", "uv"}}, false},
	} {
		if _, ok := ParseStanza(&tc.s, true); ok != tc.ok {
			t.Errorf("%s %v: claimed %v", tc.s.Type, tc.s.Args, ok)
		}
	}
}

func TestSymmetric(t *testing.T) {
	flags := FlagUV | FlagAttested | Flags(KindSymmetric)
	k, err := SymmetricKey(secret(5), flags)
	if err != nil {
		t.Fatal(err)
	}
	fileKey := bytes.Repeat([]byte{9}, FileKeySize)
	body, err := SealSymmetric(k, fileKey)
	if err != nil || len(body) != 32 {
		t.Fatalf("body %d bytes, %v", len(body), err)
	}
	salt := secret(6)
	st, ok := ParseStanza(SymmetricStanza(true, salt, body), false)
	if !ok || !st.Sym || !bytes.Equal(st.Salt, salt) || !st.UV {
		t.Fatalf("symmetric stanza %+v", st)
	}
	if got, err := OpenSymmetric(k, st.Body); err != nil || !bytes.Equal(got, fileKey) {
		t.Fatalf("open: %v", err)
	}
	k2, _ := SymmetricKey(secret(5), flags^FlagAttested)
	if _, err := OpenSymmetric(k2, body); err == nil {
		t.Error("flags not bound into the wrapping key")
	}
	if _, err := DeriveKey(secret(5), flags); err == nil {
		t.Error("a symmetric credential derived a key pair")
	}
}

func TestSymmetricRecipient(t *testing.T) {
	msg := []byte("authenticator data and client data hash")
	ec := func(curve elliptic.Curve, alg Alg, digest func([]byte) []byte) (*Recipient, []byte) {
		priv, _ := ecdsa.GenerateKey(curve, rand.Reader)
		c, err := CompressPoint(&priv.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		sig, _ := ecdsa.SignASN1(rand.Reader, priv, digest(msg))
		return &Recipient{Flags: FlagUV | Flags(KindSymmetric), Alg: alg, CredID: []byte("id-1"), CredKey: c}, sig
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	edR := &Recipient{Flags: Flags(KindSymmetric), Alg: AlgEdDSA, CredID: bytes.Repeat([]byte{1}, 64), CredKey: pub}
	r256, sig256 := ec(elliptic.P256(), AlgES256, func(m []byte) []byte { d := sha256.Sum256(m); return d[:] })
	r384, sig384 := ec(elliptic.P384(), AlgES384, func(m []byte) []byte { d := sha512.Sum384(m); return d[:] })
	for _, tc := range []struct {
		r   *Recipient
		sig []byte
	}{{r256, sig256}, {r384, sig384}, {edR, ed25519.Sign(priv, msg)}} {
		back, err := ParseRecipient(tc.r.String())
		if err != nil {
			t.Fatal(err)
		}
		if back.Alg != tc.r.Alg || !bytes.Equal(back.CredID, tc.r.CredID) || !bytes.Equal(back.CredKey, tc.r.CredKey) {
			t.Fatalf("alg %d: round trip", tc.r.Alg)
		}
		if len(back.Labels()) != 1 {
			t.Error("a symmetric recipient is not labeled postquantum")
		}
		verify, err := back.Verifier()
		if err != nil || !verify(msg, tc.sig) || verify(append(msg, 0), tc.sig) {
			t.Fatalf("alg %d: verification", tc.r.Alg)
		}
		if _, err := back.Wrap(make([]byte, FileKeySize)); err == nil {
			t.Error("a symmetric recipient wrapped without the key")
		}
	}
	bad := *r256
	bad.CredKey = append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...)
	if _, err := ParseRecipient(bad.String()); err == nil {
		t.Error("an off-curve point accepted")
	}
}

func TestRecipientRejects(t *testing.T) {
	key, _ := DeriveKey(secret(8), FlagUV|Flags(KindX25519))
	r, _ := key.Recipient()
	for _, data := range [][]byte{
		append([]byte{2, byte(r.Flags)}, r.PublicKey...),
		append([]byte{1, byte(r.Flags | FlagWindows)}, r.PublicKey...),
		append([]byte{1, byte(r.Flags | 0x40)}, r.PublicKey...),
		append([]byte{1, byte(r.Flags)}, r.PublicKey[:31]...),
		append([]byte{1, byte(FlagUV)}, r.PublicKey...),
	} {
		if _, err := ParseRecipient(plugin.EncodeRecipient(PluginName, data)); err == nil {
			t.Errorf("recipient %x… accepted", data[:2])
		}
	}
	if _, err := ParseRecipient(plugin.EncodeRecipient("other", r.Bytes())); err == nil {
		t.Error("another plugin's recipient accepted")
	}
}

func TestFingerprint(t *testing.T) {
	fp := Fingerprint("age1fido2-rk1example")
	if !regexp.MustCompile(`^fp: [0-9a-f]{4}( [0-9a-f]{4}){7}$`).MatchString(fp) {
		t.Fatalf("fingerprint %q", fp)
	}
}

func TestOutputSize(t *testing.T) {
	if _, err := DeriveKey(make([]byte, 31), FlagUV); !errors.Is(err, ErrOutputSize) {
		t.Fatal(err)
	}
}
