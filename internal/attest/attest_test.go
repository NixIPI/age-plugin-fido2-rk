/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"github.com/nixipi/age-plugin-fido2-rk/internal/ctap/mockkey"
	"github.com/nixipi/age-plugin-fido2-rk/internal/rk"
)

func TestAnchors(t *testing.T) {
	certs := map[string]*x509.Certificate{}
	for _, a := range Anchors {
		raw, err := anchorFS.ReadFile("anchors/" + a.File)
		if err != nil {
			t.Fatal(err)
		}
		c, err := parsePEM(raw)
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(c.Raw); hex.EncodeToString(sum[:]) != a.SHA256 {
			t.Errorf("%s: SHA-256 %x, recorded %s", a.File, sum, a.SHA256)
		}
		if a.Root != (c.Subject.String() == c.Issuer.String()) || !c.IsCA {
			t.Errorf("%s: root %v, subject %s, issuer %s", a.File, a.Root, c.Subject, c.Issuer)
		}
		certs[c.Subject.CommonName] = c
	}
	for _, chain := range [][]string{
		{"Yubico FIDO Attestation B2 1", "Yubico Attestation Intermediate B 1", "Yubico Attestation Root 1"},
		{"Yubico FIDO Attestation B 1", "Yubico Attestation Intermediate B 1", "Yubico Attestation Root 1"},
		{"Yubico FIDO Attestation A 1", "Yubico Attestation Intermediate A 1", "Yubico Attestation Root 1"},
	} {
		for i := 0; i+1 < len(chain); i++ {
			c, p := certs[chain[i]], certs[chain[i+1]]
			if c == nil || p == nil || c.CheckSignatureFrom(p) != nil {
				t.Errorf("%s is not signed by %s", chain[i], chain[i+1])
			}
		}
	}
	for _, root := range []string{"Yubico U2F Root CA Serial 457200631", "Yubico FIDO Root CA Serial 450203556", "Yubico Attestation Root 1"} {
		if certs[root] == nil {
			t.Errorf("%s is missing", root)
		}
	}
	if _, err := NewVerifier(nil); err != nil {
		t.Fatal(err)
	}
}

type pki struct {
	rootPEM []byte
	leaf    []byte
	inter   []byte
	key     *ecdsa.PrivateKey
}

func newPKI(t *testing.T, aaguid []byte, ou string, leafCA bool) *pki {
	t.Helper()
	tmpl := func(cn string, ca bool) *x509.Certificate {
		serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
		return &x509.Certificate{
			SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		}
	}
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootT := tmpl("Test Root", true)
	rootDER, _ := x509.CreateCertificate(rand.Reader, rootT, rootT, &rootKey.PublicKey, rootKey)
	root, _ := x509.ParseCertificate(rootDER)
	interT := tmpl("Test Intermediate", true)
	interDER, _ := x509.CreateCertificate(rand.Reader, interT, root, &interKey.PublicKey, rootKey)
	inter, _ := x509.ParseCertificate(interDER)
	leafT := tmpl("Test Key Serial 1", leafCA)
	leafT.KeyUsage = x509.KeyUsageDigitalSignature
	leafT.Subject.OrganizationalUnit = []string{ou}
	if aaguid != nil {
		v, _ := asn1.Marshal(aaguid)
		leafT.ExtraExtensions = []pkix.Extension{{Id: oidAAGUID, Value: v}}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafT, inter, &leafKey.PublicKey, interKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pki{rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), leaf: leafDER, inter: interDER, key: leafKey}
}

type attester struct {
	fmt   string
	key   *ecdsa.PrivateKey
	chain [][]byte
}

func attestation(t *testing.T, att attester, rpID string) *ctap.Attestation {
	t.Helper()
	k := mockkey.Start(t, "1234")
	k.Attester(t, att.fmt, att.key, att.chain)
	a, err := ctap.Open(context.Background(), k.Device(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = a.Close() }()
	tok, err := a.TokenWithPIN(context.Background(), []byte("1234"), ctap.PermMakeCredential, rpID)
	if err != nil {
		t.Fatal(err)
	}
	defer tok.Wipe()
	cdh := sha256.Sum256([]byte("challenge"))
	at, err := a.MakeCredential(context.Background(), rpID, rpID, ctap.MakeCredentialRequest{
		ClientDataHash: cdh[:], User: ctap.User{ID: []byte("u"), DisplayName: "d"}, Algs: []int{-7}, CredProtect: 3, Token: tok,
	})
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestVerify(t *testing.T) {
	aaguid := make([]byte, 16)
	for i := range aaguid {
		aaguid[i] = 0xaa
	}
	good := newPKI(t, aaguid, "Authenticator Attestation", false)
	v, err := NewVerifier(good.rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	at := attestation(t, attester{"packed", good.key, [][]byte{good.leaf, good.inter}}, rk.RPID)
	name, err := v.Verify(at, true)
	if err != nil {
		t.Fatal(err)
	}
	if name != "Test Key Serial 1" {
		t.Errorf("a root from --attestation-roots named %q, not the leaf's subject", name)
	}
	block, _ := pem.Decode(good.rootPEM)
	root, _ := x509.ParseCertificate(block.Bytes)
	v.embedded.AddCert(root)
	if name, _ := v.Verify(at, true); name != anchorVendor {
		t.Errorf("a chain to an embedded root named %q", name)
	}

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongAAGUID := newPKI(t, make([]byte, 16), "Authenticator Attestation", false)
	noOU := newPKI(t, aaguid, "Something Else", false)
	caLeaf := newPKI(t, aaguid, "Authenticator Attestation", true)
	for name, tc := range map[string]struct {
		att    attester
		roots  []byte
		rp     string
		reason string
	}{
		"signature":  {attester{"packed", other, [][]byte{good.leaf, good.inter}}, good.rootPEM, rk.RPID, "signature"},
		"chain":      {attester{"packed", good.key, [][]byte{good.leaf, good.inter}}, nil, rk.RPID, "trusted root"},
		"aaguid":     {attester{"packed", wrongAAGUID.key, [][]byte{wrongAAGUID.leaf, wrongAAGUID.inter}}, wrongAAGUID.rootPEM, rk.RPID, "AAGUID"},
		"profile OU": {attester{"packed", noOU.key, [][]byte{noOU.leaf, noOU.inter}}, noOU.rootPEM, rk.RPID, "OU"},
		"profile CA": {attester{"packed", caLeaf.key, [][]byte{caLeaf.leaf, caLeaf.inter}}, caLeaf.rootPEM, rk.RPID, "CA certificate"},
		"self":       {attester{fmt: "packed"}, good.rootPEM, rk.RPID, "self attestation"},
		"none":       {attester{fmt: "none"}, good.rootPEM, rk.RPID, "format none"},
		"another RP": {attester{"packed", good.key, [][]byte{good.leaf, good.inter}}, good.rootPEM, "example.com", "relying party"},
		"leaf alone": {attester{"packed", good.key, [][]byte{good.leaf}}, good.rootPEM, rk.RPID, "trusted root"},
	} {
		v, err := NewVerifier(tc.roots)
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Verify(attestation(t, tc.att, tc.rp), true)
		var ae *Error
		if !errors.As(err, &ae) || !strings.Contains(ae.Reason, tc.reason) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewVerifier([]byte("not a certificate")); err == nil {
		t.Error("an --attestation-roots file without certificates accepted")
	}
}
