/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/rk"
)

var oidAAGUID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}

type Error struct {
	Reason string
	Chain  bool
}

func (e *Error) Error() string { return "attestation failed: " + e.Reason }

func fail(format string, args ...any) error { return &Error{Reason: fmt.Sprintf(format, args...)} }

const anchorVendor = "Yubico"

type Verifier struct {
	roots         *x509.CertPool
	embedded      *x509.CertPool
	intermediates *x509.CertPool
	Now           func() time.Time
}

func NewVerifier(extraRootsPEM []byte) (*Verifier, error) {
	v := &Verifier{roots: x509.NewCertPool(), embedded: x509.NewCertPool(), intermediates: x509.NewCertPool(), Now: time.Now}
	for _, a := range Anchors {
		raw, err := anchorFS.ReadFile("anchors/" + a.File)
		if err != nil {
			return nil, err
		}
		cert, err := parsePEM(raw)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.File, err)
		}
		if a.Root {
			v.roots.AddCert(cert)
			v.embedded.AddCert(cert)
		} else {
			v.intermediates.AddCert(cert)
		}
	}
	if len(extraRootsPEM) > 0 {
		n := 0
		for rest := extraRootsPEM; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("--attestation-roots: %w", err)
			}
			v.roots.AddCert(cert)
			n++
		}
		if n == 0 {
			return nil, errors.New("--attestation-roots: no PEM certificate found")
		}
	}
	return v, nil
}

func parsePEM(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func (v *Verifier) Verify(at *ctap.Attestation, uv bool) (string, error) {
	switch at.Fmt {
	case "packed":
	case "none":
		return "", fail("the key sent no attestation (format none)")
	default:
		return "", fail("unsupported attestation format %q", at.Fmt)
	}
	if len(at.AttStmt.X5C) == 0 {
		return "", fail("self attestation does not prove genuine hardware")
	}
	certs := make([]*x509.Certificate, 0, len(at.AttStmt.X5C))
	for _, der := range at.AttStmt.X5C {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return "", fail("malformed certificate: %v", err)
		}
		certs = append(certs, c)
	}
	leaf := certs[0]
	signed := append(append([]byte{}, at.AuthData.Raw...), at.ClientData...)
	if !checkSignature(leaf, at.AttStmt.Alg, signed, at.AttStmt.Sig) {
		return "", fail("the attestation signature does not verify")
	}
	inter := v.intermediates.Clone()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.roots,
		Intermediates: inter,
		CurrentTime:   v.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return "", &Error{Reason: "certificate chain does not reach a trusted root", Chain: true}
	}
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidAAGUID) {
			continue
		}
		var aaguid []byte
		if rest, err := asn1.Unmarshal(ext.Value, &aaguid); err != nil || len(rest) != 0 || len(aaguid) != 16 {
			return "", fail("malformed AAGUID extension")
		}
		if !bytes.Equal(aaguid, at.AuthData.AAGUID[:]) {
			return "", fail("the certificate's AAGUID does not match the key's")
		}
	}
	if leaf.Version != 3 {
		return "", fail("the attestation certificate is not X.509 version 3")
	}
	if !hasOU(leaf, "Authenticator Attestation") {
		return "", fail("the attestation certificate's subject lacks OU \"Authenticator Attestation\"")
	}
	if leaf.IsCA {
		return "", fail("the attestation certificate is a CA certificate")
	}
	if at.AuthData.RPIDHash != rk.RPIDHash {
		return "", fail("the attestation is for another relying party")
	}
	if at.AuthData.Flags&ctap.FlagUP == 0 || at.AuthData.Flags&ctap.FlagAT == 0 {
		return "", fail("the attested authenticator data lacks user presence or credential data")
	}
	if uv && !at.AuthData.UV() {
		return "", fail("the key did not verify the user for a UV credential")
	}
	return v.name(leaf, inter), nil
}

func (v *Verifier) name(leaf *x509.Certificate, inter *x509.CertPool) string {
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: v.embedded, Intermediates: inter, CurrentTime: v.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
		return anchorVendor
	}
	if o := leaf.Subject.Organization; len(o) > 0 && o[0] != "" {
		return o[0]
	}
	if leaf.Subject.CommonName != "" {
		return leaf.Subject.CommonName
	}
	return "unknown authenticator"
}

func hasOU(c *x509.Certificate, ou string) bool {
	for _, v := range c.Subject.OrganizationalUnit {
		if v == ou {
			return true
		}
	}
	return false
}

func checkSignature(cert *x509.Certificate, alg int, msg, sig []byte) bool {
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch alg {
		case -7:
			d := sha256.Sum256(msg)
			return pub.Curve.Params().BitSize == 256 && ecdsa.VerifyASN1(pub, d[:], sig)
		case -35:
			d := sha512.Sum384(msg)
			return pub.Curve.Params().BitSize == 384 && ecdsa.VerifyASN1(pub, d[:], sig)
		}
	case ed25519.PublicKey:
		return alg == -8 && ed25519.Verify(pub, msg, sig)
	}
	return false
}
