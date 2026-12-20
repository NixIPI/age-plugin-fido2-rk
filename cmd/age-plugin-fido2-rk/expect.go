/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/nixipi/age-plugin-fido2-rk/internal/rk"
)

var recipientRE = regexp.MustCompile(`age1fido2-rk1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+`)

type expected struct {
	s      string
	r      *rk.Recipient
	source string
}

type expectation struct {
	list    []expected
	sources []string
}

func loadExpected(args []string, stderr io.Writer) (*expectation, error) {
	e := &expectation{}
	if len(args) == 0 {
		path, err := findSopsYAML()
		if err != nil {
			return nil, err
		}
		_, _ = fmt.Fprintf(stderr, "reading expected recipients from %s\n", tilde(path))
		args = []string{path}
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, rk.RecipientHRP+"1") {
			e.add(arg, "the command line")
			continue
		}
		data, err := os.ReadFile(arg) // #nosec G304 -- a file the user names, read-only
		if err != nil {
			return nil, newError("pass recipients or readable files to --expect", "cannot read %s: %v", arg, err)
		}
		for _, m := range recipientRE.FindAll(data, -1) {
			e.add(string(m), tilde(arg))
		}
	}
	return e, nil
}

func (e *expectation) add(s, source string) {
	r, err := rk.ParseRecipient(s)
	if err != nil {
		return
	}
	e.list = append(e.list, expected{s: s, r: r, source: source})
	for _, x := range e.sources {
		if x == source {
			return
		}
	}
	e.sources = append(e.sources, source)
}

func sameCredential(a, b *rk.Recipient) bool {
	if a.Flags.Kind() == rk.KindSymmetric || b.Flags.Kind() == rk.KindSymmetric {
		return bytes.Equal(a.CredID, b.CredID) && bytes.Equal(a.CredKey, b.CredKey) && a.Alg == b.Alg
	}
	return bytes.Equal(a.PublicKey, b.PublicKey)
}

func (e *expectation) mark(r *rk.Recipient) string {
	s := r.String()
	for _, x := range e.list {
		if x.s == s {
			if r.Flags.Attested() {
				return fmt.Sprintf("✓ matches attested recipient (from %s)", x.source)
			}
			return "matches, but generated with --no-attestation"
		}
	}
	for _, x := range e.list {
		if sameCredential(x.r, r) && x.r.Flags != r.Flags {
			return "tampered: same credential, altered flags"
		}
	}
	src := strings.Join(e.sources, ", ")
	if src == "" {
		src = "the expected recipients"
	}
	return "no match in " + src
}

func findSopsYAML() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		p := filepath.Join(dir, ".sops.yaml")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", newError("pass a file or recipient to --expect", "no .sops.yaml found in this directory or any parent")
		}
		dir = parent
	}
}

func tilde(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if rest, ok := strings.CutPrefix(p, home+string(filepath.Separator)); ok {
		return "~/" + rest
	}
	return p
}
