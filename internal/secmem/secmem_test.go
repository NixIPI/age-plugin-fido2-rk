/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package secmem

import (
	"bytes"
	"testing"
)

func TestBufRoundTrip(t *testing.T) {
	b, err := Copy([]byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b.Bytes(), []byte("hunter2")) || b.Len() != 7 {
		t.Fatalf("got %q", b.Bytes())
	}
	if Backend() == "none" {
		t.Fatal("no backend recorded")
	}
	b.Wipe()
	if b.Bytes() != nil || b.Len() != 0 {
		t.Fatal("wiped buffer still readable")
	}
	b.Wipe()
}

func TestLargerThanAPage(t *testing.T) {
	b, err := New(pageSize + 1)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Wipe()
	if len(b.mem) != 2*pageSize || b.Len() != pageSize+1 {
		t.Fatalf("mapping %d, length %d", len(b.mem), b.Len())
	}
}

func TestZero(t *testing.T) {
	s := []byte{1, 2, 3}
	Zero(s)
	if !bytes.Equal(s, []byte{0, 0, 0}) {
		t.Fatal(s)
	}
}

func TestEmptyRefused(t *testing.T) {
	if _, err := New(0); err == nil {
		t.Fatal("empty buffer allowed")
	}
}

func TestDoRuns(t *testing.T) {
	ran := false
	Do(func() { ran = true })
	if !ran {
		t.Fatal("Do did not call f")
	}
}
