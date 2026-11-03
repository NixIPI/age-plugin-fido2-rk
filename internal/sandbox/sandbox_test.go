/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package sandbox

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestHardenedChild(t *testing.T) {
	if os.Getenv("SANDBOX_CHILD") == "" {
		dir := t.TempDir()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = ln.Close() }()
		cmd := exec.Command(os.Args[0], "-test.run=^TestHardenedChild$", "-test.v")
		cmd.Env = append(os.Environ(), "SANDBOX_CHILD=1", "SANDBOX_DIR="+dir, "SANDBOX_ADDR="+ln.Addr().String())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child failed: %v\n%s", err, out)
		}
		entries, _ := os.ReadDir(dir)
		if len(entries) != 0 {
			t.Fatalf("the sandboxed child created %d files", len(entries))
		}
		t.Logf("%s", out)
		return
	}
	if _, err := Harden(); err != nil {
		t.Fatal(err)
	}
	if d, err := Dumpable(); err != nil || d {
		t.Fatalf("dumpable %v, %v", d, err)
	}
	s := Restrict()
	if !s.Applied {
		t.Skipf("no Landlock here: %s", s)
	}
	t.Log(s)
	_, err := os.Create(filepath.Join(os.Getenv("SANDBOX_DIR"), "x"))
	if !errors.Is(err, unix.EACCES) {
		t.Fatalf("file creation after the sandbox: %v", err)
	}
	if f, err := os.OpenFile("/dev/null", os.O_WRONLY, 0); err != nil {
		t.Fatalf("/dev/null not writable: %v", err)
	} else {
		_ = f.Close()
	}
	if _, err := os.ReadFile("/proc/self/status"); err != nil {
		t.Fatalf("reading is restricted: %v", err)
	}
	if s.Net {
		c, err := net.DialTimeout("tcp", os.Getenv("SANDBOX_ADDR"), time.Second)
		if err == nil {
			_ = c.Close()
			t.Fatal("outbound TCP connection allowed")
		}
	}
	done := make(chan error)
	go func() {
		_, err := os.Create(filepath.Join(os.Getenv("SANDBOX_DIR"), "y"))
		done <- err
	}()
	if err := <-done; !errors.Is(err, unix.EACCES) {
		t.Fatalf("another goroutine's thread is unrestricted: %v", err)
	}
	os.Exit(0)
}

func TestDetectWSL(t *testing.T) {
	none := func(string) string { return "" }
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proc/sys/fs/binfmt_misc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proc/version"), []byte("Linux version 7.2.11-zen1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if DetectWSL(dir, none) {
		t.Fatal("plain Linux detected as WSL")
	}
	if !DetectWSL(dir, func(k string) string { return map[string]string{"WSL_DISTRO_NAME": "Ubuntu"}[k] }) {
		t.Fatal("WSL_DISTRO_NAME ignored")
	}
	if err := os.WriteFile(filepath.Join(dir, "proc/version"), []byte("Linux version 6.6.36.6-microsoft-standard-WSL2"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !DetectWSL(dir, none) {
		t.Fatal("/proc/version ignored")
	}
	if err := os.WriteFile(filepath.Join(dir, "proc/version"), []byte("Linux"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proc/sys/fs/binfmt_misc/WSLInterop"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !DetectWSL(dir, none) {
		t.Fatal("WSLInterop ignored")
	}
}
