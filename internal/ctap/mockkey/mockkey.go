/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package mockkey

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
)

type Credential struct {
	ID          []byte `json:"id,omitempty"`
	RPID        string `json:"rpId"`
	UserID      []byte `json:"userId"`
	Name        string `json:"name,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	CredProtect int    `json:"credProtect"`
	OutputUV    []byte `json:"outputUv,omitempty"`
	OutputUP    []byte `json:"outputUp,omitempty"`
}

type State struct {
	Cancels     int          `json:"cancels"`
	Requests    []byte       `json:"requests"`
	Waiting     bool         `json:"waiting"`
	PINRetries  int          `json:"pinRetries"`
	Credentials []Credential `json:"credentials"`
}

type Key struct {
	Path string
	conn net.Conn
	in   *bufio.Scanner
}

func Binary() (string, error) {
	if p := os.Getenv("AGE_FIDO2_RK_MOCK_BIN"); p != "" {
		return p, nil
	}
	return exec.LookPath("age-plugin-fido2-rk-mock")
}

func Start(t testing.TB, pin string) *Key {
	t.Helper()
	bin, err := Binary()
	if err != nil {
		t.Skip("the NixIPI spec's age-plugin-fido2-rk-mock is not available; set AGE_FIDO2_RK_MOCK_BIN or use the dev shell")
	}
	dir, err := os.MkdirTemp("", "mk")
	if err != nil {
		t.Fatal(err)
	}
	k := &Key{Path: filepath.Join(dir, "key.sock")}
	control := filepath.Join(dir, "control.sock")
	args := []string{"-socket", k.Path, "-control", control}
	if pin != "" {
		args = append(args, "-pin", pin)
	}
	cmd := exec.Command(bin, args...) // #nosec G204 -- the test mock, from the dev shell or AGE_FIDO2_RK_MOCK_BIN
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := bufio.NewScanner(out)
	if !ready.Scan() || ready.Text() != "ready" {
		_ = cmd.Process.Kill()
		t.Fatalf("the mock did not start: %q", ready.Text())
	}
	go func() {
		for ready.Scan() {
		}
	}()
	if k.conn, err = net.Dial("unix", control); err != nil {
		t.Fatal(err)
	}
	k.in = bufio.NewScanner(k.conn)
	k.in.Buffer(make([]byte, 1<<20), 1<<20)
	t.Cleanup(func() {
		_ = k.conn.Close()
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
		_ = os.RemoveAll(dir)
	})
	return k
}

func (k *Key) Do(t testing.TB, req map[string]any) State {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.conn.Write(append(b, '\n')); err != nil {
		t.Fatal(err)
	}
	if !k.in.Scan() {
		t.Fatal("the mock's control socket closed")
	}
	var resp struct {
		Error string `json:"error"`
		State *State `json:"state"`
	}
	if err := json.Unmarshal(k.in.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Error != "" || resp.State == nil {
		t.Fatalf("mock %v: %s", req["op"], resp.Error)
	}
	return *resp.State
}

func (k *Key) Configure(t testing.TB, fields map[string]any) {
	t.Helper()
	fields["op"] = "configure"
	k.Do(t, fields)
}

func (k *Key) Touch(t testing.TB, mode string) {
	t.Helper()
	k.Do(t, map[string]any{"op": "touch", "mode": mode})
}

func (k *Key) Release(t testing.TB) {
	t.Helper()
	k.Do(t, map[string]any{"op": "release"})
}

func (k *Key) State(t testing.TB) State {
	t.Helper()
	return k.Do(t, map[string]any{"op": "state"})
}

func (k *Key) PowerCycle(t testing.TB) {
	t.Helper()
	k.Do(t, map[string]any{"op": "powercycle"})
}

func (k *Key) Scans(t testing.TB, results ...bool) {
	t.Helper()
	k.Do(t, map[string]any{"op": "scans", "results": results})
}

func (k *Key) Attester(t testing.TB, format string, key *ecdsa.PrivateKey, chain [][]byte) {
	t.Helper()
	req := map[string]any{"op": "attester", "fmt": format, "chain": chain}
	if key != nil {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		req["key"] = der
	}
	k.Do(t, req)
}

func (k *Key) AddCredential(t testing.TB, c Credential) {
	t.Helper()
	k.Do(t, map[string]any{"op": "credential", "credential": c})
}

func (k *Key) WaitFor(t testing.TB, cond func(State) bool) State {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s := k.State(t)
		if cond(s) {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting on the mock: %+v", s)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (k *Key) Device() ctap.Device {
	return ctap.NewDevice(k.Path, "mock authenticator", func() (ctap.Link, error) { return dial(k.Path) })
}

type seqpacket struct{ fd int }

func dial(path string) (ctap.Link, error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("connecting to %s: %w", path, err)
	}
	return &seqpacket{fd: fd}, nil
}

func (s *seqpacket) FD() int                          { return s.fd }
func (s *seqpacket) ReadReport(p []byte) (int, error) { return unix.Read(s.fd, p) }
func (s *seqpacket) Close() error                     { return unix.Close(s.fd) }

func (s *seqpacket) WriteReport(p []byte) error {
	for {
		_, err := unix.Write(s.fd, p)
		if errors.Is(err, unix.EAGAIN) {
			_, _ = unix.Poll([]unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLOUT}}, 1000) // #nosec G115 -- a file descriptor
			continue
		}
		return err
	}
}
