/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap/mockkey"
)

var (
	binDir   string
	buildErr error
	once     sync.Once
)

func pluginBinary(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("age"); err != nil {
		t.Skip("age is not on PATH")
	}
	once.Do(func() {
		binDir, buildErr = os.MkdirTemp("", "apf2rk-e2e-")
		if buildErr != nil {
			return
		}
		out, err := exec.Command("go", "build", "-tags", "testseam", "-o", filepath.Join(binDir, "age-plugin-fido2-rk"), ".").CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("%v: %s", err, out)
		}
	})
	if buildErr != nil {
		t.Skipf("cannot build the test binary: %v", buildErr)
	}
	return binDir
}

type env struct {
	t    *testing.T
	dir  string
	key  *mockkey.Key
	vars []string
}

func newEnv(t *testing.T) *env {
	bin := pluginBinary(t)
	k := mockkey.Start(t, "123456")
	k.Configure(t, map[string]any{"hmacSecretMc": true, "reportSlots": true})
	e := &env{t: t, dir: t.TempDir(), key: k}
	e.vars = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "AGE_FIDO2_RK_MOCK="+k.Path, "AGE_FIDO2_RK_TIMEOUT=5s", "AGE_FIDO2_RK_DEBUG=1")
	return e
}

func (e *env) credentials() int { return len(e.key.State(e.t).Credentials) }

type result struct {
	stdout, stderr, tty string
	code                int
}

func openPTY(t *testing.T) (*os.File, *os.File) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pty: %v", err)
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	return m, s
}

func (e *env) run(answers map[string]string, name string, args ...string) result {
	e.t.Helper()
	m, s := openPTY(e.t)
	defer func() { _ = m.Close() }()
	if name == "age-plugin-fido2-rk" {
		name = filepath.Join(binDir, name)
	}
	cmd := exec.Command(name, args...)
	cmd.Dir = e.dir
	cmd.Env = e.vars
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Stdin = nil
	cmd.ExtraFiles = []*os.File{s}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	if err := cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	_ = s.Close()
	var tty bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		answered := map[string]int{}
		for {
			n, err := m.Read(buf)
			if n > 0 {
				tty.Write(buf[:n])
				for prompt, answer := range answers {
					if c := strings.Count(tty.String(), prompt); c > answered[prompt] {
						answered[prompt] = c
						_, _ = m.Write([]byte(answer + "\r"))
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()
	err := cmd.Wait()
	_ = m.Close()
	<-done
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatal(err)
	}
	return result{stdout: stdout.String(), stderr: stderr.String(), tty: tty.String(), code: code}
}

var pin = map[string]string{"PIN: ": "123456", "enter PIN for": "123456"}

func pinPrompts(tty string) int {
	return strings.Count(tty, "PIN: ") + strings.Count(tty, "enter PIN for")
}

func (e *env) write(name, content string) string {
	p := filepath.Join(e.dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
	return p
}

var recipientLine = regexp.MustCompile(`(?m)^age1fido2-rk1\S+$`)

func (e *env) generate(answers map[string]string, args ...string) string {
	e.t.Helper()
	r := e.run(answers, "age-plugin-fido2-rk", append([]string{"generate"}, args...)...)
	if r.code != 0 {
		e.t.Fatalf("generate %v: exit %d\n%s%s%s", args, r.code, r.stdout, r.stderr, r.tty)
	}
	rec := recipientLine.FindString(r.stdout)
	if rec == "" {
		e.t.Fatalf("no recipient in %q", r.stdout)
	}
	return rec
}

func (e *env) roundTrip(recipient string, identity string, answers map[string]string) result {
	e.t.Helper()
	plain := e.write("plain.txt", "my secret notes\n")
	enc := filepath.Join(e.dir, "plain.age")
	_ = os.Remove(enc)
	r := e.run(answers, "age", "-r", recipient, "-o", enc, plain)
	if r.code != 0 {
		e.t.Fatalf("encrypt: %d\n%s%s", r.code, r.stderr, r.tty)
	}
	args := []string{"-d", "-j", "fido2-rk", enc}
	if identity != "" {
		args = []string{"-d", "-i", e.write("id.txt", identity+"\n"), enc}
	}
	r = e.run(answers, "age", args...)
	if r.code != 0 || r.stdout != "my secret notes\n" {
		e.t.Fatalf("decrypt: %d %q\n%s%s", r.code, r.stdout, r.stderr, r.tty)
	}
	return r
}

func TestEndToEndDefault(t *testing.T) {
	e := newEnv(t)
	rec := e.generate(pin, "--name", "laptop", "--no-attestation")
	r := e.roundTrip(rec, "", pin)
	if !strings.Contains(r.tty+r.stderr, "touch your key…") || !strings.Contains(r.tty, "enter PIN for mock authenticator") {
		t.Errorf("decrypt prompts:\n%s\n%s", r.tty, r.stderr)
	}
	r = e.run(pin, "age-plugin-fido2-rk", "recipients")
	if r.code != 0 || !strings.Contains(r.stdout, rec) || !strings.Contains(r.stderr, "laptop") {
		t.Fatalf("recipients did not rederive the recipient: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = e.run(pin, "age-plugin-fido2-rk", "recipients", "--expect", rec)
	if !strings.Contains(r.stderr, "matches, but generated with --no-attestation") {
		t.Fatalf("--expect: %s", r.stderr)
	}
	r = e.run(pin, "age-plugin-fido2-rk", "list")
	if r.code != 0 || !strings.Contains(r.stdout, "laptop") || !strings.Contains(r.stdout, "PQ1024") || !strings.Contains(r.stdout, "slots free") {
		t.Fatalf("list: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = e.run(pin, "age-plugin-fido2-rk", "generate", "--name", "laptop", "--no-attestation")
	if r.code != 1 || !strings.Contains(r.stderr, "already exists") || !strings.HasPrefix(strings.Split(r.stderr, "\n")[len(strings.Split(strings.TrimSpace(r.stderr), "\n"))-1], "hint:") {
		t.Fatalf("duplicate label: %d\n%s", r.code, r.stderr)
	}
	r = e.run(pin, "age-plugin-fido2-rk", "pinned-identities")
	id := strings.TrimSpace(r.stdout)
	if !strings.HasPrefix(id, "AGE-PLUGIN-FIDO2-RK-1") {
		t.Fatalf("pinned identity %q", r.stdout)
	}
	e.roundTrip(rec, id, pin)
	r = e.run(map[string]string{"PIN: ": "123456", "[y/N]": "y"}, "age-plugin-fido2-rk", "delete", "laptop")
	if r.code != 0 || !strings.Contains(r.stderr, "✓ deleted") || e.credentials() != 0 {
		t.Fatalf("delete: %d\n%s%s", r.code, r.stderr, r.tty)
	}
}

func TestEndToEndKinds(t *testing.T) {
	e := newEnv(t)
	hybrid := e.generate(pin, "--name", "pq768", "--kem", "mlkem768x25519", "--native", "--no-attestation")
	e.roundTrip(hybrid, "", pin)
	r := e.run(pin, "age-plugin-fido2-rk", "recipients", "--native")
	native := regexp.MustCompile(`age1pq1\S+`).FindString(r.stdout)
	if native == "" {
		t.Fatalf("no native recipient: %s%s", r.stdout, r.stderr)
	}
	e.roundTrip(native, "AGE-PLUGIN-FIDO2-RK-1QYQSGJ26WG", pin)

	touch := e.generate(map[string]string{"PIN: ": "123456", "[y/N]": "y"}, "--name", "ci-touch", "--no-uv", "--kem", "x25519", "--no-attestation")
	r = e.roundTrip(touch, "", nil)
	if strings.Contains(r.tty, "PIN") {
		t.Fatalf("a touch-only file asked for the PIN:\n%s", r.tty)
	}

	sym := e.generate(pin, "--name", "vault", "--symmetric", "--no-attestation")
	e.roundTrip(sym, "", pin)
	r = e.run(pin, "age-plugin-fido2-rk", "recipients")
	for _, want := range []string{hybrid, touch, sym} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("recipients lacks %.30s…:\n%s%s", want, r.stdout, r.stderr)
		}
	}
	if !strings.Contains(r.stderr+r.tty, "[1/2] touch your key to read PIN-protected credentials…") {
		t.Errorf("recipients prompts:\n%s%s", r.stderr, r.tty)
	}

	if _, err := exec.LookPath("rage"); err == nil {
		enc := filepath.Join(e.dir, "rage.age")
		r = e.run(pin, "rage", "-r", hybrid, "-o", enc, e.write("r.txt", "rage notes\n"))
		if r.code != 0 {
			t.Fatalf("rage encrypt: %s%s", r.stderr, r.tty)
		}
		r = e.run(pin, "rage", "-d", "-j", "fido2-rk", enc)
		if r.code != 0 || r.stdout != "rage notes\n" {
			t.Fatalf("rage decrypt: %d %q %s%s", r.code, r.stdout, r.stderr, r.tty)
		}
	}
}

func TestEndToEndRefusals(t *testing.T) {
	e := newEnv(t)
	e.key.Configure(t, map[string]any{"skewSecondOutput": true})
	r := e.run(pin, "age-plugin-fido2-rk", "generate", "--name", "relay", "--no-attestation")
	if r.code != 1 || !strings.Contains(r.stderr, "possible relay") || e.credentials() != 0 {
		t.Fatalf("relay: %d, %d credentials left\n%s", r.code, e.credentials(), r.stderr)
	}
	if n := pinPrompts(r.tty); n != 2 || !strings.Contains(r.stderr+r.tty, "user verification again to delete") {
		t.Fatalf("relay delete: %d PIN prompts\n%s%s", n, r.stderr, r.tty)
	}
	e.key.Configure(t, map[string]any{"skewSecondOutput": false})

	r = e.run(pin, "age-plugin-fido2-rk", "generate", "--name", "plain")
	if r.code != 1 || !strings.Contains(r.stderr, "attestation failed") || e.credentials() != 0 {
		t.Fatalf("attestation none: %d\n%s", r.code, r.stderr)
	}

	roots := e.attester()
	r = e.run(pin, "age-plugin-fido2-rk", "generate", "--name", "attested", "--attestation-roots", roots)
	if r.code != 0 || !strings.Contains(r.stderr, "attestation: Test Key (fw 5.8.0) ✓") {
		t.Fatalf("attested generate: %d\n%s%s", r.code, r.stderr, r.tty)
	}
	rec := recipientLine.FindString(r.stdout)
	r = e.run(pin, "age-plugin-fido2-rk", "recipients", "--expect", rec)
	if !strings.Contains(r.stderr, "✓ matches attested recipient (from the command line)") {
		t.Fatalf("--expect attested: %s", r.stderr)
	}

	r = e.run(nil, "age-plugin-fido2-rk", "generate", "--kem", "rsa")
	if r.code != 2 {
		t.Fatalf("unknown KEM: exit %d", r.code)
	}
	r = e.run(nil, "age-plugin-fido2-rk", "generate", "--symmetric", "--native")
	if r.code != 1 || !strings.Contains(r.stderr, "hint:") {
		t.Fatalf("--symmetric --native: %d %s", r.code, r.stderr)
	}
	out := e.write("exists.txt", "keep")
	r = e.run(nil, "age-plugin-fido2-rk", "identity", "-o", out)
	if b, _ := os.ReadFile(out); r.code != 1 || string(b) != "keep" {
		t.Fatalf("-o overwrote a file without --force: %d", r.code)
	}
	r = e.run(nil, "age-plugin-fido2-rk", "identity", "-o", out, "--force")
	if b, _ := os.ReadFile(out); r.code != 0 || string(b) != "AGE-PLUGIN-FIDO2-RK-1PE25CT\n" {
		t.Fatalf("identity -o --force: %d %q", r.code, b)
	}
}

func TestEndToEndFreshTokens(t *testing.T) {
	e := newEnv(t)
	var syms []string
	for _, name := range []string{"s1", "s2", "s3"} {
		syms = append(syms, e.generate(pin, "--name", name, "--symmetric", "--no-attestation"))
	}
	list, plain := e.write("syms.txt", strings.Join(syms, "\n")+"\n"), e.write("plain.txt", "my secret notes\n")
	enc := filepath.Join(e.dir, "three.age")
	r := e.run(pin, "age", "-R", list, "-o", enc, plain)
	if n := pinPrompts(r.tty); r.code != 0 || n != 3 {
		t.Fatalf("encrypt to three symmetric recipients: exit %d, %d PIN prompts\n%s%s", r.code, n, r.stderr, r.tty)
	}
	if _, err := exec.LookPath("rage"); err == nil {
		r = e.run(pin, "rage", "-R", list, "-o", filepath.Join(e.dir, "three-rage.age"), plain)
		if n := pinPrompts(r.tty); r.code != 0 || n != 3 || !regexp.MustCompile(`\[3/3\] touch your key to encrypt to [0-9a-f]{6}…\n`).MatchString(r.stderr+r.tty) {
			t.Fatalf("rage, one plugin process for three symmetric recipients: exit %d, %d PIN prompts\n%s%s", r.code, n, r.stderr, r.tty)
		}
	}
	for _, name := range []string{"s1", "s2"} {
		if r := e.run(map[string]string{"PIN: ": "123456", "[y/N]": "y"}, "age-plugin-fido2-rk", "delete", name); r.code != 0 {
			t.Fatalf("delete %s: %d\n%s%s", name, r.code, r.stderr, r.tty)
		}
	}
	r = e.run(pin, "age", "-d", "-j", "fido2-rk", enc)
	if n := pinPrompts(r.tty); r.code != 0 || r.stdout != "my secret notes\n" || n != 2 {
		t.Fatalf("decrypt needing two assertions: exit %d %q, %d PIN prompts\n%s%s", r.code, r.stdout, n, r.stderr, r.tty)
	}

	e.key.Configure(t, map[string]any{"hmacSecretMc": false})
	r = e.run(pin, "age-plugin-fido2-rk", "generate", "--name", "no-mc", "--no-attestation")
	if n := pinPrompts(r.tty); r.code != 0 || n != 2 {
		t.Fatalf("generate without hmac-secret-mc: exit %d, %d PIN prompts\n%s%s%s", r.code, n, r.stdout, r.stderr, r.tty)
	}
	e.roundTrip(recipientLine.FindString(r.stdout), "", pin)
}

func (e *env) attester() string {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := func(cn string, ca bool) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn, OrganizationalUnit: []string{"Authenticator Attestation"}},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	}
	root := tmpl("Test Root", true)
	rootDER, _ := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	rootCert, _ := x509.ParseCertificate(rootDER)
	leaf := tmpl("Test Key", false)
	v, _ := asn1.Marshal(bytes.Repeat([]byte{0xaa}, 16))
	leaf.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 45724, 1, 1, 4}, Value: v}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leaf, rootCert, &key.PublicKey, rootKey)
	e.key.Attester(e.t, "packed", key, [][]byte{leafDER})
	return e.write("roots.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})))
}

func TestEndToEndCancel(t *testing.T) {
	e := newEnv(t)
	e.generate(pin, "--name", "laptop", "--no-attestation")
	enc := filepath.Join(e.dir, "c.age")
	rec := e.generate(pin, "--name", "other", "--no-attestation")
	if r := e.run(nil, "age", "-r", rec, "-o", enc, e.write("c.txt", "x")); r.code != 0 {
		t.Fatal(r.stderr)
	}
	e.key.Touch(t, "hold")
	m, s := openPTY(t)
	defer func() { _ = m.Close() }()
	cmd := exec.Command("age", "-d", "-j", "fido2-rk", enc)
	cmd.Env, cmd.Dir = e.vars, e.dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.ExtraFiles = []*os.File{s}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	go func() {
		buf := make([]byte, 1024)
		var seen string
		for !strings.Contains(seen, "enter PIN") {
			n, err := m.Read(buf)
			if err != nil {
				return
			}
			seen += string(buf[:n])
		}
		_, _ = m.Write([]byte("123456\r"))
		for {
			if _, err := m.Read(buf); err != nil {
				return
			}
		}
	}()
	e.key.WaitFor(t, func(s mockkey.State) bool { return s.Waiting })
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGINT)
	_ = cmd.Wait()
	if s := e.key.WaitFor(t, func(s mockkey.State) bool { return s.Cancels > 0 }); s.Cancels == 0 {
		t.Fatalf("Ctrl+C did not send CTAPHID_CANCEL\n%s", stderr.String())
	}
}

func TestReleaseIgnoresMock(t *testing.T) {
	if os.Getenv("AGE_FIDO2_RK_MOCK") != "" {
		t.Skip("set by the environment")
	}
	t.Setenv("AGE_FIDO2_RK_MOCK", "/nonexistent.sock")
	t.Setenv("FIDO2_TOKEN", "/nonexistent-hidraw")
	var out, errb bytes.Buffer
	code := run([]string{"--version"}, &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "pure Go") {
		t.Fatalf("--version: %d %q", code, out.String())
	}
}

func TestHintsByProductName(t *testing.T) {
	yk := &ctap.Authenticator{Device: ctap.NewDevice("/dev/hidraw4", "Yubico YubiKey OTP+FIDO+CCID", nil)}
	other := &ctap.Authenticator{Device: ctap.NewDevice("/dev/hidraw5", "Token2 FIDO2 Security Key", nil)}
	if h := hintText(ctap.HintAlwaysUV, yk); !strings.Contains(h, "ykman fido config toggle-always-uv") {
		t.Errorf("a YubiKey's hint: %q", h)
	}
	if h := hintText(ctap.HintListCredentials, other); !strings.Contains(h, "fido2-token -L -k age-plugin-fido2-rk /dev/hidraw5") {
		t.Errorf("another key's hint: %q", h)
	}
	if h := hintText(ctap.HintAlwaysUV, nil); strings.Contains(h, "ykman") {
		t.Errorf("no key, but %q", h)
	}
}

func TestEndToEndFingerprint(t *testing.T) {
	e := newEnv(t)
	e.key.Configure(t, map[string]any{"builtinUv": "enrolled"})
	noTouchAfterScan := func(what string, r result, want ...string) {
		t.Helper()
		out := r.stderr + r.tty
		if r.code != 0 || strings.Contains(out, "PIN") {
			t.Fatalf("%s: exit %d\n%s", what, r.code, out)
		}
		for _, w := range want {
			if !strings.Contains(out, w) {
				t.Fatalf("%s: no %q in\n%s", what, w, out)
			}
		}
		lines := strings.Split(out, "\n")
		for i, l := range lines {
			if strings.Contains(l, "scan your fingerprint") && i+1 < len(lines) && strings.Contains(lines[i+1], "touch your key") {
				t.Fatalf("%s: a touch prompt follows a scan\n%s", what, out)
			}
		}
	}
	var syms []string
	for _, name := range []string{"f1", "f2", "f3"} {
		r := e.run(nil, "age-plugin-fido2-rk", "generate", "--name", name, "--symmetric", "--no-attestation")
		noTouchAfterScan("generate "+name, r, "scan your fingerprint…")
		syms = append(syms, recipientLine.FindString(r.stdout))
	}
	list, plain := e.write("fsyms.txt", strings.Join(syms, "\n")+"\n"), e.write("fplain.txt", "my secret notes\n")
	enc := filepath.Join(e.dir, "fthree.age")
	if _, err := exec.LookPath("rage"); err == nil {
		r := e.run(nil, "rage", "-R", list, "-o", enc, plain)
		noTouchAfterScan("rage encrypt to three", r, "[1/3] scan your fingerprint to encrypt to ", "[3/3] scan your fingerprint to encrypt to ")
	} else {
		r := e.run(nil, "age", "-R", list, "-o", enc, plain)
		noTouchAfterScan("age encrypt to three", r)
	}
	for _, name := range []string{"f1", "f2"} {
		r := e.run(map[string]string{"[y/N]": "y"}, "age-plugin-fido2-rk", "delete", name)
		noTouchAfterScan("delete "+name, r, "scan your fingerprint…")
	}
	r := e.run(nil, "age", "-d", "-j", "fido2-rk", enc)
	noTouchAfterScan("decrypt needing two assertions", r, "[1/2] scan your fingerprint to read fingerprint-protected credentials…", "[2/2] scan your fingerprint to read fingerprint-protected credentials…")
	if r.stdout != "my secret notes\n" {
		t.Fatalf("decrypted %q", r.stdout)
	}

	r = e.run(map[string]string{"[y/N]": "y"}, "age-plugin-fido2-rk", "generate", "--name", "ftouch", "--no-uv", "--kem", "x25519", "--no-attestation")
	noTouchAfterScan("generate --no-uv", r, "[1/2] scan your fingerprint to create the credential…", "[2/2] touch your key to derive the touch-only key…")

	e.key.Configure(t, map[string]any{"hmacSecretMc": false})
	r = e.run(nil, "age-plugin-fido2-rk", "generate", "--name", "fnomc", "--no-attestation")
	noTouchAfterScan("generate without hmac-secret-mc", r, "[1/2] scan your fingerprint to create the credential…", "[2/2] scan your fingerprint to derive the key…")
	e.roundTrip(recipientLine.FindString(r.stdout), "", nil)
	r = e.run(nil, "age-plugin-fido2-rk", "recipients")
	noTouchAfterScan("recipients", r, "scan your fingerprint to list and read fingerprint-protected credentials…", "touch your key to read touch-only credentials…")
}

func TestCommandErrorKeepsTheDevice(t *testing.T) {
	var out, errb bytes.Buffer
	a := newApp(&out, &errb)
	yk := &ctap.Authenticator{Device: ctap.NewDevice("/dev/hidraw9", "Yubico YubiKey FIDO+CCID", nil)}
	if code := a.finish(&ctap.Problem{Msg: "the key forces UV", Hint: ctap.HintAlwaysUV}, yk); code != 1 || !strings.Contains(errb.String(), "hint:  turn off alwaysUv with `ykman fido config toggle-always-uv`") {
		t.Fatalf("exit %d:\n%s", code, errb.String())
	}
}
