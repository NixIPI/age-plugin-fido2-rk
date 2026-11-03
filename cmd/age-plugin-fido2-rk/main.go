/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/plugin"

	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/ctap"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/rk"
	"gitlab.com/nixipi/age-plugin-fido2-rk/internal/secmem"
)

var (
	version      = "v0.0.0-dev"
	specRevision = "unreleased"
)

const runtimeSecretWarning = "built without runtimesecret: reduced memory hygiene; see README"

const usageText = `Usage:
  age-plugin-fido2-rk generate [--name LABEL] [--display-name TEXT] [--symmetric] [--no-uv] [--kem NAME]
                               [--native] [--identity] [--no-attestation]
                               [--attestation-roots FILE] [-o PATH [--force]]
  age-plugin-fido2-rk recipients [--native] [--expect [RECIPIENT|FILE…]] [-o PATH [--force]]
  age-plugin-fido2-rk identity [--native] [-o PATH [--force]]
  age-plugin-fido2-rk pinned-identities [-o PATH [--force]]
  age-plugin-fido2-rk list
  age-plugin-fido2-rk delete LABEL|CREDENTIAL-ID-PREFIX
  age-plugin-fido2-rk devices
  age-plugin-fido2-rk --version

Decrypt with:   age -d -j fido2-rk FILE
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func versionLine() string {
	rs := "off"
	if secmem.RuntimeSecret {
		rs = "on"
	}
	return fmt.Sprintf("age-plugin-fido2-rk %s (%s, pure Go, runtimesecret: %s)", version, specRevision, rs)
}

func run(args []string, stdout, stderr io.Writer) int {
	a := newApp(stdout, stderr)
	cfg, err := loadConfig()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\nhint:  see age-plugin-fido2-rk --help\n", err)
		return 2
	}
	a.cfg = cfg
	if cfg.debug {
		ctap.Debugf = a.debugf
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "--age-plugin") || strings.HasPrefix(arg, "-age-plugin") {
			return a.pluginMain()
		}
	}
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usageText+"\n"+envHelp)
		return 2
	}
	cmd, rest := args[0], args[1:]
	commands := map[string]func(*app, []string) error{
		"generate":          cmdGenerate,
		"recipients":        cmdRecipients,
		"identity":          cmdIdentity,
		"pinned-identities": cmdPinnedIdentities,
		"list":              cmdList,
		"delete":            cmdDelete,
		"devices":           cmdDevices,
	}
	switch cmd {
	case "--version", "-version", "version":
		if !secmem.RuntimeSecret {
			_, _ = fmt.Fprintln(stderr, runtimeSecretWarning)
		}
		_, _ = fmt.Fprintln(stdout, versionLine())
		return 0
	case "--help", "-help", "-h", "help":
		_, _ = fmt.Fprint(stdout, usageText+"\n"+envHelp)
		return 0
	}
	f, ok := commands[cmd]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "error: unknown command %q\nhint:  see age-plugin-fido2-rk --help\n", cmd)
		return 2
	}
	a.harden()
	a.watchSignals()
	err = f(a, rest)
	dev := a.dev
	a.close()
	return a.finish(err, dev)
}

func (a *app) finish(err error, dev *ctap.Authenticator) int {
	if err == nil && a.outErr != nil {
		err = newError("check where standard output goes", "writing the output failed: %v", a.outErr)
	}
	if err == nil {
		return 0
	}
	if a.canceled.Load() || errors.Is(err, ctap.ErrCanceled) || errors.Is(err, ctap.ErrDeclined) {
		a.errln("canceled; key released")
		return 130
	}
	var ue *usageError
	if errors.As(err, &ue) {
		a.errf("error: %s\nhint:  see age-plugin-fido2-rk --help\n", ue.msg)
		return 2
	}
	msg, hint := describe(err, dev)
	a.errf("error: %s\nhint:  %s\n", msg, hint)
	return 1
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usage("%s: %v", fs.Name(), err)
	}
	return nil
}

func outputFlags(fs *flag.FlagSet) (*string, *bool) {
	out := fs.String("o", "", "")
	fs.StringVar(out, "output", "", "")
	force := fs.Bool("force", false, "")
	return out, force
}

func (a *app) pluginMain() int {
	p, err := plugin.New(rk.PluginName)
	if err != nil {
		a.errln(err)
		return 1
	}
	a.ui = &pluginUI{p: p}
	p.HandleRecipient(func(data []byte) (age.Recipient, error) { return a.newRecipient(p, data) })
	p.HandleIdentity(func(data []byte) (age.Identity, error) { return a.newIdentity(data) })
	p.HandleIdentityAsRecipient(func([]byte) (age.Recipient, error) {
		return nil, errors.New("encrypting to an age-plugin-fido2-rk identity is not supported; get the recipient with `age-plugin-fido2-rk recipients` and encrypt to that")
	})
	a.harden()
	a.restrict()
	a.watchSignals()
	code := p.Main()
	a.close()
	if a.canceled.Load() {
		a.errln("age: fido2-rk: canceled; key released")
		return 130
	}
	return code
}

func (a *app) pluginError(err error) error {
	if a.canceled.Load() || errors.Is(err, ctap.ErrCanceled) || errors.Is(err, ctap.ErrDeclined) {
		return ctap.ErrCanceled
	}
	msg, hint := describe(err, a.dev)
	return fmt.Errorf("%s\nhint:  %s", msg, hint)
}
