/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nixipi/age-plugin-fido2-rk/internal/ctap"
)

type config struct {
	uv       ctap.UVMode
	timeout  time.Duration
	debug    bool
	mlockall bool
}

func loadConfig() (config, error) {
	c := config{timeout: 30 * time.Second}
	var err error
	if c.uv, err = ctap.ParseUVMode(os.Getenv("AGE_FIDO2_RK_UV")); err != nil {
		return c, err
	}
	if v, ok := os.LookupEnv("AGE_FIDO2_RK_TIMEOUT"); ok {
		if c.timeout, err = parseTimeout(v); err != nil {
			return c, err
		}
	}
	c.debug = os.Getenv("AGE_FIDO2_RK_DEBUG") == "1"
	c.mlockall = os.Getenv("AGE_FIDO2_RK_MLOCKALL") == "1"
	return c, nil
}

func parseTimeout(v string) (time.Duration, error) {
	unit := time.Second
	num := v
	switch {
	case strings.HasSuffix(v, "s"):
		num = strings.TrimSuffix(v, "s")
	case strings.HasSuffix(v, "m"):
		num, unit = strings.TrimSuffix(v, "m"), time.Minute
	}
	n, err := strconv.ParseUint(num, 10, 32)
	if err != nil || n == 0 || num != strconv.FormatUint(n, 10) {
		return 0, fmt.Errorf("AGE_FIDO2_RK_TIMEOUT must be a positive whole number followed by s or m, or a bare number of seconds, not %q", v)
	}
	return time.Duration(n) * unit, nil
}

const envHelp = `Environment:
  FIDO2_TOKEN            use this hidraw path and no other device
  AGE_FIDO2_RK_UV        user verification: auto (default), pin or builtin
  AGE_FIDO2_RK_TIMEOUT   bound on every wait for the key: <n>s, <n>m or <n> seconds (default 30s)
  AGE_FIDO2_RK_DEBUG     1 writes a debug log to standard error
  AGE_FIDO2_RK_MLOCKALL  1 requests mlockall, where RLIMIT_MEMLOCK allows it
`
