//go:build goexperiment.runtimesecret

/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package secmem

import "runtime/secret"

const RuntimeSecret = true

func Do(f func()) {
	secret.Do(f)
}
