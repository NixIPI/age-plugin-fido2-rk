//go:build !goexperiment.runtimesecret

/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package secmem

const RuntimeSecret = false

func Do(f func()) {
	f()
}
