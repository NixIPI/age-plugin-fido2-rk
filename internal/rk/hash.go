/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import "crypto/sha512"

func sha512Sum384(m []byte) []byte {
	d := sha512.Sum384(m)
	return d[:]
}
