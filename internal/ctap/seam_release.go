//go:build !testseam

/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

const TestSeam = false

func mockDevices() ([]Device, bool) { return nil, false }
