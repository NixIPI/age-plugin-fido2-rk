/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

func checkText(what, s string, limit int) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s is not valid UTF-8", what)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", what)
		}
	}
	if len(s) > limit {
		return fmt.Errorf("%s is %d bytes; the limit is %d", what, len(s), limit)
	}
	return nil
}

func CheckLabel(label string) error {
	if label == "" {
		return errors.New("the label is empty")
	}
	return checkText("the label", label, LabelMax)
}

func CheckDisplayName(name string) error {
	if name == "" {
		return errors.New("the display name is empty")
	}
	return checkText("the display name", name, DisplayNameMax)
}

func DisplayName(label string, flags Flags) string {
	s := "Age - " + flags.PlatformShort() + " - " + flags.Kind().Token()
	if label != "" {
		s = label + " - " + s
	}
	if !flags.UV() {
		s += " - no-UV"
	}
	return s
}
