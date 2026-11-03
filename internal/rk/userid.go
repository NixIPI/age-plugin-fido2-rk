/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package rk

import (
	"encoding/binary"
	"fmt"
	"io"
	"time"
)

const (
	userIDFixed  = 18
	userIDMaxLen = 64
)

type UserID struct {
	Flags  Flags
	Random [14]byte
	Day    uint16
}

func NewUserID(flags Flags, now time.Time, rand io.Reader) (UserID, error) {
	if err := flags.Check(); err != nil {
		return UserID{}, err
	}
	days := now.UTC().Unix() / 86400
	if days < 0 || days > 0xffff {
		return UserID{}, fmt.Errorf("the host clock (%s) is outside the dates a credential can record", now.UTC().Format(time.DateOnly))
	}
	u := UserID{Flags: flags, Day: uint16(days)}
	if _, err := io.ReadFull(rand, u.Random[:]); err != nil {
		return UserID{}, err
	}
	return u, nil
}

func (u UserID) Bytes() []byte {
	b := make([]byte, 0, userIDFixed+len(u.Flags.PlatformSet()))
	b = append(b, Version, byte(u.Flags))
	b = append(b, u.Random[:]...)
	b = binary.BigEndian.AppendUint16(b, u.Day)
	return append(b, u.Flags.PlatformSet()...)
}

func (u UserID) Created() time.Time {
	return time.Unix(int64(u.Day)*86400, 0).UTC()
}

func ParseUserID(b []byte) (UserID, error) {
	if len(b) < userIDFixed+len("Linux") || len(b) > userIDMaxLen {
		return UserID{}, fmt.Errorf("%w: user.id is %d bytes", ErrForeign, len(b))
	}
	if b[0] != Version {
		return UserID{}, fmt.Errorf("%w: user.id version %#02x", ErrForeign, b[0])
	}
	u := UserID{Flags: Flags(b[1]), Day: binary.BigEndian.Uint16(b[16:18])}
	copy(u.Random[:], b[2:16])
	if err := u.Flags.Check(); err != nil {
		return UserID{}, err
	}
	if string(b[18:]) != u.Flags.PlatformSet() {
		return UserID{}, fmt.Errorf("%w: platform set %q does not match flags %s", ErrForeign, b[18:], u.Flags.Hex())
	}
	return u, nil
}
